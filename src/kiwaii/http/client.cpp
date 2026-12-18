// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/http/client.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/http/compression.hpp>
#include <kiwaii/http/parser.hpp>
#include <kiwaii/siphash.hpp>
#include <kiwaii/tls/tls.hpp>

#include "../net_io.hpp"
#include "http_internal.hpp"
#include "transport.hpp"

namespace kiwaii::http {

namespace {

/// Validates a request target: origin-form starting with '/' and no control
/// byte / space (never serialized raw into the request line).
[[nodiscard]] bool valid_request_target(std::string_view target) {
  if (target.empty() || target.front() != '/') {
    return false;
  }
  for (const char c : target) {
    const auto u = static_cast<unsigned char>(c);
    if (u <= 0x20U || u >= 0x7FU) {
      return false;
    }
  }
  return true;
}

/// Validates an authority host value constructed by a caller (unbracketed).
/// A host containing ':' must be a valid IPv6 literal; otherwise it must be a
/// DNS name made of letters, digits, '.', '-' or '_'. Control bytes, spaces,
/// non-ASCII bytes and URL syntax characters (@ ? # \ [ ]) are rejected so a
/// caller cannot smuggle userinfo or a separate authority into Host.
[[nodiscard]] bool valid_host(std::string_view host) {
  if (host.empty()) {
    return false;
  }
  if (host.find(':') != std::string_view::npos) {
    return host.find('[') == std::string_view::npos && host.find(']') == std::string_view::npos &&
           dojio::Ipv6Endpoint::parse(host, 1).has_value();
  }
  for (const char c : host) {
    const auto u = static_cast<unsigned char>(c);
    const bool ok =
        (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || c == '.' || c == '-' || c == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

/// Appends host formatted for HTTP Host / authority (RFC 9110 §7.2): IPv6
/// literals containing ':' are wrapped in '[' and ']'.
void append_authority_host(std::string& out, std::string_view host) {
  if (host.find(':') != std::string_view::npos) {
    out += '[';
    out.append(host.data(), host.size());
    out += ']';
    return;
  }
  out.append(host.data(), host.size());
}

[[nodiscard]] std::string origin_key(std::string_view host, std::uint16_t port, bool tls) {
  std::string key = tls ? "https://" : "http://";
  append_authority_host(key, host);
  key += ':';
  detail::append_uint(key, port);
  return key;
}

[[nodiscard]] bool is_peer_closed_error(const dojio::ErrorCode& error) noexcept {
  if (kiwaii::detail::is_cancelled(error)) {
    return false;
  }
  if (!std::holds_alternative<dojio::IoError>(error)) {
    return false;
  }
  const std::int32_t value = std::get<dojio::IoError>(error).value;
  return value == -ECONNRESET || value == -EPIPE || value == -ECONNABORTED || value == -ENOTCONN;
}

/// Only repeat requests whose method semantics make an automatic retry safe.
/// Extension and WebDAV methods are conservatively excluded.
[[nodiscard]] bool is_idempotent_method(Method method) noexcept {
  switch (method) {
  case Method::Get:
  case Method::Head:
  case Method::Put:
  case Method::Delete:
  case Method::Options:
  case Method::Trace:
    return true;
  default:
    return false;
  }
}

} // namespace

/// One connection's implementation: Transport (TCP or TLS over TCP), buffers and parser.
struct Connection::Impl {
  Impl(const ClientOptions& opts, std::string_view host_name, std::uint16_t port_number, bool use_tls,
       detail::Transport conn_transport)
      : options(opts), transport(std::move(conn_transport)),
        parser(std::make_unique<ResponseParser>(opts.max_header_size, opts.max_body_size, false, opts.resource,
                                                opts.resource)) {
    append_authority_host(host_header, host_name);
    const std::uint16_t default_port = use_tls ? 443 : 80;
    if (port_number != default_port) {
      host_header += ':';
      detail::append_uint(host_header, port_number);
    }
  }

  ~Impl() = default;

  Impl(const Impl&) = delete;
  Impl& operator=(const Impl&) = delete;

  [[nodiscard]] bool is_open() const noexcept { return detail::transport_is_open(transport); }

  [[nodiscard]] bool reusable() const noexcept { return is_open() && !broken && !server_close; }

  /// Bytes left after a complete response are valid only for an explicit
  /// pipeline. They must not make an idle pooled connection look reusable.
  [[nodiscard]] bool has_pending_input() const noexcept { return input_pos < input.size(); }

  /// Non-blocking check that an idle transport has not already received EOF or
  /// a socket error from the peer. Never suspends.
  [[nodiscard]] bool peer_alive() const noexcept {
    if (!reusable() || has_pending_input()) {
      return false;
    }
    return detail::transport_peer_alive(transport);
  }

  void serialize_into(std::string& out, const ClientRequestBuilder& request) {
    const ClientRequestDefaults defaults{host_header, options.user_agent, options.compression, true};
    serialize_request_into(out, request, defaults);
  }

  [[nodiscard]] dojio::Result<void> send_request(const ClientRequestBuilder& request, bool close_file_body,
                                                 bool& body_consumed) {
    body_consumed = false;
    const ClientRequestDefaults defaults{host_header, options.user_agent, options.compression, true};
    if (std::holds_alternative<std::pmr::string>(request.body) ||
        std::holds_alternative<std::pmr::vector<std::byte>>(request.body)) {
      wire.clear();
      serialize_request_into(wire, request, defaults);
      return send_bytes(wire);
    }
    wire.clear();
    const detail::RequestFraming framing =
        detail::serialize_request_head_into(wire, request, defaults, detail::message_body_size(request.body));
    auto sent = send_bytes(wire);
    if (!sent.has_value()) {
      return sent;
    }
    std::array<std::byte, 16 * 1024> file_buf{};
    return detail::transport_send_message_body(transport, request.body, framing.chunked, file_buf, wire,
                                               options.request_timeout, close_file_body, body_consumed);
  }

  [[nodiscard]] dojio::Result<void> send_request(const ClientRequestBuilder& request) {
    bool body_consumed = false;
    return send_request(request, /*close_file_body=*/true, body_consumed);
  }

  [[nodiscard]] dojio::Result<void> send_bytes(std::string_view data) {
    return detail::transport_send(transport, data, options.request_timeout);
  }

  /// Appends more decrypted/raw bytes to input. Returns 1 on data, 0 on EOF,
  /// and an error code on failure.
  [[nodiscard]] dojio::Result<std::int32_t> recv_more(std::chrono::milliseconds timeout) {
    return detail::transport_recv_into(transport, input, timeout, options.request_timeout);
  }

  [[nodiscard]] dojio::Result<void> decode_response(Response& response) {
    if (const auto ce = response.headers.get(header_names::content_encoding); ce.has_value() && !ce->empty()) {
      if (const auto encoding = parse_encoding(*ce); encoding.has_value() && *encoding != Encoding::Identity) {
        auto decoded = decompress(*encoding, response.body, options.max_decompressed_body_size);
        if (!decoded.has_value()) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
        }
        response.body = std::pmr::string{*decoded, options.resource};
        detail::rewrite_decompressed_headers(response.headers, static_cast<std::uint64_t>(response.body.size()),
                                             options.resource);
      }
    }
    if (!response.keep_alive()) {
      server_close = true;
    }
    return {};
  }

  [[nodiscard]] dojio::Result<Response> finish_response(bool compact) {
    Response response = parser->take_response();
    parser->reset();
    if (compact) {
      detail::compact_buffer(input, input_pos);
    }
    auto decoded = decode_response(response);
    if (!decoded.has_value()) {
      broken = true;
      return tl::unexpected(decoded.error());
    }
    return response;
  }

  [[nodiscard]] dojio::Result<Response> receive_response(Method method, bool& received_any_bytes) {
    received_any_bytes = false;
    if (!is_open() || broken) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
    }
    parser->reset();
    parser->set_head_request(method == Method::Head);
    // Bound the whole response (not each recv) so a slow-drip server cannot
    // keep a client fiber pinned indefinitely even when total_request_timeout
    // is disabled; the outer total_request_timeout may cut it shorter still.
    const bool has_deadline = options.request_timeout.count() > 0;
    const auto deadline = has_deadline ? std::chrono::steady_clock::now() + options.request_timeout
                                       : std::chrono::steady_clock::time_point{};
    for (;;) {
      const std::string_view remaining = std::string_view{input}.substr(input_pos);
      if (!remaining.empty()) {
        received_any_bytes = true;
      }
      auto fed = parser->feed(remaining);
      input_pos += remaining.size() - fed.rest.size();
      switch (fed.step) {
      case ResponseParser::Step::NeedMore: {
        detail::compact_buffer(input, input_pos);
        std::chrono::milliseconds remaining_timeout = options.request_timeout;
        if (has_deadline) {
          remaining_timeout =
              std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
          if (remaining_timeout.count() <= 0) {
            broken = true;
            return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ETIMEDOUT}});
          }
        }
        auto more = recv_more(remaining_timeout);
        if (!more.has_value()) {
          broken = true;
          return tl::unexpected(more.error());
        }
        if (*more == 0) {
          auto eof = parser->feed_eof();
          if (eof.step == ResponseParser::Step::Message) {
            return finish_response(/*compact=*/false);
          }
          broken = true;
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
        }
        break;
      }
      case ResponseParser::Step::Interim:
        break;
      case ResponseParser::Step::Error:
        broken = true;
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
      case ResponseParser::Step::Message:
        return finish_response(/*compact=*/true);
      }
    }
  }

  [[nodiscard]] dojio::Result<Response> receive_response(Method method) {
    bool received_any_bytes = false;
    return receive_response(method, received_any_bytes);
  }

  struct ExchangeOutcome {
    dojio::Result<Response> response{tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}})};
    /// True when the peer closed before any response bytes and the method and
    /// body are safe to replay automatically.
    bool retryable_closed = false;
  };

  [[nodiscard]] ExchangeOutcome exchange_pooled(const ClientRequestBuilder& request) {
    ExchangeOutcome out;
    const bool retryable_method = is_idempotent_method(request.method);
    if (!is_open() || broken) {
      out.retryable_closed = retryable_method;
      return out;
    }
    bool body_consumed = false;
    auto sent = send_request(request, /*close_file_body=*/false, body_consumed);
    if (!sent.has_value()) {
      broken = true;
      out.response = tl::unexpected(sent.error());
      out.retryable_closed =
          retryable_method && !body_consumed && !dojio::effio::check_cancelled() && is_peer_closed_error(sent.error());
      return out;
    }
    bool received_any_bytes = false;
    auto resp = receive_response(request.method, received_any_bytes);
    if (!resp.has_value()) {
      out.response = tl::unexpected(resp.error());
      out.retryable_closed = retryable_method && !body_consumed && !received_any_bytes &&
                             !dojio::effio::check_cancelled() && is_peer_closed_error(resp.error());
      return out;
    }
    out.response = std::move(*resp);
    return out;
  }

  static dojio::Result<std::unique_ptr<Impl>> connect_impl(const ClientOptions& options, std::string host_name,
                                                           std::uint16_t port_number, bool use_tls,
                                                           const std::vector<dojio::IpEndpoint>& endpoints,
                                                           dojio::SharedValue<tls::Context> shared_tls) {
    dojio::ErrorCode last_error{dojio::IoError{-EINVAL}};
    dojio::FileDescriptor connected_fd{-1};
    for (const auto& endpoint : endpoints) {
      if (dojio::effio::check_cancelled()) {
        return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
      }
      auto sock = kiwaii::detail::create_socket_for(endpoint);
      if (!sock.has_value()) {
        last_error = sock.error();
        continue;
      }
      const dojio::FileDescriptor candidate = *sock;
      if (options.tcp_nodelay) {
        kiwaii::detail::set_tcp_nodelay(candidate.value());
      }
      auto result = std::visit(
          [&](const auto& ep) {
            return kiwaii::detail::io_with_timeout(dojio::connect(candidate, ep), options.connect_timeout);
          },
          endpoint);
      if (!result.has_value()) {
        last_error = result.error();
        kiwaii::detail::close_fd(candidate);
        if (kiwaii::detail::is_cancelled(result.error()) || dojio::effio::check_cancelled()) {
          return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
        }
        continue;
      }
      connected_fd = candidate;
      break;
    }
    if (!connected_fd) {
      return tl::unexpected(last_error);
    }

    detail::TcpTransport tcp{connected_fd, options.read_buffer_size};
    if (!use_tls) {
      return std::make_unique<Impl>(options, host_name, port_number, false,
                                    detail::Transport{std::in_place_type<detail::TcpTransport>, std::move(tcp)});
    }

    if (!shared_tls) {
      static_cast<void>(tcp.close());
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
    }
    auto session = tls::Session::create(*shared_tls, host_name);
    if (!session.has_value()) {
      static_cast<void>(tcp.close());
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
    }
    detail::Transport conn_transport{std::in_place_type<detail::TlsTransport>, std::move(tcp), std::move(shared_tls),
                                     std::move(*session), options.read_buffer_size};
    const auto hs_timeout = options.connect_timeout.count() > 0 ? options.connect_timeout : options.request_timeout;
    auto handshake =
        detail::transport_handshake(conn_transport, hs_timeout, options.request_timeout, options.verify_peer);
    if (!handshake.has_value()) {
      static_cast<void>(detail::transport_close(conn_transport));
      return tl::unexpected(handshake.error());
    }
    return std::make_unique<Impl>(options, host_name, port_number, true, std::move(conn_transport));
  }

  ClientOptions options;
  std::string host_header;
  bool server_close = false;
  bool broken = false;
  detail::Transport transport;
  std::unique_ptr<ResponseParser> parser;
  std::string input;
  std::size_t input_pos = 0;
  std::string wire;
};

namespace {

/// Builds a ClientRequestBuilder value from a method/url and per-request options.
[[nodiscard]] ClientRequestBuilder make_client_request(Method method, const Url& url, RequestOptions options) {
  ClientRequestBuilder request;
  request.url.scheme.assign(url.scheme.data(), url.scheme.size());
  request.url.host.assign(url.host.data(), url.host.size());
  request.url.port = url.port;
  request.url.target.assign(url.target.data(), url.target.size());
  request.method = method;
  request.version = Version::Http11;
  request.body.emplace<std::pmr::string>().assign(options.body.data(), options.body.size());
  if (!options.body.empty()) {
    request.headers.set(header_names::content_type, options.content_type);
  }
  return request;
}

[[nodiscard]] dojio::Result<void> validate_url_for_open(const Url& url) {
  if (!valid_host(url.host) || url.port == 0) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  if (url.scheme != "http" && url.scheme != "https") {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EPROTONOSUPPORT}});
  }
  return {};
}

[[nodiscard]] dojio::Result<void> validate_request_for_send(const ClientRequestBuilder& request) {
  if (!valid_request_target(request.url.target)) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  return {};
}

} // namespace

// ---------------------------------------------------------------- Connection

Connection::Connection(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Connection::Connection(Connection&& other) noexcept = default;
Connection& Connection::operator=(Connection&& other) noexcept = default;
Connection::~Connection() = default;

bool Connection::valid() const noexcept { return impl_ && impl_->reusable(); }

dojio::Result<void> Connection::close() {
  if (!impl_) {
    return {};
  }
  impl_->broken = true;
  return detail::transport_close(impl_->transport, impl_->options.request_timeout, /*graceful=*/false);
}

dojio::Result<void> Connection::send(ClientRequestBuilder request) {
  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
  }
  return kiwaii::detail::run_with_timeout(impl_->options.total_request_timeout,
                                          [&]() -> dojio::Result<void> { return send_impl(std::move(request)); });
}

dojio::Result<void> Connection::send_impl(ClientRequestBuilder request) {
  if (!impl_ || !impl_->is_open() || impl_->broken) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
  }
  if (auto valid = validate_request_for_send(request); !valid.has_value()) {
    return valid;
  }
  auto sent = impl_->send_request(request);
  if (!sent.has_value()) {
    impl_->broken = true;
    return tl::unexpected(sent.error());
  }
  return {};
}

dojio::Result<Response> Connection::receive(Method request_method) {
  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
  }
  return kiwaii::detail::run_with_timeout(impl_->options.total_request_timeout,
                                          [&]() -> dojio::Result<Response> { return receive_impl(request_method); });
}

dojio::Result<Response> Connection::receive_impl(Method request_method) {
  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
  }
  return impl_->receive_response(request_method);
}

dojio::Result<Response> Connection::exchange(ClientRequestBuilder request) {
  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
  }
  return kiwaii::detail::run_with_timeout(impl_->options.total_request_timeout, [&]() -> dojio::Result<Response> {
    return exchange_impl(std::move(request));
  });
}

dojio::Result<Response> Connection::exchange_impl(ClientRequestBuilder request) {
  const Method method = request.method;
  auto sent = send_impl(std::move(request));
  if (!sent.has_value()) {
    return tl::unexpected(sent.error());
  }
  return receive_impl(method);
}

dojio::Result<std::vector<Response>> Connection::pipeline(const std::vector<ClientRequestBuilder>& requests) {
  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
  }
  return kiwaii::detail::run_with_timeout(
      impl_->options.total_request_timeout,
      [&]() -> dojio::Result<std::vector<Response>> { return pipeline_impl(requests); });
}

dojio::Result<std::vector<Response>> Connection::pipeline_impl(const std::vector<ClientRequestBuilder>& requests) {
  if (!impl_ || !impl_->is_open() || impl_->broken) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
  }
  std::vector<Method> methods;
  methods.reserve(requests.size());
  impl_->wire.clear();
  for (const auto& request : requests) {
    if (auto valid = validate_request_for_send(request); !valid.has_value()) {
      return tl::unexpected(valid.error());
    }
    const bool memory = std::holds_alternative<std::pmr::string>(request.body) ||
                        std::holds_alternative<std::pmr::vector<std::byte>>(request.body);
    if (memory) {
      impl_->serialize_into(impl_->wire, request);
    } else {
      if (!impl_->wire.empty()) {
        auto sent = impl_->send_bytes(impl_->wire);
        impl_->wire.clear();
        if (!sent.has_value()) {
          impl_->broken = true;
          return tl::unexpected(sent.error());
        }
      }
      auto sent = impl_->send_request(request);
      if (!sent.has_value()) {
        impl_->broken = true;
        return tl::unexpected(sent.error());
      }
    }
    methods.push_back(request.method);
  }
  if (!impl_->wire.empty()) {
    auto sent = impl_->send_bytes(impl_->wire);
    if (!sent.has_value()) {
      impl_->broken = true;
      return tl::unexpected(sent.error());
    }
  }
  std::vector<Response> responses;
  responses.reserve(methods.size());
  for (const Method method : methods) {
    auto response = impl_->receive_response(method);
    if (!response.has_value()) {
      return tl::unexpected(response.error());
    }
    responses.push_back(std::move(*response));
  }
  return responses;
}

// ---------------------------------------------------------------- Client

struct Client::Impl {
  explicit Impl(ClientOptions opts) : options(std::move(opts)) {}

  [[nodiscard]] dojio::Result<std::vector<dojio::IpEndpoint>> resolve_endpoints(const Url& url) {
    if (auto ipv4 = dojio::Ipv4Endpoint::parse(url.host, url.port); ipv4.has_value()) {
      return std::vector<dojio::IpEndpoint>{*ipv4};
    }
    if (auto ipv6 = dojio::Ipv6Endpoint::parse(url.host, url.port); ipv6.has_value()) {
      return std::vector<dojio::IpEndpoint>{*ipv6};
    }
    // Resolver and its cache/DNS PRNG are single-fiber state: keep the mutex
    // held across the suspending lookup_host() call so concurrent client fibers
    // are serialized around it.
    auto guard = resolver_mutex.lock();
    if (!guard.has_value()) {
      return tl::unexpected(guard.error());
    }
    if (!resolver.has_value()) {
      auto created = dns::Resolver::create(options.resolver);
      if (!created.has_value()) {
        return tl::unexpected(created.error());
      }
      resolver.emplace(std::move(*created));
    }
    return resolver->lookup_host(url.host, url.port);
  }

  [[nodiscard]] dojio::Result<dojio::SharedValue<tls::Context>> shared_tls_context() {
    if (!tls_context) {
      auto created = tls::Context::create(options.ca_file, options.verify_peer);
      if (!created.has_value()) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
      }
      tls_context = std::move(*created);
    }
    return tls_context;
  }

  [[nodiscard]] dojio::Result<Connection> open_connection(const Url& url) {
    if (auto valid = validate_url_for_open(url); !valid.has_value()) {
      return tl::unexpected(valid.error());
    }
    auto endpoints = resolve_endpoints(url);
    if (!endpoints.has_value()) {
      return tl::unexpected(endpoints.error());
    }
    dojio::SharedValue<tls::Context> ctx;
    if (url.is_tls()) {
      auto shared = shared_tls_context();
      if (!shared.has_value()) {
        return tl::unexpected(shared.error());
      }
      ctx = std::move(*shared);
    }
    auto conn_impl = Connection::Impl::connect_impl(options, std::string{url.host.data(), url.host.size()}, url.port,
                                                    url.is_tls(), *endpoints, std::move(ctx));
    if (!conn_impl.has_value()) {
      return tl::unexpected(conn_impl.error());
    }
    return Connection{std::move(*conn_impl)};
  }

  /// Pops an alive idle connection for `key` from the pool under `pool_mutex`.
  /// Never suspends while holding `pool_mutex` or map iterators.
  [[nodiscard]] dojio::Result<std::optional<Connection>> acquire_pooled(const std::string& key) {
    std::optional<Connection> found;
    std::vector<Connection> dead;
    {
      auto guard = pool_mutex.lock();
      if (!guard.has_value()) {
        return tl::unexpected(guard.error());
      }
      if (auto it = idle.find(key); it != idle.end()) {
        while (!it->second.empty()) {
          Connection candidate = std::move(it->second.back());
          it->second.pop_back();
          idle_count -= 1;
          if (candidate.impl_ && candidate.impl_->peer_alive()) {
            found.emplace(std::move(candidate));
            break;
          }
          dead.push_back(std::move(candidate));
        }
        if (it->second.empty()) {
          idle.erase(it);
        }
      }
    }
    for (Connection& stale : dead) {
      static_cast<void>(stale.close());
    }
    return found;
  }

  /// Returns a healthy connection to the pool under `pool_mutex`, or closes it
  /// outside the lock when full or cancelled.
  void release_pooled(const std::string& key, Connection connection) {
    if (!connection.valid() || connection.impl_->has_pending_input() || dojio::effio::check_cancelled()) {
      static_cast<void>(connection.close());
      return;
    }
    bool stored = false;
    {
      auto guard = pool_mutex.lock();
      if (guard.has_value() && idle_count < options.max_idle_connections) {
        idle[key].push_back(std::move(connection));
        idle_count += 1;
        stored = true;
      }
    }
    if (!stored) {
      static_cast<void>(connection.close());
    }
  }

  ClientOptions options;
  std::optional<dns::Resolver> resolver;
  dojio::effio::Mutex resolver_mutex;
  dojio::SharedValue<tls::Context> tls_context;
  dojio::effio::Mutex pool_mutex;
  std::unordered_map<std::string, std::vector<Connection>, kiwaii::SipHash> idle;
  std::uint64_t idle_count = 0;
};

Client::Client(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Client::Client(Client&& other) noexcept = default;
Client& Client::operator=(Client&& other) noexcept = default;
Client::~Client() = default;

dojio::Result<Client> Client::create(ClientOptions options) {
  if (options.max_header_size == 0 || options.read_buffer_size < 512) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  return Client{std::make_unique<Impl>(std::move(options))};
}

const ClientOptions& Client::options() const noexcept {
  static const ClientOptions empty{};
  return impl_ ? impl_->options : empty;
}

dojio::Result<Connection> Client::open(const Url& url) {
  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  return kiwaii::detail::run_with_timeout(impl_->options.total_request_timeout,
                                          [&]() -> dojio::Result<Connection> { return impl_->open_connection(url); });
}

dojio::Result<Response> Client::send(ClientRequestBuilder request) {
  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  return kiwaii::detail::run_with_timeout(impl_->options.total_request_timeout,
                                          [&]() -> dojio::Result<Response> { return send_impl(std::move(request)); });
}

dojio::Result<Response> Client::send_impl(ClientRequestBuilder request) {
  struct FileBodyGuard {
    ClientRequestBuilder::Body& body;
    ~FileBodyGuard() {
      if (auto* file = std::get_if<MessageFileBody>(&body)) {
        if (file->descriptor) {
          kiwaii::detail::close_fd_safe(file->descriptor);
          file->descriptor = dojio::FileDescriptor{-1};
        }
      }
    }
  } file_guard{request.body};

  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  if (auto valid = validate_url_for_open(request.url); !valid.has_value()) {
    return tl::unexpected(valid.error());
  }
  if (auto valid = validate_request_for_send(request); !valid.has_value()) {
    return tl::unexpected(valid.error());
  }
  const std::string key = origin_key(std::string_view{request.url.host.data(), request.url.host.size()},
                                     request.url.port, request.url.is_tls());

  auto pooled = impl_->acquire_pooled(key);
  if (!pooled.has_value()) {
    return tl::unexpected(pooled.error());
  }
  std::optional<Connection> connection = std::move(*pooled);
  const bool reused = connection.has_value();
  if (!connection.has_value()) {
    auto opened = impl_->open_connection(request.url);
    if (!opened.has_value()) {
      return tl::unexpected(opened.error());
    }
    connection.emplace(std::move(*opened));
  }

  auto outcome = connection->impl_->exchange_pooled(request);
  if (!outcome.response.has_value() && reused && outcome.retryable_closed && !dojio::effio::check_cancelled()) {
    static_cast<void>(connection->close());
    connection.reset();
    auto fresh = impl_->open_connection(request.url);
    if (!fresh.has_value()) {
      return tl::unexpected(fresh.error());
    }
    connection.emplace(std::move(*fresh));
    outcome = connection->impl_->exchange_pooled(request);
  }

  if (!outcome.response.has_value()) {
    static_cast<void>(connection->close());
    return tl::unexpected(outcome.response.error());
  }

  impl_->release_pooled(key, std::move(*connection));
  return std::move(outcome.response);
}

dojio::Result<Response> Client::request(Method method, const Url& url, RequestOptions options) {
  return send(make_client_request(method, url, options));
}

dojio::Result<Response> Client::request(Method method, std::string_view url_text, RequestOptions options) {
  auto url = parse_url(url_text);
  if (!url.has_value()) {
    return tl::unexpected(url.error());
  }
  return request(method, *url, options);
}

} // namespace kiwaii::http
