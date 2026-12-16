#include <kiwaii/http/client.hpp>

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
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
#include <kiwaii/tls/tls.hpp>

#include "../net_io.hpp"

namespace kiwaii::http {

namespace {

/// Appends the decimal representation of value to out.
void append_uint(std::string& out, std::uint64_t value) {
  char buf[20];
  const auto [end, ec] = std::to_chars(buf, buf + sizeof(buf), value);
  (void)ec;
  out.append(buf, static_cast<std::size_t>(end - buf));
}

/// Formats value into buf and returns the view.
std::string_view format_uint(char* buf, std::size_t size, std::uint64_t value) {
  const auto [end, ec] = std::to_chars(buf, buf + size, value);
  (void)ec;
  return std::string_view{buf, static_cast<std::size_t>(end - buf)};
}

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

/// Validates an authority host value constructed by a caller.
[[nodiscard]] bool valid_host(std::string_view host) {
  if (host.empty()) {
    return false;
  }
  for (const char c : host) {
    const auto u = static_cast<unsigned char>(c);
    const bool ok = (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || c == '.' ||
                    c == '-' || c == '_' || c == ':';
    if (!ok) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] dojio::Result<dojio::FileDescriptor> create_socket_for(const dojio::IpEndpoint& endpoint) {
  const auto make = [&](dojio::AddressFamily family) {
    return dojio::create_socket(family, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp,
                                dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
  };
  if (std::holds_alternative<dojio::Ipv4Endpoint>(endpoint)) {
    return make(dojio::AddressFamily::Inet);
  }
  return make(dojio::AddressFamily::Inet6);
}

void set_tcp_nodelay(std::int32_t fd) {
  const std::int32_t one = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
}

/// Origin identity of a pooled connection.
struct Origin {
  std::string key;
  std::string host;
  std::string host_header;
  std::uint16_t port = 80;
  bool tls = false;
};

[[nodiscard]] std::string origin_key(std::string_view host, std::uint16_t port, bool tls) {
  std::string key = tls ? "https://" : "http://";
  key.append(host.data(), host.size());
  key += ':';
  append_uint(key, port);
  return key;
}

void frame_chunk(std::string& out, std::string_view data) {
  if (data.empty()) {
    return;
  }
  char header[20];
  const auto [end, ec] = std::to_chars(header, header + sizeof(header), static_cast<std::uint64_t>(data.size()), 16);
  (void)ec;
  out.append(header, static_cast<std::size_t>(end - header));
  out += "\r\n";
  out.append(data.data(), data.size());
  out += "\r\n";
}

} // namespace

/// One connection's implementation: socket, TLS pump, buffers and parser.
struct Connection::Impl {
  Impl(const ClientOptions& opts, std::string host_name, std::uint16_t port_number, bool use_tls)
      : options(opts), host(std::move(host_name)), port(port_number), tls(use_tls),
        parser(std::make_unique<ResponseParser>(opts.max_header_size, opts.max_body_size, false, opts.resource,
                                                opts.resource)),
        rx(opts.read_buffer_size), tls_rx(opts.read_buffer_size) {
    plain_buf.resize(static_cast<std::size_t>(std::max<std::uint32_t>(opts.read_buffer_size, 512U)));
    host_header = host;
    const std::uint16_t default_port = tls ? 443 : 80;
    if (port != default_port) {
      host_header += ':';
      append_uint(host_header, port);
    }
  }

  ~Impl() { kiwaii::detail::close_fd_safe(fd); }

  Impl(const Impl&) = delete;
  Impl& operator=(const Impl&) = delete;

  [[nodiscard]] bool reusable() const noexcept { return fd && !broken && !server_close; }

  void serialize_into(std::string& out, const ClientRequestBuilder& request) {
    const ClientRequestDefaults defaults{host_header, options.user_agent, options.compression, true};
    serialize_request_into(out, request, defaults);
  }

  [[nodiscard]] dojio::Result<void> send_body_chunk(std::string_view data, bool chunked) {
    if (chunked) {
      wire.clear();
      frame_chunk(wire, data);
      return send_bytes(wire);
    }
    return send_bytes(data);
  }

  [[nodiscard]] dojio::Result<void> send_request_body(const ClientRequestBuilder::Body& body, bool chunked) {
    if (const auto* file = std::get_if<MessageFileBody>(&body)) {
      const dojio::FileDescriptor source = file->descriptor;
      if (!source) {
        if (file->size != 0) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
        }
        if (chunked) {
          wire = "0\r\n\r\n";
          return send_bytes(wire);
        }
        return {};
      }
      std::array<std::byte, 16 * 1024> buffer{};
      std::uint64_t offset = file->offset;
      std::uint64_t remaining = file->size;
      dojio::Result<void> result{};
      while (remaining > 0) {
        const std::uint64_t wanted = std::min<std::uint64_t>(remaining, buffer.size());
        auto read =
            dojio::effio::pread(source, offset, std::span<std::byte>{buffer.data(), static_cast<std::size_t>(wanted)});
        if (!read.has_value() || read->size == 0) {
          result = tl::unexpected(read.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : read.error());
          break;
        }
        const std::string_view chunk{reinterpret_cast<const char*>(buffer.data()),
                                     static_cast<std::size_t>(read->size)};
        auto sent = send_body_chunk(chunk, chunked);
        if (!sent.has_value()) {
          result = tl::unexpected(sent.error());
          break;
        }
        offset += read->size;
        remaining -= read->size;
      }
      kiwaii::detail::close_fd(source);
      if (!result.has_value()) {
        return result;
      }
      if (chunked) {
        wire = "0\r\n\r\n";
        return send_bytes(wire);
      }
      return {};
    }
    if (const auto* stream_ptr = std::get_if<dojio::BoxPtr<BodySource>>(&body)) {
      const dojio::BoxPtr<BodySource>& stream = *stream_ptr;
      if (!stream) {
        if (chunked) {
          wire = "0\r\n\r\n";
          return send_bytes(wire);
        }
        return {};
      }
      const std::optional<std::uint64_t> announced = stream->size();
      std::uint64_t written = 0;
      dojio::Result<void> result{};
      for (;;) {
        auto chunk = stream->next();
        if (!chunk.has_value()) {
          result = tl::unexpected(chunk.error());
          break;
        }
        if (chunk->empty()) {
          break;
        }
        const std::string_view data{reinterpret_cast<const char*>(chunk->data()), chunk->size()};
        if (announced.has_value() && written + static_cast<std::uint64_t>(data.size()) > *announced) {
          result = tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
          break;
        }
        auto sent = send_body_chunk(data, chunked);
        if (!sent.has_value()) {
          result = tl::unexpected(sent.error());
          break;
        }
        written += static_cast<std::uint64_t>(data.size());
      }
      if (!result.has_value()) {
        return result;
      }
      if (announced.has_value() && written != *announced) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
      }
      if (chunked) {
        wire = "0\r\n\r\n";
        return send_bytes(wire);
      }
      return {};
    }
    return {};
  }

  [[nodiscard]] dojio::Result<void> send_request(const ClientRequestBuilder& request) {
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
    return send_request_body(request.body, framing.chunked);
  }

  [[nodiscard]] dojio::Result<void> raw_tls_read(std::chrono::milliseconds timeout) {
    tls_rx.reset();
    auto received = kiwaii::detail::io_with_timeout(dojio::recv(fd, std::move(tls_rx)), timeout);
    if (!received.has_value()) {
      return tl::unexpected(received.error());
    }
    tls_rx = std::move(received->buffer);
    if (received->size == 0) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
    }
    tls_session->feed(std::span<const std::byte>{reinterpret_cast<const std::byte*>(tls_rx.data()),
                                                 static_cast<std::size_t>(received->size)});
    return {};
  }

  [[nodiscard]] dojio::Result<void> flush_tls_output(std::chrono::milliseconds timeout) {
    for (;;) {
      const std::uint64_t pending = tls_session->pending_output();
      if (pending == 0) {
        return {};
      }
      tls_out.resize(static_cast<std::size_t>(pending));
      const std::uint64_t drained =
          tls_session->drain_output(std::span<std::byte>{reinterpret_cast<std::byte*>(tls_out.data()), tls_out.size()});
      if (drained == 0) {
        return {};
      }
      auto sent =
          kiwaii::detail::send_all(fd, std::string_view{tls_out.data(), static_cast<std::size_t>(drained)}, timeout);
      if (!sent.has_value()) {
        return tl::unexpected(sent.error());
      }
    }
  }

  [[nodiscard]] dojio::Result<void> tls_connect() {
    tls_context = tls::Context::create(options.ca_file, options.verify_peer);
    if (!tls_context) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
    }
    auto session = tls::Session::create(*tls_context, host);
    if (!session.has_value()) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
    }
    tls_session = std::move(*session);
    const auto hs_budget = options.connect_timeout.count() > 0 ? options.connect_timeout : options.request_timeout;
    const bool has_deadline = hs_budget.count() > 0;
    const auto deadline =
        has_deadline ? std::chrono::steady_clock::now() + hs_budget : std::chrono::steady_clock::time_point{};
    auto remaining_timeout = [&]() -> dojio::Result<std::chrono::milliseconds> {
      if (!has_deadline) {
        return std::chrono::milliseconds{0};
      }
      const auto rem =
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
      if (rem.count() <= 0) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ETIMEDOUT}});
      }
      return rem;
    };
    for (;;) {
      auto rem = remaining_timeout();
      if (!rem.has_value()) {
        return tl::unexpected(rem.error());
      }
      const auto status = tls_session->handshake();
      switch (status) {
      case tls::Session::Status::Ok:
        if (options.verify_peer && !tls_session->verify_ok()) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EACCES}});
        }
        return {};
      case tls::Session::Status::WantWrite: {
        auto flushed = flush_tls_output(*rem);
        if (!flushed.has_value()) {
          return flushed;
        }
        break;
      }
      case tls::Session::Status::WantRead: {
        if (tls_session->pending_output() > 0) {
          auto flushed = flush_tls_output(*rem);
          if (!flushed.has_value()) {
            return flushed;
          }
          break;
        }
        auto raw = raw_tls_read(*rem);
        if (!raw.has_value()) {
          return tl::unexpected(raw.error());
        }
        break;
      }
      case tls::Session::Status::Closed:
      case tls::Session::Status::Error:
      default:
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
      }
    }
  }

  [[nodiscard]] dojio::Result<void> send_bytes(std::string_view data) {
    if (!tls_session) {
      return kiwaii::detail::send_all(fd, data, options.request_timeout);
    }
    std::uint64_t offset = 0;
    const std::uint64_t size = static_cast<std::uint64_t>(data.size());
    while (offset < size || tls_session->pending_output() > 0) {
      if (tls_session->pending_output() > 0) {
        auto flushed = flush_tls_output(options.request_timeout);
        if (!flushed.has_value()) {
          return flushed;
        }
        continue;
      }
      std::uint64_t written = 0;
      const auto status =
          tls_session->write(std::span<const std::byte>{reinterpret_cast<const std::byte*>(data.data()) + offset,
                                                        static_cast<std::size_t>(size - offset)},
                             written);
      offset += written;
      switch (status) {
      case tls::Session::Status::Ok:
        if (written == 0) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
        }
        break;
      case tls::Session::Status::WantWrite:
        break;
      case tls::Session::Status::WantRead: {
        auto raw = raw_tls_read(options.request_timeout);
        if (!raw.has_value()) {
          return tl::unexpected(raw.error());
        }
        break;
      }
      case tls::Session::Status::Closed:
      case tls::Session::Status::Error:
      default:
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
      }
    }
    return {};
  }

  /// Appends more decrypted bytes to input. Returns 1 on data, 0 on EOF,
  /// and an error code on failure.
  [[nodiscard]] dojio::Result<int> recv_more(std::chrono::milliseconds timeout) {
    if (!tls_session) {
      rx.reset();
      auto received = kiwaii::detail::io_with_timeout(dojio::recv(fd, std::move(rx)), timeout);
      if (!received.has_value()) {
        return tl::unexpected(received.error());
      }
      rx = std::move(received->buffer);
      if (received->size == 0) {
        return 0;
      }
      input.append(rx.data(), static_cast<std::size_t>(received->size));
      return 1;
    }
    const bool has_deadline = timeout.count() > 0;
    const auto deadline =
        has_deadline ? std::chrono::steady_clock::now() + timeout : std::chrono::steady_clock::time_point{};
    for (;;) {
      std::chrono::milliseconds rem = timeout;
      if (has_deadline) {
        rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (rem.count() <= 0) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ETIMEDOUT}});
        }
      }
      if (tls_session->pending_output() > 0) {
        auto flushed = flush_tls_output(rem);
        if (!flushed.has_value()) {
          return tl::unexpected(flushed.error());
        }
      }
      std::uint64_t produced = 0;
      const auto status = tls_session->read(
          std::span<std::byte>{reinterpret_cast<std::byte*>(plain_buf.data()), plain_buf.size()}, produced);
      if (produced > 0) {
        input.append(plain_buf.data(), static_cast<std::size_t>(produced));
        return 1;
      }
      switch (status) {
      case tls::Session::Status::Ok:
        break;
      case tls::Session::Status::WantWrite:
        break;
      case tls::Session::Status::WantRead: {
        auto raw = raw_tls_read(rem);
        if (!raw.has_value()) {
          if (kiwaii::detail::is_cancelled(raw.error()) || std::holds_alternative<dojio::Cancelled>(raw.error())) {
            return tl::unexpected(raw.error());
          }
          if (std::holds_alternative<dojio::IoError>(raw.error()) &&
              std::get<dojio::IoError>(raw.error()).value == -ECONNRESET) {
            return 0;
          }
          return tl::unexpected(raw.error());
        }
        break;
      }
      case tls::Session::Status::Closed:
        return 0;
      case tls::Session::Status::Error:
      default:
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
      }
    }
  }

  void compact_input() {
    if (input_pos >= input.size()) {
      input.clear();
      input_pos = 0;
    } else if (input_pos > 0) {
      input.erase(0, input_pos);
      input_pos = 0;
    }
  }

  [[nodiscard]] dojio::Result<void> decode_response(Response& response) {
    if (const auto ce = response.headers.get(header_names::content_encoding); ce.has_value() && !ce->empty()) {
      if (const auto encoding = parse_encoding(*ce); encoding.has_value() && *encoding != Encoding::Identity) {
        auto decoded = decompress(*encoding, response.body, options.max_decompressed_body_size);
        if (!decoded.has_value()) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
        }
        response.body = std::pmr::string{*decoded, options.resource};
        HeadersWriter rewritten{options.resource};
        for (const auto& [name, header_value] : response.headers) {
          if (!header_name_equals(name, header_names::content_encoding)) {
            rewritten.append(name, header_value);
          }
        }
        char len_buf[20];
        rewritten.set(header_names::content_length, format_uint(len_buf, sizeof(len_buf), response.body.size()));
        auto blob = rewritten.finalize();
        if (blob.has_value()) {
          auto reader = HeadersReader::create(std::move(*blob));
          if (reader.has_value()) {
            response.headers = std::move(*reader);
          }
        }
      }
    }
    if (!response.keep_alive()) {
      server_close = true;
    }
    return {};
  }

  [[nodiscard]] dojio::Result<Response> receive_response(Method method) {
    if (!fd || broken) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
    }
    parser->reset();
    parser->set_head_request(method == Method::Head);
    // Enforce an overall deadline across the entire response so a slow-drip
    // server cannot keep a client fiber pinned indefinitely.
    const bool has_deadline = options.request_timeout.count() > 0;
    const auto deadline = has_deadline ? std::chrono::steady_clock::now() + options.request_timeout
                                       : std::chrono::steady_clock::time_point{};
    for (;;) {
      const std::string_view remaining = std::string_view{input}.substr(input_pos);
      auto fed = parser->feed(remaining);
      input_pos += remaining.size() - fed.rest.size();
      switch (fed.step) {
      case ResponseParser::Step::NeedMore: {
        compact_input();
        std::chrono::milliseconds rem = options.request_timeout;
        if (has_deadline) {
          rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
          if (rem.count() <= 0) {
            broken = true;
            return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ETIMEDOUT}});
          }
        }
        auto more = recv_more(rem);
        if (!more.has_value()) {
          broken = true;
          return tl::unexpected(more.error());
        }
        if (*more == 0) {
          auto eof = parser->feed_eof();
          if (eof.step == ResponseParser::Step::Message) {
            Response response = parser->take_response();
            parser->reset();
            auto decoded = decode_response(response);
            if (!decoded.has_value()) {
              broken = true;
              return tl::unexpected(decoded.error());
            }
            return response;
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
      case ResponseParser::Step::Message: {
        Response response = parser->take_response();
        parser->reset();
        compact_input();
        auto decoded = decode_response(response);
        if (!decoded.has_value()) {
          broken = true;
          return tl::unexpected(decoded.error());
        }
        return response;
      }
      }
    }
  }

  ClientOptions options;
  std::string host;
  std::string host_header;
  std::uint16_t port = 80;
  bool tls = false;
  bool server_close = false;
  bool broken = false;
  dojio::FileDescriptor fd{-1};
  dojio::SharedValue<tls::Context> tls_context;
  std::unique_ptr<tls::Session> tls_session;
  std::unique_ptr<ResponseParser> parser;
  kiwaii::detail::IoBuffer rx;
  kiwaii::detail::IoBuffer tls_rx;
  std::string plain_buf;
  std::string tls_out;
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

dojio::Result<Connection> Connection::connect_new(const ClientOptions& options, std::string host, std::uint16_t port,
                                                  bool tls, const std::vector<dojio::IpEndpoint>& endpoints) {
  auto impl = std::make_unique<Impl>(options, std::move(host), port, tls);
  dojio::ErrorCode last_error{dojio::IoError{-EINVAL}};
  bool connected = false;
  for (const auto& endpoint : endpoints) {
    auto sock = create_socket_for(endpoint);
    if (!sock.has_value()) {
      last_error = sock.error();
      continue;
    }
    const dojio::FileDescriptor candidate = *sock;
    if (options.tcp_nodelay) {
      set_tcp_nodelay(candidate.value());
    }
    auto result = std::visit(
        [&](const auto& ep) {
          return kiwaii::detail::io_with_timeout(dojio::connect(candidate, ep), options.connect_timeout);
        },
        endpoint);
    if (!result.has_value()) {
      last_error = result.error();
      kiwaii::detail::close_fd(candidate);
      continue;
    }
    impl->fd = candidate;
    connected = true;
    break;
  }
  if (!connected) {
    return tl::unexpected(last_error);
  }
  if (tls) {
    auto handshake = impl->tls_connect();
    if (!handshake.has_value()) {
      kiwaii::detail::close_fd(impl->fd);
      impl->fd = dojio::FileDescriptor{-1};
      return tl::unexpected(handshake.error());
    }
  }
  return Connection{std::move(impl)};
}

bool Connection::valid() const noexcept { return impl_ && impl_->reusable(); }

dojio::Result<void> Connection::close() {
  if (!impl_) {
    return {};
  }
  impl_->broken = true;
  impl_->tls_session.reset();
  if (impl_->fd) {
    auto closed = dojio::effio::close(impl_->fd);
    impl_->fd = dojio::FileDescriptor{-1};
    if (!closed.has_value()) {
      return tl::unexpected(closed.error());
    }
  }
  return {};
}

dojio::Result<void> Connection::send(ClientRequestBuilder request) {
  if (!impl_ || !impl_->fd || impl_->broken) {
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
  return impl_->receive_response(request_method);
}

dojio::Result<Response> Connection::exchange(ClientRequestBuilder request) {
  const Method method = request.method;
  auto sent = send(std::move(request));
  if (!sent.has_value()) {
    return tl::unexpected(sent.error());
  }
  return receive(method);
}

dojio::Result<std::vector<Response>> Connection::pipeline(const std::vector<ClientRequestBuilder>& requests) {
  if (!impl_ || !impl_->fd || impl_->broken) {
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
    auto guard = resolver_mutex.lock();
    if (!resolver.has_value()) {
      auto created = dns::Resolver::create(options.resolver);
      if (!created.has_value()) {
        return tl::unexpected(created.error());
      }
      resolver.emplace(std::move(*created));
    }
    return resolver->lookup_host(url.host, url.port);
  }

  [[nodiscard]] dojio::Result<Connection> open_connection(const Url& url) {
    if (auto valid = validate_url_for_open(url); !valid.has_value()) {
      return tl::unexpected(valid.error());
    }
    auto endpoints = resolve_endpoints(url);
    if (!endpoints.has_value()) {
      return tl::unexpected(endpoints.error());
    }
    return Connection::connect_new(options, std::string{url.host.data(), url.host.size()}, url.port, url.is_tls(),
                                   *endpoints);
  }

  ClientOptions options;
  std::optional<dns::Resolver> resolver;
  dojio::effio::Mutex resolver_mutex;
  std::unordered_map<std::string, std::vector<Connection>> idle;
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
  return impl_->open_connection(url);
}

dojio::Result<Response> Client::send(ClientRequestBuilder request) {
  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  if (auto valid = validate_url_for_open(request.url); !valid.has_value()) {
    return tl::unexpected(valid.error());
  }
  if (!valid_request_target(request.url.target)) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  const std::string key = origin_key(std::string_view{request.url.host.data(), request.url.host.size()},
                                     request.url.port, request.url.is_tls());
  std::optional<Connection> connection;
  if (auto it = impl_->idle.find(key); it != impl_->idle.end()) {
    while (!it->second.empty()) {
      Connection candidate = std::move(it->second.back());
      it->second.pop_back();
      impl_->idle_count -= 1;
      if (candidate.valid()) {
        connection.emplace(std::move(candidate));
        break;
      }
      static_cast<void>(candidate.close());
    }
    if (it->second.empty()) {
      impl_->idle.erase(it);
    }
  }
  if (!connection.has_value()) {
    auto opened = impl_->open_connection(request.url);
    if (!opened.has_value()) {
      return tl::unexpected(opened.error());
    }
    connection.emplace(std::move(*opened));
  }
  auto response = connection->exchange(std::move(request));
  if (!response.has_value()) {
    static_cast<void>(connection->close());
    return tl::unexpected(response.error());
  }
  if (connection->valid() && impl_->idle_count < impl_->options.max_idle_connections) {
    impl_->idle[key].push_back(std::move(*connection));
    impl_->idle_count += 1;
  } else {
    static_cast<void>(connection->close());
  }
  return response;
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
