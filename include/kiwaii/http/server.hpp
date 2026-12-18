// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Direct-style asynchronous HTTP/1.1 server built entirely on dojio::effio.
///
/// The server owns one listening socket and runs one fiber per accepted
/// connection. A request handler is a plain direct-style callable returning a
/// ServerResponseBuilder (or dojio::Result<ServerResponseBuilder>): it may itself perform
/// asynchronous file, socket or timer I/O through dojio::effio before
/// returning. There is no callback, no ResponseWriter and no lifecycle handle.
///
/// The server speaks HTTP/1.1 faithfully (RFC 9112 / RFC 9110): keep-alive,
/// ordered pipelining, Content-Length and chunked bodies, Expect: 100-continue,
/// request Content-Encoding decoding (opt-in), response compression
/// negotiation, streamed file/body responses, and strict rejection of
/// smuggling-prone messages (Transfer-Encoding + Content-Length, obs-fold,
/// conflicting Content-Length, missing Host).
///
/// Security limits (header/body size, pipeline buffering, timeouts, connection
/// cap) are enabled by default; a benchmark that controls its own peers can
/// disable the timers explicitly.
///
/// The calling thread must already run inside a dojio::effio fiber. One
/// HttpServer must only be used from its scheduler thread.

#include <bitset>
#include <chrono>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <string>
#include <type_traits>
#include <utility>

#include <dojio/dojio_memory.hpp>
#include <dojio/result.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/http/message.hpp>
#include <kiwaii/tls/tls.hpp>

namespace kiwaii::http {

class Router;
struct ServerConnection;

/// Tunables of an HttpServer.
struct ServerOptions {
  /// Flag bit positions packed in a std::bitset (no multiple bool members).
  static constexpr std::size_t k_decompress_requests = 0;
  static constexpr std::size_t k_compression = 1;
  static constexpr std::size_t k_reuse_port = 2;
  static constexpr std::size_t k_tcp_nodelay = 3;
  static constexpr std::size_t k_auto_date = 4;
  using Flags = std::bitset<5>;

  /// Maximum accepted size of one request head (request-line + header fields
  /// + terminating empty line), per request. Default 64 KiB. Over the limit
  /// the server answers 431 and closes the connection.
  std::uint64_t max_header_size = 64 * 1024;
  /// Maximum accepted decoded body size in bytes (0 = unlimited). Over the
  /// limit the server answers 413 and closes the connection. Default 16 MiB.
  std::uint64_t max_body_size = 16 * 1024 * 1024;
  /// Maximum accepted size of a decoded (decompressed) request body in bytes
  /// (0 = unlimited). Ignored when decompress_requests is false.
  std::uint64_t max_decompressed_request_body_size = 1 * 1024 * 1024;
  /// listen(2) backlog.
  std::int32_t backlog = 128;
  /// Size of one receive chunk per connection. Default 16 KiB.
  std::uint32_t read_buffer_size = 16 * 1024;
  /// Size of one chunk of a streamed file/body response. Default 256 KiB.
  std::uint64_t stream_chunk_size = 256 * 1024;
  /// Maximum number of concurrent connections. Default 1024.
  std::uint32_t max_connections = 1024;
  /// Maximum number of response bytes coalesced before flushing to the
  /// socket. Bounds memory use when a client pipelines many requests. Default
  /// 4 MiB.
  std::uint64_t max_output_buffer_size = 4 * 1024 * 1024;
  /// Bodies smaller than this are sent uncompressed even when accepted.
  std::uint64_t compression_min_size = 1024;
  /// zlib compression level (1-9).
  std::int32_t compression_level = 6;
  /// Idle keep-alive timeout; 0 disables it.
  std::chrono::milliseconds keep_alive_timeout{75000};
  /// Total time a client is given to deliver one request head, from the first
  /// byte of the head; 0 disables it.
  std::chrono::milliseconds header_read_timeout{10000};
  /// Window over which a body being received must make progress; 0 disables it.
  std::chrono::milliseconds body_read_timeout{20000};
  /// Minimum body read rate in bytes per second enforced over each
  /// body_read_timeout window; 0 disables the rate check.
  std::uint64_t min_body_read_rate = 4096;
  /// Timeout of one response write operation; 0 disables it.
  std::chrono::milliseconds write_timeout{30000};
  /// Value of the automatic Server response header.
  std::string server_name = "kiwaii/0.1";
  /// Upstream memory resource for per-connection request scratch pools and
  /// handler type erasure. Defaults to the process default resource.
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  /// Packed option flags; compression and TCP_NODELAY are on by default.
  Flags flags{(1ULL << k_compression) | (1ULL << k_tcp_nodelay) | (1ULL << k_auto_date)};

  /// Decode request bodies carrying Content-Encoding: gzip/deflate/x-gzip.
  /// Off by default: inflating a request body on the engine thread is a denial
  /// of service vector, so only a server that needs it should opt in.
  [[nodiscard]] bool decompress_requests() const noexcept { return flags.test(k_decompress_requests); }
  void set_decompress_requests(bool value) noexcept { flags.set(k_decompress_requests, value); }
  /// Negotiate gzip/deflate compression of responses via Accept-Encoding.
  [[nodiscard]] bool compression() const noexcept { return flags.test(k_compression); }
  void set_compression(bool value) noexcept { flags.set(k_compression, value); }
  /// Set SO_REUSEPORT on the listening socket (multi-engine, share-nothing setups).
  [[nodiscard]] bool reuse_port() const noexcept { return flags.test(k_reuse_port); }
  void set_reuse_port(bool value) noexcept { flags.set(k_reuse_port, value); }
  /// Disable Nagle's algorithm (TCP_NODELAY) on accepted connections.
  [[nodiscard]] bool tcp_nodelay() const noexcept { return flags.test(k_tcp_nodelay); }
  void set_tcp_nodelay(bool value) noexcept { flags.set(k_tcp_nodelay, value); }
  /// Automatically emit a Date response header when the handler did not set one.
  [[nodiscard]] bool auto_date() const noexcept { return flags.test(k_auto_date); }
  void set_auto_date(bool value) noexcept { flags.set(k_auto_date, value); }
};

/// Tunables of an HTTPS (TLS-enabled) HttpServer, extending ServerOptions with
/// certificate and TLS protocol settings. Defaults to TLS 1.3.
struct TlsServerOptions : ServerOptions {
  /// Path to a PEM certificate (or full certificate chain) file.
  std::string cert_file;
  /// Path to the matching PEM private key file.
  std::string key_file;
  /// In-memory PEM certificate (or full chain), used when cert_file is empty.
  std::string cert_pem;
  /// In-memory PEM private key, used when key_file is empty.
  std::string key_pem;
  /// Optional OpenSSL TLS 1.3 cipher suites list.
  std::string cipher_suites;
  /// Minimum TLS protocol version accepted by the server (default: TLS 1.3).
  tls::ProtocolVersion min_version = tls::ProtocolVersion::Tls1_3;
  /// Maximum TLS protocol version accepted by the server (default: TLS 1.3).
  tls::ProtocolVersion max_version = tls::ProtocolVersion::Tls1_3;
  /// Total time allowed for the TLS handshake to complete; 0 disables it.
  std::chrono::milliseconds handshake_timeout{10000};
};

namespace detail {

/// Type-erased per-request server handler: invoked once per complete request
/// and returning the response (possibly after suspending the fiber on
/// direct-style I/O). Concrete handlers are wrapped in a model so the server
/// never uses std::function.
struct RequestHandlerBase {
  RequestHandlerBase() = default;
  RequestHandlerBase(const RequestHandlerBase&) = delete;
  RequestHandlerBase& operator=(const RequestHandlerBase&) = delete;
  virtual ~RequestHandlerBase() = default;

  virtual dojio::Result<ServerResponseBuilder> call(const Request& request) = 0;
};

template <class Function> struct RequestHandlerModel final : RequestHandlerBase {
  explicit RequestHandlerModel(Function function) : function_(std::move(function)) {}

  dojio::Result<ServerResponseBuilder> call(const Request& request) override {
    using Return = std::decay_t<std::invoke_result_t<Function&, const Request&>>;
    if constexpr (std::is_same_v<Return, ServerResponseBuilder>) {
      return dojio::Result<ServerResponseBuilder>{function_(request)};
    } else {
      static_assert(std::is_same_v<Return, dojio::Result<ServerResponseBuilder>>,
                    "server handler must return ServerResponseBuilder or Result<ServerResponseBuilder>");
      return function_(request);
    }
  }

  Function function_;
};

/// Wraps function into a BoxPtr-allocated RequestHandlerBase allocated from resource.
template <class Function>
[[nodiscard]] dojio::BoxPtr<RequestHandlerBase> make_request_handler(std::pmr::memory_resource* resource,
                                                                     Function function) {
  std::pmr::polymorphic_allocator<RequestHandlerModel<Function>> allocator{resource};
  return dojio::BoxPtr<RequestHandlerModel<Function>>::make_with_allocator(allocator, std::move(function));
}

} // namespace detail

/// Direct-style HTTP/1.1 server. Move-only.
class HttpServer {
public:
  /// Creates the socket, binds and listens. The created handle owns the
  /// listening descriptor until serve() finishes (or the handle is destroyed
  /// inside a fiber). Returns an I/O error on failure.
  [[nodiscard]] static dojio::Result<HttpServer> listen(dojio::IpEndpoint endpoint, ServerOptions options = {});

  /// Overload for an IPv4 endpoint (convenience for the common case).
  [[nodiscard]] static dojio::Result<HttpServer> listen(dojio::Ipv4Endpoint endpoint, ServerOptions options = {}) {
    return listen(dojio::IpEndpoint{endpoint}, std::move(options));
  }
  /// Overload for an IPv6 endpoint.
  [[nodiscard]] static dojio::Result<HttpServer> listen(dojio::Ipv6Endpoint endpoint, ServerOptions options = {}) {
    return listen(dojio::IpEndpoint{endpoint}, std::move(options));
  }

  /// Creates the socket, binds, listens and configures a TLS context (TLS 1.3
  /// by default). Returns an error if the certificate/key configuration is
  /// invalid or binding fails.
  [[nodiscard]] static dojio::Result<HttpServer> listen_tls(dojio::IpEndpoint endpoint, TlsServerOptions options);

  /// Overload for an IPv4 TLS endpoint.
  [[nodiscard]] static dojio::Result<HttpServer> listen_tls(dojio::Ipv4Endpoint endpoint, TlsServerOptions options) {
    return listen_tls(dojio::IpEndpoint{endpoint}, std::move(options));
  }
  /// Overload for an IPv6 TLS endpoint.
  [[nodiscard]] static dojio::Result<HttpServer> listen_tls(dojio::Ipv6Endpoint endpoint, TlsServerOptions options) {
    return listen_tls(dojio::IpEndpoint{endpoint}, std::move(options));
  }

  HttpServer(HttpServer&& other) noexcept;
  HttpServer& operator=(HttpServer&& other) noexcept;
  HttpServer(const HttpServer&) = delete;
  HttpServer& operator=(const HttpServer&) = delete;
  ~HttpServer();

  /// Runs the accept loop and one fiber per connection until stop() or the
  /// surrounding structured scope is cancelled. handler is invoked as
  /// handler(const Request&) and must return ServerResponseBuilder or
  /// dojio::Result<ServerResponseBuilder>; it may suspend on direct-style I/O.
  template <class Handler> dojio::Result<void> serve(Handler&& handler) {
    static_assert(std::is_invocable_v<Handler&, const Request&>,
                  "server handler must be invocable as handler(const Request&)");
    using Return = std::decay_t<std::invoke_result_t<Handler&, const Request&>>;
    static_assert(std::is_same_v<Return, ServerResponseBuilder> ||
                      std::is_same_v<Return, dojio::Result<ServerResponseBuilder>>,
                  "server handler must return ServerResponseBuilder or Result<ServerResponseBuilder>");
    return serve_impl(detail::make_request_handler(resource(), std::forward<Handler>(handler)));
  }

  /// Serves a Router (defined in router.hpp after Router's definition).
  dojio::Result<void> serve(Router& router);

  /// Stops the accept loop and cancels the active connection fibers. Must be
  /// called from the scheduler thread; idempotent and safe before serve().
  void stop() noexcept;

  /// Actual bound port (useful when listening on port 0).
  [[nodiscard]] std::uint16_t port() const noexcept;
  /// Endpoint the server is bound to.
  [[nodiscard]] dojio::IpEndpoint endpoint() const noexcept;
  /// True when this server was created with listen_tls().
  [[nodiscard]] bool is_tls() const noexcept;

private:
  struct Impl;
  friend struct ServerConnection;
  explicit HttpServer(std::unique_ptr<Impl> impl);
  [[nodiscard]] std::pmr::memory_resource* resource() const noexcept;
  dojio::Result<void> serve_impl(dojio::BoxPtr<detail::RequestHandlerBase> handler);
  std::unique_ptr<Impl> impl_;
};

} // namespace kiwaii::http
