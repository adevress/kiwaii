#pragma once

/// Asynchronous HTTP/1.1 client built entirely on dojio (io_uring): one
/// dojio::RingEngine drives the connection with non-blocking operations only.
///
/// The client speaks HTTP/1.1 (RFC 9112 / RFC 9110): keep-alive, pipelined
/// requests with responses delivered in order, Content-Length and chunked
/// bodies, read-until-close responses, transparent gzip/deflate decoding of
/// responses, and Expect-free request sending with Content-Length or chunked
/// framing.
///
/// The primary API follows the dojio operation model:
///  - prepare_tcp_stream() / prepare_tls_stream() / prepare_request() build
///    value operations;
///  - submit(engine, operation, callback) drives them; the callback is invoked
///    as callback(dojio::RingEngine&, dojio::Result<...>).
/// ClientConnection (an alias of HttpClient) is the session handle passed to the
/// request submit; it owns the connection state through a dojio::SharedValue.
///
/// NOT THREAD SAFE (the reactor is not): one connection per reactor thread.

#include <bitset>
#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <string>
#include <utility>

#include <tl/expected.hpp>

#include <dojio/dojio_memory.hpp>
#include <dojio/operation_id.hpp>
#include <dojio/result.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/detail/callback.hpp>
#include <kiwaii/http/message.hpp>
#include <kiwaii/http/url.hpp>
#include <kiwaii/tls/tls.hpp>

namespace kiwaii::http {

/// Tunables of a client connection.
struct ClientOptions {
  /// Flag bit positions packed in a std::bitset (no multiple bool members).
  static constexpr std::size_t k_compression = 0;
  static constexpr std::size_t k_tls = 1;
  static constexpr std::size_t k_verify_peer = 2;
  static constexpr std::size_t k_tcp_nodelay = 3;
  using Flags = std::bitset<4>;

  /// Maximum accepted size of one response head (status-line + header fields).
  /// Default 64 KiB.
  std::uint64_t max_header_size = 64 * 1024;
  /// Maximum accepted decoded body size (0 = unlimited); also bounds
  /// decompressed bodies. Default 16 MiB: an unbounded default would let a
  /// server (or a gzip bomb) grow the client buffer without bound.
  std::uint64_t max_body_size = 16 * 1024 * 1024;
  /// Connect and inactivity timeout; on expiry pending requests fail with
  /// IoError{-ETIMEDOUT} and the connection is closed.
  std::chrono::milliseconds timeout{30000};
  /// Value of the automatic User-Agent header. Empty selects the library
  /// default, "Kiwaii-client/MAJOR.MINOR.PATCH".
  std::string user_agent;
  /// Size of the read buffer.
  std::uint32_t read_buffer_size = 16 * 1024;
  /// Server name sent as SNI and checked against the certificate host names.
  /// Required when tls is true.
  std::string server_name;
  /// PEM CA bundle used as the TLS trust anchor; empty uses the system store.
  std::string ca_file;
  /// Memory resource backing the parsed response fields (status line, headers,
  /// body). Defaults to the process default resource.
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  /// Packed option flags; compression, peer verification and TCP_NODELAY are on
  /// by default.
  Flags flags{(1ULL << k_compression) | (1ULL << k_verify_peer) | (1ULL << k_tcp_nodelay)};

  /// Advertise "Accept-Encoding: gzip, deflate" and transparently decode
  /// gzip/deflate responses.
  [[nodiscard]] bool compression() const noexcept { return flags.test(k_compression); }
  void set_compression(bool value) noexcept { flags.set(k_compression, value); }
  /// Connect with TLS (https). The peer certificate is verified against the
  /// system trust store and server_name.
  [[nodiscard]] bool tls() const noexcept { return flags.test(k_tls); }
  void set_tls(bool value) noexcept { flags.set(k_tls, value); }
  /// Verify the TLS peer certificate against the trust store and server_name.
  /// Set to false to accept any certificate, including a self-signed one
  /// (curl -k / --insecure). Default true.
  [[nodiscard]] bool verify_peer() const noexcept { return flags.test(k_verify_peer); }
  void set_verify_peer(bool value) noexcept { flags.set(k_verify_peer, value); }
  /// Disable Nagle's algorithm (TCP_NODELAY) on the connection. On by default:
  /// Nagle + delayed ACK adds ~40 ms stalls to small HTTP requests.
  [[nodiscard]] bool tcp_nodelay() const noexcept { return flags.test(k_tcp_nodelay); }
  void set_tcp_nodelay(bool value) noexcept { flags.set(k_tcp_nodelay, value); }
};

namespace detail {

/// Type-erased completion of a connect / TLS handshake (dojio::Result<void>).
using ConnectCallback = kiwaii::detail::Callback<dojio::Result<void>>;
/// Type-erased completion of a request (dojio::Result<Response>).
using ResponseCallback = kiwaii::detail::Callback<dojio::Result<Response>>;

} // namespace detail

/// Asynchronous HTTP/1.1 client connection on top of a dojio::RingEngine.
///
/// The class is both the session handle of the operation API (alias
/// ClientConnection) and a directly usable connection object. Every callback is
/// a dojio::BoxPtr-allocated concrete lambda (dojio rule #4): the class never
/// uses std::function.
class HttpClient {
public:
  explicit HttpClient(dojio::RingEngine& reactor, ClientOptions options = {});
  ~HttpClient();

  HttpClient(HttpClient&& other) noexcept;
  HttpClient& operator=(HttpClient&& other) noexcept;
  HttpClient(const HttpClient&) = delete;
  HttpClient& operator=(const HttpClient&) = delete;

  /// Asynchronously connects to endpoint; the callback fires once with the
  /// outcome. Returns the underlying dojio connect operation id.
  dojio::OperationId connect(dojio::Ipv4Endpoint endpoint, dojio::BoxPtr<detail::ConnectCallback> callback) const;

  /// Upgrades an already connected plain session to TLS: runs the handshake and
  /// fires the callback once it completed. server_name / ca_file / verify_peer
  /// are taken from options.
  dojio::OperationId start_tls(dojio::SharedValue<tls::Context> context, ClientOptions options,
                               dojio::BoxPtr<detail::ConnectCallback> callback) const;

  /// Queues a request. Host / User-Agent / Accept-Encoding / Connection /
  /// Content-Length defaults are filled in when absent. The callback fires
  /// with the response (Content-Encoding decoded when negotiated), in order.
  dojio::OperationId request(Request request, dojio::BoxPtr<detail::ResponseCallback> callback) const;

  /// True between a successful connect and close().
  [[nodiscard]] bool is_open() const;
  /// Closes the connection (pending requests fail with Cancelled).
  void close() const;

  /// Returns another handle sharing this connection's state (a dojio::SharedValue
  /// copy). Used by submit() to hand the live session back through the callback.
  [[nodiscard]] HttpClient share() const;

private:
  struct State;
  explicit HttpClient(dojio::SharedValue<State> state);
  dojio::SharedValue<State> state_;
};

/// Session handle of the operation API: the client connection passed to
/// submit(engine, connection, prepare_request(...), callback).
using ClientConnection = HttpClient;

/// Operation establishing a plain TCP HTTP/1.1 connection. Its result is the
/// live ClientConnection.
struct TcpStreamOp {
  dojio::Ipv4Endpoint endpoint{};
  ClientOptions options{};
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  using result_value = ClientConnection;
  using result = dojio::Result<result_value>;
};

/// Builds a TcpStreamOp connecting to endpoint. resource backs every callback
/// the operation allocates.
[[nodiscard]] TcpStreamOp prepare_tcp_stream(dojio::Ipv4Endpoint endpoint, ClientOptions options = {},
                                             std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Operation upgrading an existing plain connection to TLS. Its result is the
/// same connection, handshake completed.
struct TlsStreamOp {
  ClientConnection stream;
  dojio::SharedValue<tls::Context> context;
  ClientOptions options{};
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  using result_value = ClientConnection;
  using result = dojio::Result<result_value>;
};

/// Builds a TlsStreamOp running the TLS handshake over stream (which must be
/// connected already).
[[nodiscard]] TlsStreamOp prepare_tls_stream(ClientConnection stream, dojio::SharedValue<tls::Context> context,
                                             ClientOptions options = {},
                                             std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Operation sending one request on a ClientConnection and reading its
/// response.
struct RequestOp {
  Request request;
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  using result_value = Response;
  using result = dojio::Result<result_value>;
};

/// Builds a RequestOp. resource backs the response callback and, through the
/// request's own resource, the parsed response fields.
[[nodiscard]] RequestOp prepare_request(Request request,
                                        std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Submits a TCP connect operation. The callback is invoked as
/// callback(RingEngine&, dojio::Result<ClientConnection>).
template <class Callback> dojio::OperationId submit(dojio::RingEngine& engine, TcpStreamOp op, Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, TcpStreamOp::result>,
                "callback must be invocable as callback(RingEngine&, Result<ClientConnection>)");
  ClientConnection connection{engine, op.options};
  auto adapted = kiwaii::detail::make_callback<dojio::Result<void>>(
      op.resource, [shared = connection.share(), callback = std::move(callback)](dojio::RingEngine& ring,
                                                                                 dojio::Result<void> outcome) mutable {
        if (outcome.has_value()) {
          callback(ring, TcpStreamOp::result{std::move(shared)});
        } else {
          callback(ring, TcpStreamOp::result{tl::unexpected(outcome.error())});
        }
      });
  return connection.connect(op.endpoint, std::move(adapted));
}

/// Submits a TLS handshake operation over an existing plain connection.
template <class Callback> dojio::OperationId submit(dojio::RingEngine& engine, TlsStreamOp op, Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, TlsStreamOp::result>,
                "callback must be invocable as callback(RingEngine&, Result<ClientConnection>)");
  (void)engine;
  ClientConnection connection = std::move(op.stream);
  auto adapted = kiwaii::detail::make_callback<dojio::Result<void>>(
      op.resource, [shared = connection.share(), callback = std::move(callback)](dojio::RingEngine& ring,
                                                                                 dojio::Result<void> outcome) mutable {
        if (outcome.has_value()) {
          callback(ring, TlsStreamOp::result{std::move(shared)});
        } else {
          callback(ring, TlsStreamOp::result{tl::unexpected(outcome.error())});
        }
      });
  return connection.start_tls(std::move(op.context), op.options, std::move(adapted));
}

/// Submits one request on connection. The callback is invoked as
/// callback(RingEngine&, dojio::Result<Response>).
template <class Callback>
dojio::OperationId submit(dojio::RingEngine& engine, const ClientConnection& connection, RequestOp op,
                          Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, RequestOp::result>,
                "callback must be invocable as callback(RingEngine&, Result<Response>)");
  (void)engine;
  auto adapted = kiwaii::detail::make_callback<dojio::Result<Response>>(op.resource, std::move(callback));
  return connection.request(std::move(op.request), std::move(adapted));
}

/// Builds a request for a parsed URL: sets method, target (path?query) and the
/// Host header. User-Agent / Accept-Encoding / Connection / Content-Length
/// defaults are added by the client.
///
/// resource backs every dynamically allocated request field (target, headers,
/// body); it defaults to the process default resource.
[[nodiscard]] Request make_request(Method method, const Url& url, std::string_view body = {},
                                   std::string_view content_type = "text/plain; charset=utf-8",
                                   std::pmr::memory_resource* resource = std::pmr::get_default_resource());

} // namespace kiwaii::http
