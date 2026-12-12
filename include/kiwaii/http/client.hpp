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
/// NOT THREAD SAFE (the reactor is not): one HttpClient per reactor thread.

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <memory_resource>
#include <string>

#include <dojio/dojio_memory.hpp>
#include <dojio/result.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/http/message.hpp>
#include <kiwaii/http/url.hpp>
#include <kiwaii/tls/tls.hpp>

namespace kiwaii::http {

/// Tunables of an HttpClient.
struct ClientOptions {
  /// Maximum accepted size of one response head (status-line + header fields).
  /// Default 64 KiB.
  std::uint64_t max_header_size = 64 * 1024;
  /// Maximum accepted decoded body size (0 = unlimited); also bounds
  /// decompressed bodies.
  std::uint64_t max_body_size = 0;
  /// Advertise "Accept-Encoding: gzip, deflate" and transparently decode
  /// gzip/deflate responses.
  bool compression = true;
  /// Connect and inactivity timeout; on expiry pending requests fail with
  /// IoError{-ETIMEDOUT} and the connection is closed.
  std::chrono::milliseconds timeout{30000};
  /// Value of the automatic User-Agent header. Empty selects the library
  /// default, "Kiwaii-client/MAJOR.MINOR.PATCH".
  std::string user_agent;
  /// Size of the read buffer.
  std::uint32_t read_buffer_size = 16 * 1024;
  /// Connect with TLS (https). The peer certificate is verified against the
  /// system trust store and server_name.
  bool tls = false;
  /// Server name sent as SNI and checked against the certificate host names.
  /// Required when tls is true.
  std::string server_name;
  /// PEM CA bundle used as the TLS trust anchor; empty uses the system store.
  std::string ca_file;
  /// Verify the TLS peer certificate against the trust store and server_name.
  /// Set to false to accept any certificate, including a self-signed one
  /// (curl -k / --insecure). Default true.
  bool verify_peer = true;
  /// Memory resource backing the parsed response fields (status line, headers,
  /// body). Defaults to the process default resource.
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
};

/// Asynchronous HTTP/1.1 client on top of a dojio::RingEngine.
///
/// Usage: connect(endpoint, cb); once connected, call request(req, cb) as
/// often as wanted (pipelining); run the reactor. Responses are delivered to
/// the request callbacks in request order.
class HttpClient {
public:
  // The user-facing callbacks are type-erased with std::function at the API
  // boundary; the reactor itself is only ever handed concrete lambdas (dojio
  // rule #4: pass the lambda straight to submit).
  using ConnectCallback = std::function<void(dojio::Result<void>)>;
  using RequestCallback = std::function<void(dojio::Result<Response>)>;

  explicit HttpClient(dojio::RingEngine& reactor, ClientOptions options = {});
  ~HttpClient();

  HttpClient(const HttpClient&) = delete;
  HttpClient& operator=(const HttpClient&) = delete;

  /// Asynchronously connects to endpoint; the callback fires once with the outcome.
  void connect(dojio::Ipv4Endpoint endpoint, ConnectCallback callback);
  /// Queues a request. Host / User-Agent / Accept-Encoding / Connection /
  /// Content-Length defaults are filled in when absent. The callback fires
  /// with the response (Content-Encoding decoded when negotiated), in order.
  /// When the client is not connected the callback fires immediately with
  /// IoError{-ENOTCONN}.
  void request(Request request, RequestCallback callback);
  /// True between a successful connect and close().
  [[nodiscard]] bool is_open() const;
  /// Closes the connection (pending requests fail with Cancelled).
  void close();

private:
  struct State;
  // dojio::SharedValue (not std::shared_ptr) shares the connection state between
  // the reactor callbacks: a non-atomic, single-allocation shared owner.
  dojio::SharedValue<State> state_;
};

/// Builds a request for a parsed URL: sets method, target (path?query) and the
/// Host header. User-Agent / Accept-Encoding / Connection / Content-Length
/// defaults are added by HttpClient::request.
///
/// resource backs every dynamically allocated request field (target, headers,
/// body); it defaults to the process default resource.
[[nodiscard]] Request make_request(Method method, const Url& url, std::string_view body = {},
                                   std::string_view content_type = "text/plain; charset=utf-8",
                                   std::pmr::memory_resource* resource = std::pmr::get_default_resource());

} // namespace kiwaii::http
