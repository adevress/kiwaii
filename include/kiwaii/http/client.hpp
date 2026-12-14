#pragma once

/// Asynchronous HTTP/1.1 client built entirely on dojio (io_uring): one
/// dojio::RingEngine drives the connection with non-blocking operations only.
///
/// The client speaks HTTP/1.1 (RFC 9112 / RFC 9110): keep-alive (one request in
/// flight per connection, the connection returned to the pool for reuse),
/// Content-Length and chunked bodies, read-until-close responses, transparent
/// gzip/deflate decoding of responses, and Expect-free request sending with
/// Content-Length or chunked framing.
///
/// The API is value based and follows the dojio operation model:
///  - HttpSessionCache::make() builds a shared, pimpl session cache (the
///    connection pool, plus the DNS resolver cache it resolves through);
///  - prepare_http_request() builds a request value;
///  - submit(engine, request, cache, callback) drives it; the callback is
///    invoked as callback(dojio::RingEngine&, dojio::Result<Response>,
///    HttpSessionCache).
///
/// The cache holds no reference to itself: a submit() creates one independent
/// per-request state that keeps the cache alive while its operations are in
/// flight. Each request owns a 16 KiB monotonic scratch arena that backs its
/// transient header parsing; the response fields are allocated from the cache
/// resource so they outlive the request.
///
/// NOT THREAD SAFE (the reactor is not): one cache per reactor thread.

#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <dojio/dojio_memory.hpp>
#include <dojio/operation_id.hpp>
#include <dojio/result.hpp>
#include <dojio/ring_engine.hpp>

#include <kiwaii/detail/callback.hpp>
#include <kiwaii/dns/resolver.hpp>
#include <kiwaii/http/message.hpp>
#include <kiwaii/http/url.hpp>

namespace kiwaii::client {

/// Tunables of an HttpSessionCache.
struct SessionCacheOptions {
  /// Maximum number of pooled connections kept across origins.
  std::uint64_t max_connections = 64;
  /// Connect and inactivity timeout; on expiry pending requests fail with
  /// IoError{-ETIMEDOUT} and the connection is closed.
  std::chrono::milliseconds timeout{30000};
  /// Maximum accepted size of one response head (status-line + header fields).
  std::uint64_t max_header_size = 64 * 1024;
  /// Maximum accepted decoded body size (0 = unlimited).
  std::uint64_t max_body_size = 16 * 1024 * 1024;
  /// Value of the automatic User-Agent header.
  std::string user_agent = "kiwaii-http-client/0.1";
  /// Size of the per-connection read buffer.
  std::uint32_t read_buffer_size = 16 * 1024;
  /// PEM CA bundle used as the TLS trust anchor; empty uses the system store.
  std::string ca_file;
  /// Advertise "Accept-Encoding: gzip, deflate" and decode gzip/deflate responses.
  bool compression = true;
  /// Verify the TLS peer certificate against the trust store and server name.
  bool verify_peer = true;
  /// Disable Nagle's algorithm (TCP_NODELAY) on the connections.
  bool tcp_nodelay = true;
  /// Upstream resource of the cache's local pool; the pool is the fallback of
  /// every per-request 16 KiB scratch arena. Its own fallback is the global
  /// allocator. It must outlive the engine: a pending reactor callback may hold
  /// the last reference to the cache.
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
};

/// Options of one prepared HTTP request.
struct HttpRequestOptions {
  /// Request body (empty for a body-less request).
  std::string_view body{};
  /// Content-Type set when the body is not empty.
  std::string_view content_type = "application/octet-stream";
  /// Memory resource backing every dynamically allocated request field (target,
  /// headers, body) and the completion callback.
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
};

namespace detail {

/// Type-erased completion of one client request (dojio::Result<Response>).
using HttpResponseCallback = kiwaii::detail::Callback<dojio::Result<http::Response>>;

} // namespace detail

/// A prepared HTTP request: method, parsed URL, body and the header builder the
/// caller may add fields to before submitting.
struct PreparedHttpRequest {
  http::Method method = http::Method::Get;
  http::Url url;
  http::HeadersWriter headers;
  std::pmr::string body;
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  using result_value = http::Response;
  using result = dojio::Result<result_value>;

  PreparedHttpRequest() = default;
  /// Constructs an empty request whose fields are allocated with resource (a
  /// named constructor is needed: a move assignment would not preserve it).
  explicit PreparedHttpRequest(std::pmr::memory_resource* resource)
      : url(resource), headers(resource), body(resource), resource(resource) {}

  /// First header value with the given name, if any.
  [[nodiscard]] std::optional<std::string_view> header(std::string_view name) const { return headers.get(name); }
};

/// Shared, pimpl HTTP session cache: the pooled connections and the DNS
/// resolver cache they resolve through. Copies share the same cache; the last
/// one destroys it.
class HttpSessionCache {
public:
  HttpSessionCache();
  HttpSessionCache(const HttpSessionCache& other);
  HttpSessionCache(HttpSessionCache&& other) noexcept;
  HttpSessionCache& operator=(const HttpSessionCache& other);
  HttpSessionCache& operator=(HttpSessionCache&& other) noexcept;
  ~HttpSessionCache();

  /// Builds a session cache. resolver defaults to a fresh DNS cache built with
  /// the default ResolverCacheOptions.
  [[nodiscard]] static HttpSessionCache make(SessionCacheOptions options = {},
                                             dns::ResolverCache resolver = dns::ResolverCache::make());

  /// True when the cache is usable (it owns an implementation).
  [[nodiscard]] bool valid() const noexcept;

  /// Sends request through the pool and fires callback with the response. The
  /// callback is invoked as callback(RingEngine&, dojio::Result<Response>,
  /// HttpSessionCache).
  template <class Callback>
  dojio::OperationId submit(dojio::RingEngine& engine, PreparedHttpRequest request, Callback callback) const {
    static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, PreparedHttpRequest::result, HttpSessionCache>,
                  "callback must be invocable as callback(RingEngine&, Result<Response>, HttpSessionCache)");
    auto adapted = kiwaii::detail::make_callback<PreparedHttpRequest::result>(
        request.resource, [callback = std::move(callback), cache = *this](dojio::RingEngine& ring,
                                                                          PreparedHttpRequest::result result) mutable {
          callback(ring, std::move(result), cache);
        });
    return send(engine, std::move(request), std::move(adapted));
  }

private:
  struct Impl;
  explicit HttpSessionCache(dojio::SharedValue<Impl> impl);

  /// Enqueues one request on the pooled connection of its origin. Defined in
  /// the library (the pimpl is incomplete here).
  dojio::OperationId send(dojio::RingEngine& engine, PreparedHttpRequest request,
                          dojio::BoxPtr<detail::HttpResponseCallback> callback) const;

  dojio::SharedValue<Impl> impl_;
};

/// Submits request through cache. The callback is invoked as
/// callback(RingEngine&, dojio::Result<Response>, HttpSessionCache). Found by
/// ADL on the PreparedHttpRequest / HttpSessionCache arguments.
///
/// Returns k_invalid_operation_id: the send may begin with an asynchronous DNS
/// resolve and spans several reactor operations, so it is not cancellable as a
/// single operation id.
template <class Callback>
dojio::OperationId submit(dojio::RingEngine& engine, PreparedHttpRequest request, HttpSessionCache cache,
                          Callback callback) {
  return cache.submit(engine, std::move(request), std::move(callback));
}

/// Builds a prepared request for method / url. The URL's Host field and the
/// body are filled from url and options; the client adds the remaining defaults
/// (User-Agent, Accept-Encoding, Connection, Content-Length) when sending.
[[nodiscard]] PreparedHttpRequest prepare_http_request(http::Method method, http::Url url,
                                                       HttpRequestOptions options = {});

} // namespace kiwaii::client
