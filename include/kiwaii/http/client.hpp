#pragma once

/// Asynchronous HTTP/1.1 client built entirely on dojio (io_uring): one
/// dojio::RingEngine drives every connection with non-blocking operations only.
///
/// The client speaks HTTP/1.1 (RFC 9112 / RFC 9110): keep-alive, pipelined
/// requests with responses delivered in order, Content-Length and chunked
/// bodies, read-until-close responses, transparent gzip/deflate decoding of
/// responses, and Expect-free request sending with Content-Length or chunked
/// framing. Host names are resolved through the asynchronous DNS resolver.
///
/// The API follows the dojio operation model and keeps no OO session object on
/// the caller side:
///  - HttpSessionCache is a shared value (pimpl hidden) holding the per-origin
///    sessions and its allocator; it owns no engine, no callback and no
///    reference to itself;
///  - prepare_http_request() builds the immutable description of one request;
///  - submit(engine, request, cache, callback) runs it; the callback is invoked
///    as callback(RingEngine&, Result<HttpResponse>, HttpSessionCache).
///
/// NOT THREAD SAFE (the reactor is not): one cache / request per reactor thread.

#include <bitset>
#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include <tl/expected.hpp>

#include <dojio/dojio_memory.hpp>
#include <dojio/operation_id.hpp>
#include <dojio/result.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/detail/callback.hpp>
#include <kiwaii/detail/request_state.hpp>
#include <kiwaii/dns/resolver.hpp>
#include <kiwaii/http/message.hpp>
#include <kiwaii/http/url.hpp>

namespace kiwaii::http {

namespace detail {
struct HttpSessionCacheAccess;
} // namespace detail

/// Tunables of an HttpSessionCache.
struct SessionCacheOptions {
  /// Maximum number of origins whose session is kept alive (default 32). A new
  /// origin evicts a closed session, then the oldest idle one.
  std::uint64_t max_sessions = 32;
  /// Idle time after which a keep-alive session may be evicted.
  std::chrono::milliseconds idle_timeout{60000};
  /// Size of every io_uring registered buffer slot used for the network I/O of
  /// the sessions (receive, send and TLS buffers). Default 64 KiB.
  std::uint64_t buffer_size = 64 * 1024;
  /// Number of slots of the shared io_uring registered buffer pool. The send and
  /// receive buffers of every session are borrowed from it. Default 256
  /// (16 MiB of registered memory with the default buffer_size).
  std::uint64_t buffer_count = 256;
  /// Memory resource backing the cache (the local pool falls back to it).
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
};

/// Shared cache of per-origin HTTP sessions.
///
/// The implementation is hidden (pimpl) and held by a dojio::SharedValue: copies
/// of an HttpSessionCache share the same sessions. The cache stores sessions,
/// their allocator, the DNS resolver cache and its bounds; it never references an
/// engine, a request or itself.
class HttpSessionCache {
public:
  /// Creates an empty cache. resolver_cache is used to resolve the host names of
  /// the submitted requests (a default cache is created when omitted).
  [[nodiscard]] static HttpSessionCache make(SessionCacheOptions options = {},
                                             dns::ResolverCache resolver_cache = dns::ResolverCache{});

  HttpSessionCache();
  HttpSessionCache(HttpSessionCache&& other) noexcept;
  HttpSessionCache& operator=(HttpSessionCache&& other) noexcept;
  HttpSessionCache(const HttpSessionCache& other) noexcept;
  HttpSessionCache& operator=(const HttpSessionCache& other) noexcept;
  ~HttpSessionCache();

  /// True when the cache handle is bound to an implementation.
  [[nodiscard]] bool valid() const noexcept;

  /// Number of cached sessions.
  [[nodiscard]] std::uint64_t session_count() const;
  /// Maximum number of cached sessions.
  [[nodiscard]] std::uint64_t max_sessions() const;
  /// Size of one io_uring registered network buffer slot.
  [[nodiscard]] std::uint64_t buffer_size() const;
  /// Number of slots of the io_uring registered buffer pool.
  [[nodiscard]] std::uint64_t buffer_count() const;
  /// Memory resource used by the cache allocator.
  [[nodiscard]] std::pmr::memory_resource* resource() const;
  /// The DNS cache used by this session cache.
  [[nodiscard]] dns::ResolverCache resolver_cache() const;

  /// Closes and removes every cached session.
  void close_all();

  struct Impl; // hidden implementation

private:
  friend struct detail::HttpSessionCacheAccess;
  explicit HttpSessionCache(dojio::SharedValue<Impl> impl);

  dojio::SharedValue<Impl> impl_;
};

/// Tunables of one HTTP request.
///
/// The connection-level fields (timeout, max_header_size, max_body_size,
/// verify_peer, ca_file, server_name, dns) are applied when the session for the
/// request origin is created: later requests to the same origin reuse that
/// session and inherit the options of the first one.
struct RequestOptions {
  /// Flag bit positions packed in a std::bitset (no multiple bool members).
  static constexpr std::size_t k_compression = 0;
  static constexpr std::size_t k_verify_peer = 1;
  static constexpr std::size_t k_tcp_nodelay = 2;
  using Flags = std::bitset<3>;

  /// Maximum accepted size of one response head (status-line + header fields).
  /// It must fit the registered buffer of the cache to be parsed in one piece.
  std::uint64_t max_header_size = 64 * 1024;
  /// Maximum accepted decoded body size (0 = unlimited).
  std::uint64_t max_body_size = 16 * 1024 * 1024;
  /// Connect and inactivity timeout; on expiry pending requests fail with
  /// IoError{-ETIMEDOUT} and the connection is closed.
  std::chrono::milliseconds timeout{30000};
  /// Value of the automatic User-Agent header. Empty selects the library
  /// default, "Kiwaii-client/MAJOR.MINOR.PATCH".
  std::pmr::string user_agent;
  /// Server name sent as SNI and checked against the certificate host names.
  /// Empty uses the URL host.
  std::pmr::string server_name;
  /// PEM CA bundle used as the TLS trust anchor; empty uses the system store.
  std::pmr::string ca_file;
  /// Request body.
  std::pmr::string body;
  /// Content-Type sent when the body is not empty.
  std::pmr::string content_type;
  /// Bypass DNS resolution and connect to this endpoint (pinned address /
  /// testing). The URL still provides the Host header and the TLS SNI.
  std::optional<dojio::Ipv4Endpoint> connect_to;
  /// DNS tunables used when the URL host is a name.
  dns::DnsRequestOptions dns;
  /// Memory resource backing the prepared request fields. It only needs to
  /// outlive prepare_http_request(): the client copies what a cached session
  /// keeps, and serializes the request into the registered network buffers
  /// before returning. The delivered HttpResponse owns its own self-contained
  /// storage (global resource) so it can outlive the cache.
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  /// Packed option flags; compression, peer verification and TCP_NODELAY are on
  /// by default.
  Flags flags{(1ULL << k_compression) | (1ULL << k_verify_peer) | (1ULL << k_tcp_nodelay)};

  RequestOptions() = default;
  explicit RequestOptions(std::pmr::memory_resource* memory)
      : user_agent(memory), server_name(memory), ca_file(memory), body(memory),
        content_type("text/plain; charset=utf-8", memory), resource(memory) {}

  /// Advertise "Accept-Encoding: gzip, deflate" and transparently decode
  /// gzip/deflate responses.
  [[nodiscard]] bool compression() const noexcept { return flags.test(k_compression); }
  void set_compression(bool value) noexcept { flags.set(k_compression, value); }
  /// Verify the TLS peer certificate against the trust store and server_name.
  [[nodiscard]] bool verify_peer() const noexcept { return flags.test(k_verify_peer); }
  void set_verify_peer(bool value) noexcept { flags.set(k_verify_peer, value); }
  /// Disable Nagle's algorithm (TCP_NODELAY) on the connection. On by default.
  [[nodiscard]] bool tcp_nodelay() const noexcept { return flags.test(k_tcp_nodelay); }
  void set_tcp_nodelay(bool value) noexcept { flags.set(k_tcp_nodelay, value); }
};

/// Immutable description of one HTTP request, built by prepare_http_request().
///
/// The header fields are a HeadersWriter: a caller can add fields before
/// submitting and the client adds its defaults (Host, User-Agent,
/// Accept-Encoding, Connection, Content-Length) on submit.
class PreparedHttpRequest {
public:
  PreparedHttpRequest() = default;
  /// Constructs a request whose fields are all allocated with resource.
  explicit PreparedHttpRequest(std::pmr::memory_resource* resource)
      : url(resource), options(resource), headers(HeadersWriter::create(resource)), body(resource) {}
  PreparedHttpRequest(PreparedHttpRequest&&) noexcept = default;
  PreparedHttpRequest& operator=(PreparedHttpRequest&&) noexcept = default;
  PreparedHttpRequest(const PreparedHttpRequest&) = delete;
  PreparedHttpRequest& operator=(const PreparedHttpRequest&) = delete;
  ~PreparedHttpRequest() = default;

  Method method = Method::Get;
  Url url;
  RequestOptions options;
  HeadersWriter headers;
  std::pmr::string body;

  [[nodiscard]] std::pmr::memory_resource* resource() const { return headers.resource(); }
};

/// Builds the request for method / url. Host is set from the URL; the body is
/// taken from options.body with options.content_type when non-empty.
[[nodiscard]] PreparedHttpRequest prepare_http_request(Method method, const Url& url, RequestOptions options = {});

namespace detail {

/// Type-erased completion of a submitted request.
using HttpContinuation = kiwaii::detail::Callback<dojio::Result<HttpResponse>>;

/// Accessor used by submit_http() to reach the hidden cache implementation.
struct HttpSessionCacheAccess {
  [[nodiscard]] static dojio::SharedValue<HttpSessionCache::Impl>& impl(HttpSessionCache& cache) noexcept;
  [[nodiscard]] static const dojio::SharedValue<HttpSessionCache::Impl>& impl(const HttpSessionCache& cache) noexcept;
};

/// Type-erased entry point used by the template submit() below.
[[nodiscard]] dojio::OperationId submit_http(dojio::RingEngine& engine, PreparedHttpRequest request,
                                             HttpSessionCache cache, dojio::BoxPtr<HttpContinuation> callback);

} // namespace detail

/// Submits a prepared request. The callback is invoked as
/// callback(RingEngine&, dojio::Result<HttpResponse>, HttpSessionCache).
///
/// Returns dojio::k_invalid_operation_id: a request spans several reactor
/// operations (DNS, connect, TLS, write, read, timers), so there is no single
/// operation id to cancel; closing the cache cancels everything it owns.
template <class Callback>
dojio::OperationId submit(dojio::RingEngine& engine, PreparedHttpRequest request, HttpSessionCache cache,
                          Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, dojio::Result<HttpResponse>, HttpSessionCache>,
                "callback must be invocable as callback(RingEngine&, Result<HttpResponse>, HttpSessionCache)");
  // the continuation model is owned by the reactor and may outlive the request
  // resource: allocate it globally
  auto adapted = kiwaii::detail::make_callback<dojio::Result<HttpResponse>>(
      std::pmr::new_delete_resource(),
      [cache, callback = std::move(callback)](dojio::RingEngine& ring, dojio::Result<HttpResponse> result) mutable {
        callback(ring, std::move(result), std::move(cache));
      });
  return detail::submit_http(engine, std::move(request), std::move(cache), std::move(adapted));
}

} // namespace kiwaii::http
