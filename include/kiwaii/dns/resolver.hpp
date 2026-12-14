#pragma once

/// Asynchronous DNS resolver built on dojio: queries the nameservers from
/// /etc/resolv.conf (or an explicit list) over non-blocking UDP, retries on
/// timeout, and falls back to TCP when a response is truncated. Resolves A,
/// AAAA, CNAME and TXT records (and returns any other record raw).
///
/// The resolver is a shared, pimpl ResolverCache: it owns the parsed
/// configuration and the answer cache, holds no reference to itself and no
/// engine, and is handed to submit() together with a prepared request and the
/// engine:
///
///   auto cache = kiwaii::dns::ResolverCache::make();
///   submit(engine, kiwaii::dns::prepare_dns_request(RecordType::A, "example.com"), cache,
///          [](dojio::RingEngine&, dojio::Result<std::vector<ResourceRecord>> r, dns::ResolverCache) { ... });
///
/// NOT THREAD SAFE: one cache per dojio::RingEngine / thread.

#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/operation_id.hpp>
#include <dojio/result.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/detail/callback.hpp>
#include <kiwaii/dns/message.hpp>

namespace kiwaii::dns {

/// Tunables of a ResolverCache.
struct ResolverCacheOptions {
  /// Nameservers to query. Empty means: use the ones from /etc/resolv.conf.
  std::vector<dojio::Ipv4Endpoint> nameservers;
  /// Search domains tried for a relative name (appended to the query name).
  std::vector<std::string> search;
  /// Minimum number of dots a name must contain before it is queried as an
  /// absolute name first; below that threshold the search domains are tried
  /// first. Caller-controlled (not read from resolv.conf); default 1.
  std::uint32_t ndots = 1;
  /// Per-attempt timeout (UDP retransmission / TCP exchange).
  std::chrono::milliseconds timeout{2000};
  /// Number of attempts per nameserver before moving to the next one.
  std::uint32_t attempts = 2;
  /// Set the RD (recursion desired) bit on the queries.
  bool recursion_desired = true;
  /// Size of the UDP receive buffer (the EDNS0 / no-EDNS limit).
  std::uint32_t max_udp_response = 4096;
  /// Maximum number of cached answers (least-recently-expiring entry evicted).
  std::uint64_t max_entries = 1024;
  /// Minimum lifetime of a cached answer; a record with a shorter TTL (or none)
  /// is still cached for this long.
  std::chrono::seconds min_ttl{30};
  /// Upstream resource of the cache's local pool. The pool serves every
  /// allocation up to 2048 bytes; larger allocations fall through to this
  /// resource, whose own fallback is the global allocator. It must outlive the
  /// engine: a pending reactor callback may hold the last reference to the
  /// cache.
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
};

namespace detail {

/// Type-erased completion of a resolve (dojio::Result<records>).
using DnsContinuation = kiwaii::detail::Callback<dojio::Result<std::vector<ResourceRecord>>>;

} // namespace detail

/// Shared, pimpl DNS answer cache and resolver configuration.
///
/// Copies of a ResolverCache share the same cache; the last one destroys it.
/// The cache holds no self-reference: submit() drives one independent
/// per-request state that holds the cache alive while its operations are in
/// flight.
class ResolverCache {
public:
  ResolverCache();
  ResolverCache(const ResolverCache& other);
  ResolverCache(ResolverCache&& other) noexcept;
  ResolverCache& operator=(const ResolverCache& other);
  ResolverCache& operator=(ResolverCache&& other) noexcept;
  ~ResolverCache();

  /// Builds a cache. When options.nameservers is empty the nameservers, search
  /// list, timeout and attempts are read from /etc/resolv.conf; only IPv4
  /// nameservers can be queried (dojio connects over IPv4), so a configuration
  /// with no usable IPv4 nameserver makes every resolve fail with
  /// IoError{-ENOENT} (no resolv.conf) or IoError{-ENOTSUP} (no IPv4 server).
  [[nodiscard]] static ResolverCache make(ResolverCacheOptions options = {});

  /// True when the cache is usable (it owns an implementation).
  [[nodiscard]] bool valid() const noexcept;
  /// The options this cache was created with (empty for a default cache).
  [[nodiscard]] const ResolverCacheOptions& options() const;

  /// Asynchronously resolves name / type through the cache. On a cache hit the
  /// callback fires before resolve() returns; otherwise it fires once the
  /// answer (or an error) is known. The callback is invoked as
  /// callback(RingEngine&, dojio::Result<records>).
  dojio::OperationId resolve(dojio::RingEngine& engine, std::string_view name, RecordType type,
                             dojio::BoxPtr<detail::DnsContinuation> callback) const;

private:
  struct Impl;
  explicit ResolverCache(dojio::SharedValue<Impl> impl);
  dojio::SharedValue<Impl> impl_;
};

/// Operation resolving one name / record type through a ResolverCache.
struct DnsRequest {
  RecordType type = RecordType::A;
  std::string name;
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  using result_value = std::vector<ResourceRecord>;
  using result = dojio::Result<result_value>;
};

/// Builds a DnsRequest for name / type. resource backs the completion callback.
[[nodiscard]] DnsRequest prepare_dns_request(RecordType type, std::string_view name,
                                             std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Submits a resolve through cache. The callback is invoked as
/// callback(RingEngine&, dojio::Result<std::vector<ResourceRecord>>, ResolverCache).
///
/// Returns k_invalid_operation_id: a resolve is a sequence of UDP/TCP reactor
/// operations (and may be a synchronous cache hit), so it is not cancellable as
/// a single operation id.
template <class Callback>
dojio::OperationId submit(dojio::RingEngine& engine, DnsRequest request, ResolverCache cache, Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, DnsRequest::result, ResolverCache>,
                "callback must be invocable as callback(RingEngine&, Result<records>, ResolverCache)");
  auto adapted = kiwaii::detail::make_callback<DnsRequest::result>(
      request.resource,
      [callback = std::move(callback), cache](dojio::RingEngine& ring, DnsRequest::result result) mutable {
        callback(ring, std::move(result), cache);
      });
  return cache.resolve(engine, request.name, request.type, std::move(adapted));
}

} // namespace kiwaii::dns
