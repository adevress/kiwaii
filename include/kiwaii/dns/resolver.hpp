#pragma once

/// Asynchronous DNS resolver built on dojio: queries the nameservers from
/// /etc/resolv.conf (or an explicit list) over non-blocking UDP, retries on
/// timeout, and falls back to TCP when a response is truncated. Resolves A,
/// AAAA, CNAME and TXT records (and returns any other record raw).
///
/// The API follows the dojio operation model and carries no state on the caller
/// side:
///  - ResolverCache is a shared value (pimpl hidden) holding the answer cache
///    and its allocator. It owns no engine, no callback and no reference to
///    itself, so it can be copied and outlive any request;
///  - prepare_dns_request() builds the immutable description of one query;
///  - submit(engine, request, cache, callback) runs it, the callback is invoked
///    as callback(RingEngine&, Result<DnsResponse>, ResolverCache).
///
/// Answers are cached for max(30s, min TTL of the answer records); the cache is
/// bounded by ResolverCacheOptions::max_entries.
///
/// NOT THREAD SAFE: one cache / request drives one dojio::RingEngine thread.

#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include <tl/expected.hpp>

#include <dojio/dojio_memory.hpp>
#include <dojio/error.hpp>
#include <dojio/operation_id.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/detail/callback.hpp>
#include <kiwaii/dns/message.hpp>

namespace kiwaii::dns {

/// Tunables of a ResolverCache.
struct ResolverCacheOptions {
  /// Maximum number of cached answers (default 1024). When full, an expired
  /// entry is evicted first, then the oldest insertion.
  std::uint64_t max_entries = 1024;
  /// Memory resource backing the cache (the local pool falls back to it).
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
};

/// Shared cache of resolved answers.
///
/// The implementation is hidden (pimpl) and held by a dojio::SharedValue: copies
/// of a ResolverCache share the same cache. The cache stores only answers, its
/// allocator and its bounds; it never references an engine, a request or itself.
class ResolverCache {
public:
  /// Creates an empty cache.
  [[nodiscard]] static ResolverCache make(ResolverCacheOptions options = {});

  ResolverCache();
  ResolverCache(ResolverCache&& other) noexcept;
  ResolverCache& operator=(ResolverCache&& other) noexcept;
  ResolverCache(const ResolverCache& other) noexcept;
  ResolverCache& operator=(const ResolverCache& other) noexcept;
  ~ResolverCache();

  /// True when the cache handle is bound to an implementation.
  [[nodiscard]] bool valid() const noexcept;

  /// Number of cached answers (including not yet evicted expired ones).
  [[nodiscard]] std::uint64_t size() const;
  /// Maximum number of cached answers.
  [[nodiscard]] std::uint64_t max_entries() const;
  /// Memory resource used by the cache allocator.
  [[nodiscard]] std::pmr::memory_resource* resource() const;

  /// Removes every cached answer.
  void clear();

  /// Next query id of the cache (the resolver itself keeps no mutable state).
  [[nodiscard]] std::uint16_t next_query_id();

  /// Cached answer for name / type, if it is still valid.
  [[nodiscard]] std::optional<std::vector<ResourceRecord>> lookup(std::string_view name, RecordType type) const;
  /// Stores (or replaces) the answer for name / type.
  void store(std::string_view name, RecordType type, const std::vector<ResourceRecord>& records);

  struct Impl; // hidden implementation

private:
  explicit ResolverCache(dojio::SharedValue<Impl> impl);

  dojio::SharedValue<Impl> impl_;
};

/// Per-request resolver tunables.
struct DnsRequestOptions {
  /// Nameservers to query. Empty means: use the ones from /etc/resolv.conf.
  std::vector<dojio::Ipv4Endpoint> nameservers;
  /// Search domains tried for a relative name (appended to the query name).
  std::vector<std::string> search;
  /// Minimum number of dots a name must contain before it is queried as an
  /// absolute name first; below that threshold the search domains are tried
  /// first. Default 1.
  std::uint32_t ndots = 1;
  /// Per-attempt timeout (UDP retransmission / TCP exchange).
  std::chrono::milliseconds timeout{2000};
  /// Number of attempts per nameserver before moving to the next one.
  std::uint32_t attempts = 2;
  /// Set the RD (recursion desired) bit on the queries.
  bool recursion_desired = true;
  /// Size of the UDP receive buffer (the EDNS0 / no-EDNS limit).
  std::uint32_t max_udp_response = 4096;
  /// Memory resource backing every allocation of the request (its 16 KiB
  /// monotonic buffer falls back to this resource, which falls back to the
  /// cache allocator when the request is submitted).
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
};

/// The answer records of a successful resolution.
using DnsResponse = std::vector<ResourceRecord>;

/// Immutable description of one DNS query, built by prepare_dns_request().
struct PreparedDnsRequest {
  RecordType query_type = RecordType::A;
  std::pmr::string name;
  DnsRequestOptions options;

  PreparedDnsRequest() = default;
  explicit PreparedDnsRequest(std::pmr::memory_resource* resource) : name(resource) {}

  [[nodiscard]] std::pmr::memory_resource* resource() const { return name.get_allocator().resource(); }
};

/// Builds the query for query_type / name. options.resource backs the request
/// name and, by default, the request arena.
[[nodiscard]] PreparedDnsRequest prepare_dns_request(RecordType query_type, std::string_view name,
                                                     DnsRequestOptions options = {});

namespace detail {

/// Type-erased completion of a submitted query.
using DnsContinuation = kiwaii::detail::Callback<dojio::Result<DnsResponse>>;

} // namespace detail

/// Type-erased entry point used by the template submit() above. The reactor
/// operations and their continuations own globally allocated state, so a query
/// can outlive the request resource it was prepared with.
[[nodiscard]] dojio::OperationId submit(dojio::RingEngine& engine, PreparedDnsRequest request, ResolverCache cache,
                                        dojio::BoxPtr<detail::DnsContinuation> callback);

/// Submits a prepared query on a cache. The callback is invoked as
/// callback(RingEngine&, dojio::Result<DnsResponse>, ResolverCache).
template <class Callback>
dojio::OperationId submit(dojio::RingEngine& engine, PreparedDnsRequest request, ResolverCache cache,
                          Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, dojio::Result<DnsResponse>, ResolverCache>,
                "callback must be invocable as callback(RingEngine&, Result<DnsResponse>, ResolverCache)");
  // the continuation model is owned by the reactor and may outlive the request
  // resource: allocate it globally
  auto adapted = kiwaii::detail::make_callback<dojio::Result<DnsResponse>>(
      std::pmr::new_delete_resource(),
      [cache, callback = std::move(callback)](dojio::RingEngine& ring, dojio::Result<DnsResponse> result) mutable {
        callback(ring, std::move(result), std::move(cache));
      });
  return submit(engine, std::move(request), std::move(cache), std::move(adapted));
}

} // namespace kiwaii::dns
