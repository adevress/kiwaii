#pragma once

/// Asynchronous DNS resolver built on dojio: queries the nameservers from
/// /etc/resolv.conf (or an explicit list) over non-blocking UDP, retries on
/// timeout, and falls back to TCP when a response is truncated. Resolves A,
/// AAAA, CNAME and TXT records (and returns any other record raw).
///
/// NOT THREAD SAFE: one Resolver per dojio::RingEngine / thread.

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <tl/expected.hpp>

#include <dojio/error.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/dns/message.hpp>

namespace kiwaii::dns {

/// Tunables of a Resolver.
struct ResolverOptions {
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
};

/// Result of a successful resolve: the answer records (A / AAAA / CNAME / TXT
/// or raw rdata for other types). std::function type-erases the public callback;
/// the dojio submissions themselves always take concrete lambdas (rule #4).
using ResolveCallback = std::function<void(dojio::Result<std::vector<ResourceRecord>>)>;

/// Asynchronous DNS resolver.
class Resolver {
public:
  /// Creates a resolver bound to engine. When options.nameservers is empty the
  /// nameservers are read from /etc/resolv.conf; only IPv4 nameservers can be
  /// queried (dojio connects over IPv4), so an IPv6-only configuration fails
  /// with DojioError{NotSupported}.
  static tl::expected<Resolver, dojio::DojioError> create(dojio::RingEngine& engine, ResolverOptions options = {});

  Resolver(Resolver&& other) noexcept = default;
  Resolver& operator=(Resolver&& other) noexcept = default;
  Resolver(const Resolver&) = delete;
  Resolver& operator=(const Resolver&) = delete;
  ~Resolver() = default;

  /// Asynchronously resolves name / type. The callback fires exactly once with
  /// the answer records or an error.
  void resolve(std::string_view name, RecordType type, ResolveCallback callback);

  /// The nameservers this resolver queries, in order.
  [[nodiscard]] const std::vector<dojio::Ipv4Endpoint>& nameservers() const noexcept { return nameservers_; }

  /// The options this resolver was created with.
  [[nodiscard]] const ResolverOptions& options() const noexcept { return options_; }

private:
  Resolver(dojio::RingEngine& engine, ResolverOptions options, std::vector<dojio::Ipv4Endpoint> nameservers);

  dojio::RingEngine* engine_;
  ResolverOptions options_;
  std::vector<dojio::Ipv4Endpoint> nameservers_;
  /// Monotonic query id source (one resolver per engine thread).
  std::uint16_t next_id_ = 1;
};

} // namespace kiwaii::dns
