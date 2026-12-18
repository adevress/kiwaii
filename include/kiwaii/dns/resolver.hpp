// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Direct-style DNS resolver built on the dojio::effio effect API.
///
/// Resolver adds resolv.conf search semantics, retries/timeouts and an answer
/// cache on top of the transport dns::Client. It is fully direct-style: a
/// resolve() call suspends the calling fiber through dojio::effio until the
/// answer is known and returns it by value. There is no callback, no operation
/// handle and no blocking syscall.
///
/// The calling thread must already run inside a dojio::effio fiber (for
/// example under dojio::effio::run(...)). A Resolver is intended to be owned by
/// one fiber at a time.

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <dojio/result.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/dns/client.hpp>
#include <kiwaii/dns/message.hpp>

namespace kiwaii::dns {

/// Tunables of a Resolver.
struct ResolverOptions {
  /// Transport client configuration (nameservers, timeout, attempts, ...).
  /// Empty nameservers means: load /etc/resolv.conf asynchronously; the
  /// resolv.conf timeout and attempts values then replace the ones in client.
  /// client.total_timeout also bounds each resolve() and lookup_host() call.
  ClientOptions client{};
  /// Search domains tried for a relative name. Empty with empty nameservers
  /// means: use the ones from /etc/resolv.conf.
  std::vector<std::string> search;
  /// Minimum number of dots a name must contain before it is queried as an
  /// absolute name first; below that threshold the search domains are tried
  /// first. Default 1.
  std::uint32_t ndots = 1;
  /// Maximum number of cached answers (the soonest-expiring entry is evicted
  /// when full). 0 disables caching.
  std::uint64_t max_entries = 1024;
  /// Upper bound applied to the TTL of a cached answer. Zero disables caching.
  std::chrono::seconds max_ttl{3600};
  /// Maximum estimated bytes retained by the cache, including keys, records,
  /// RDATA and container capacity. The soonest-expiring entries are evicted
  /// when full. 0 disables caching.
  std::uint64_t max_cache_bytes = 16 * 1024 * 1024;
};

/// Direct-style caching DNS resolver. Move-only.
class Resolver {
public:
  /// Builds a resolver. When ResolverOptions::client.nameservers is empty,
  /// /etc/resolv.conf is read through dojio::effio file I/O, so this must be
  /// called from inside a fiber.
  [[nodiscard]] static dojio::Result<Resolver> create(ResolverOptions options = {});

  Resolver(Resolver&& other) noexcept;
  Resolver& operator=(Resolver&& other) noexcept;
  Resolver(const Resolver&) = delete;
  Resolver& operator=(const Resolver&) = delete;
  ~Resolver();

  /// True when the resolver owns a usable configuration.
  [[nodiscard]] bool valid() const noexcept;

  /// Effective options (including any values loaded from resolv.conf).
  [[nodiscard]] const ResolverOptions& options() const noexcept;

  /// Resolves name / type, applying the resolv.conf search list and the answer
  /// cache. Suspends the calling fiber for the duration of the DNS exchange.
  [[nodiscard]] dojio::Result<std::vector<ResourceRecord>> resolve(std::string_view name, RecordType type);

  /// Resolves a host name to connection endpoints (A first, then AAAA), each
  /// with the requested port.
  [[nodiscard]] dojio::Result<std::vector<dojio::IpEndpoint>> lookup_host(std::string_view name, std::uint16_t port);

private:
  [[nodiscard]] dojio::Result<std::vector<ResourceRecord>> resolve_impl(std::string_view name, RecordType type);
  [[nodiscard]] dojio::Result<std::vector<dojio::IpEndpoint>> lookup_host_impl(std::string_view name,
                                                                               std::uint16_t port);

  struct Impl;
  explicit Resolver(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

} // namespace kiwaii::dns
