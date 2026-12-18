// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/dns/resolver.hpp>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/dns/name.hpp>
#include <kiwaii/siphash.hpp>

#include "../net_io.hpp"
#include "dns_internal.hpp"

namespace kiwaii::dns {

namespace {

/// Key of a cached answer: a normalized (lowercase, no trailing dot) name and
/// the queried record type.
struct CacheKey {
  std::string name;
  RecordType type = RecordType::A;

  bool operator==(const CacheKey& other) const noexcept { return type == other.type && name == other.name; }
};

/// Keyed SipHash-2-4 hash for DNS cache keys (defends against offline hash-flooding DoS).
struct CacheKeyHash {
  std::uint64_t key_low = 0;
  std::uint64_t key_high = 0;

  [[nodiscard]] std::size_t operator()(const CacheKey& cache_key) const noexcept {
    const std::uint64_t name_len = static_cast<std::uint64_t>(cache_key.name.size());
    const std::uint16_t type_value = static_cast<std::uint16_t>(cache_key.type);
    const std::uint64_t h = kiwaii::siphash_detail::siphash24_with(
        name_len + 2U,
        [&cache_key, name_len, type_value](std::uint64_t i) -> unsigned char {
          if (i < name_len) {
            return static_cast<unsigned char>(cache_key.name[static_cast<std::size_t>(i)]);
          }
          if (i == name_len) {
            return static_cast<unsigned char>(type_value & 0xFFU);
          }
          return static_cast<unsigned char>((type_value >> 8U) & 0xFFU);
        },
        key_low, key_high);
    return static_cast<std::size_t>(h);
  }
};

/// Filters answer records to those whose owner name matches query_name or a
/// verified CNAME chain starting at query_name (all in RecordClass::In),
/// preventing off-owner DNS cache poisoning.
std::vector<ResourceRecord> filter_valid_answers(const std::string& query_name,
                                                 const std::vector<ResourceRecord>& answers) {
  constexpr std::uint32_t k_max_cname_depth = 8;
  std::unordered_set<std::string> allowed_owners;
  allowed_owners.insert(query_name);

  std::string current = query_name;
  for (std::uint32_t depth = 0; depth < k_max_cname_depth; depth += 1) {
    bool advanced = false;
    for (const auto& record : answers) {
      if (record.klass != RecordClass::In || record.type != RecordType::Cname) {
        continue;
      }
      const auto* target = std::get_if<NameRecord>(&record.data);
      if (target == nullptr || !is_valid_name(target->target)) {
        continue;
      }
      if (normalize_name(record.name) == current) {
        const std::string next = normalize_name(target->target);
        if (allowed_owners.insert(next).second) {
          current = next;
          advanced = true;
        }
        break;
      }
    }
    if (!advanced) {
      break;
    }
  }

  std::vector<ResourceRecord> filtered;
  filtered.reserve(answers.size());
  for (const auto& record : answers) {
    if (record.klass == RecordClass::In && allowed_owners.find(normalize_name(record.name)) != allowed_owners.end()) {
      filtered.push_back(record);
    }
  }
  return filtered;
}

struct CacheEntry {
  std::vector<ResourceRecord> records;
  std::chrono::steady_clock::time_point expiry;
  std::uint64_t bytes = 0;
};

/// Adds two sizes without allowing an overflow to bypass the cache budget.
[[nodiscard]] std::uint64_t saturated_add(std::uint64_t a, std::uint64_t b) noexcept {
  return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

[[nodiscard]] std::uint64_t saturated_multiply(std::uint64_t a, std::uint64_t b) noexcept {
  return a != 0 && b > UINT64_MAX / a ? UINT64_MAX : a * b;
}

/// Estimates owned storage conservatively. Capacity is used instead of size so
/// spare vector/string capacity cannot sit outside the accounting. The fixed
/// object sizes are included once per entry/record; allocator metadata is not
/// included, so this is a budget estimate rather than an RSS measurement.
[[nodiscard]] std::uint64_t record_payload_bytes(const ResourceRecord& record) {
  std::uint64_t bytes = record.name.capacity();
  std::visit(
      [&bytes](const auto& data) {
        using Data = std::decay_t<decltype(data)>;
        if constexpr (std::is_same_v<Data, NameRecord>) {
          bytes = saturated_add(bytes, data.target.capacity());
        } else if constexpr (std::is_same_v<Data, TxtRecord>) {
          bytes = saturated_add(bytes, saturated_multiply(data.strings.capacity(), sizeof(std::string)));
          for (const auto& value : data.strings) {
            bytes = saturated_add(bytes, value.capacity());
          }
        } else if constexpr (std::is_same_v<Data, RawRecord>) {
          bytes = saturated_add(bytes, data.data.capacity());
        }
      },
      record.data);
  return bytes;
}

[[nodiscard]] std::uint64_t entry_bytes(const CacheKey& key, const CacheEntry& entry) {
  std::uint64_t bytes = saturated_add(sizeof(CacheKey) + sizeof(CacheEntry), key.name.capacity());
  bytes = saturated_add(bytes, saturated_multiply(entry.records.capacity(), sizeof(ResourceRecord)));
  for (const auto& record : entry.records) {
    bytes = saturated_add(bytes, record_payload_bytes(record));
  }
  return bytes;
}

} // namespace

struct Resolver::Impl {
  Impl(ResolverOptions opts, Client dns_client)
      : options(std::move(opts)), client(std::move(dns_client)), cache(0, make_hasher()) {}

  static CacheKeyHash make_hasher() {
    const auto [k0, k1] = kiwaii::detail::random_siphash_key();
    return CacheKeyHash{k0, k1};
  }

  void account_erase(std::uint64_t bytes) noexcept {
    // Keep the accounting fail-closed even if an invariant is ever broken.
    cache_bytes = bytes > cache_bytes ? UINT64_MAX : cache_bytes - bytes;
  }

  [[nodiscard]] std::optional<std::vector<ResourceRecord>> lookup(const std::string& name, RecordType type) {
    const CacheKey key{name, type};
    const auto it = cache.find(key);
    if (it == cache.end()) {
      return std::nullopt;
    }
    if (it->second.expiry <= std::chrono::steady_clock::now()) {
      account_erase(it->second.bytes);
      cache.erase(it);
      return std::nullopt;
    }
    return it->second.records;
  }

  void store(const std::string& name, RecordType type, const std::vector<ResourceRecord>& records) {
    constexpr std::size_t k_max_cached_records_per_entry = 64;
    if (records.empty() || records.size() > k_max_cached_records_per_entry || options.max_entries == 0 ||
        options.max_cache_bytes == 0 || options.max_ttl.count() <= 0) {
      return;
    }
    // RFC 2181 section 8: TTL values with MSB set (>= 2^31) must be treated as 0.
    auto effective_ttl = [](std::uint32_t raw) noexcept -> std::uint32_t { return raw >= 0x80000000U ? 0U : raw; };
    std::uint32_t ttl = effective_ttl(records.front().ttl);
    for (const auto& record : records) {
      const std::uint32_t rt = effective_ttl(record.ttl);
      ttl = std::min(ttl, rt);
    }
    if (ttl == 0) {
      return; // do not retain an answer past its authoritative lifetime
    }
    const auto max_seconds = static_cast<std::uint64_t>(options.max_ttl.count());
    ttl = static_cast<std::uint32_t>(std::min<std::uint64_t>(ttl, max_seconds));
    CacheKey key{name, type};
    CacheEntry entry{records, std::chrono::steady_clock::now() + std::chrono::seconds{ttl}, 0};
    entry.bytes = entry_bytes(key, entry);
    if (entry.bytes == UINT64_MAX || entry.bytes > options.max_cache_bytes) {
      return;
    }

    // Remove an existing value before making room so replacement is accounted
    // exactly once and cannot temporarily exceed either configured bound.
    if (const auto existing = cache.find(key); existing != cache.end()) {
      account_erase(existing->second.bytes);
      cache.erase(existing);
    }
    evict_if_full(entry.bytes);
    if (cache_bytes > options.max_cache_bytes || entry.bytes > options.max_cache_bytes - cache_bytes) {
      return;
    }
    cache_bytes += entry.bytes;
    cache.emplace(std::move(key), std::move(entry));
  }

  void evict_if_full(std::uint64_t incoming_bytes) {
    const auto now = std::chrono::steady_clock::now();
    for (auto it = cache.begin(); it != cache.end();) {
      if (it->second.expiry <= now) {
        account_erase(it->second.bytes);
        it = cache.erase(it);
      } else {
        ++it;
      }
    }
    while (!cache.empty()) {
      // The subtraction is evaluated only after the upper-bound check, so a
      // broken accounting invariant cannot wrap and make room appear available.
      if (static_cast<std::uint64_t>(cache.size()) < options.max_entries && cache_bytes <= options.max_cache_bytes &&
          incoming_bytes <= options.max_cache_bytes - cache_bytes) {
        break;
      }
      const auto victim = std::min_element(
          cache.begin(), cache.end(), [](const auto& a, const auto& b) { return a.second.expiry < b.second.expiry; });
      account_erase(victim->second.bytes);
      cache.erase(victim);
    }
  }

  ResolverOptions options;
  Client client;
  std::unordered_map<CacheKey, CacheEntry, CacheKeyHash> cache;
  std::uint64_t cache_bytes = 0;
};

Resolver::Resolver(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Resolver::Resolver(Resolver&& other) noexcept = default;
Resolver& Resolver::operator=(Resolver&& other) noexcept = default;
Resolver::~Resolver() = default;

dojio::Result<Resolver> Resolver::create(ResolverOptions options) {
  if (auto hydrated = detail::hydrate_from_resolv_conf(options.client, &options.search); !hydrated.has_value()) {
    return tl::unexpected(hydrated.error());
  }
  for (auto& domain : options.search) {
    if (!is_valid_name(domain)) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
    }
    domain = normalize_name(domain);
  }
  auto client = Client::create(options.client);
  if (!client.has_value()) {
    return tl::unexpected(client.error());
  }
  return Resolver{std::make_unique<Impl>(std::move(options), std::move(*client))};
}

bool Resolver::valid() const noexcept { return static_cast<bool>(impl_); }

const ResolverOptions& Resolver::options() const noexcept {
  static const ResolverOptions empty{};
  return impl_ ? impl_->options : empty;
}

dojio::Result<std::vector<ResourceRecord>> Resolver::resolve(std::string_view name, RecordType type) {
  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  return kiwaii::detail::run_with_timeout(
      impl_->options.client.total_timeout,
      [&]() -> dojio::Result<std::vector<ResourceRecord>> { return resolve_impl(name, type); });
}

dojio::Result<std::vector<ResourceRecord>> Resolver::resolve_impl(std::string_view name, RecordType type) {
  const std::string normalized = normalize_name(name);
  if (!is_valid_name(normalized)) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  const bool fully_qualified = !name.empty() && name.back() == '.';

  std::vector<std::string> candidates;
  if (fully_qualified) {
    candidates.push_back(normalized);
  } else {
    const auto dots = static_cast<std::uint32_t>(std::count(normalized.begin(), normalized.end(), '.'));
    const bool absolute_first = dots >= impl_->options.ndots;
    if (absolute_first) {
      candidates.push_back(normalized);
    }
    for (const auto& domain : impl_->options.search) {
      if (!domain.empty()) {
        std::string combined = normalized + "." + domain;
        if (is_valid_name(combined)) {
          candidates.push_back(std::move(combined));
        }
      }
    }
    if (!absolute_first) {
      candidates.push_back(normalized);
    }
  }

  for (const auto& candidate : candidates) {
    if (auto hit = impl_->lookup(candidate, type); hit.has_value()) {
      return std::move(*hit);
    }
  }

  for (std::uint64_t index = 0; index < static_cast<std::uint64_t>(candidates.size()); index += 1) {
    const std::string& candidate = candidates[static_cast<std::size_t>(index)];
    auto message = impl_->client.query(candidate, type);
    if (!message.has_value()) {
      if (dojio::effio::check_cancelled()) {
        return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
      }
      return tl::unexpected(message.error());
    }
    if (message->rcode == ResponseCode::NameError) {
      if (index + 1 < static_cast<std::uint64_t>(candidates.size())) {
        continue;
      }
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOENT}});
    }
    if (message->rcode != ResponseCode::NoError) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
    }
    auto valid_answers = filter_valid_answers(candidate, message->answers);
    impl_->store(candidate, type, valid_answers);
    return valid_answers;
  }
  return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOENT}});
}

dojio::Result<std::vector<dojio::IpEndpoint>> Resolver::lookup_host(std::string_view name, std::uint16_t port) {
  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  return kiwaii::detail::run_with_timeout(
      impl_->options.client.total_timeout,
      [&]() -> dojio::Result<std::vector<dojio::IpEndpoint>> { return lookup_host_impl(name, port); });
}

dojio::Result<std::vector<dojio::IpEndpoint>> Resolver::lookup_host_impl(std::string_view name, std::uint16_t port) {
  auto ipv4 = resolve_impl(name, RecordType::A);
  if (ipv4.has_value()) {
    std::vector<dojio::IpEndpoint> endpoints;
    for (const auto& record : *ipv4) {
      if (const auto* a = std::get_if<ARecord>(&record.data); a != nullptr) {
        endpoints.emplace_back(dojio::Ipv4Endpoint{a->address, port});
      }
    }
    if (!endpoints.empty()) {
      return endpoints;
    }
  }
  auto ipv6 = resolve_impl(name, RecordType::Aaaa);
  if (ipv6.has_value()) {
    std::vector<dojio::IpEndpoint> endpoints;
    for (const auto& record : *ipv6) {
      if (const auto* aaaa = std::get_if<AaaaRecord>(&record.data); aaaa != nullptr) {
        endpoints.emplace_back(dojio::Ipv6Endpoint{aaaa->address, port});
      }
    }
    if (!endpoints.empty()) {
      return endpoints;
    }
  }
  if (!ipv4.has_value()) {
    return tl::unexpected(ipv4.error());
  }
  if (!ipv6.has_value()) {
    return tl::unexpected(ipv6.error());
  }
  return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOENT}});
}

} // namespace kiwaii::dns
