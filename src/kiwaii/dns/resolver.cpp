#include <kiwaii/dns/resolver.hpp>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/dns/name.hpp>
#include <kiwaii/siphash.hpp>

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

struct CacheKeyHash {
  kiwaii::SipHashKey key{kiwaii::SipHashKey::random()};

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
        key.low, key.high);
    return static_cast<std::size_t>(h);
  }
};

struct CacheEntry {
  std::vector<ResourceRecord> records;
  std::chrono::steady_clock::time_point expiry;
};

} // namespace

struct Resolver::Impl {
  Impl(ResolverOptions opts, Client dns_client) : options(std::move(opts)), client(std::move(dns_client)) {}

  [[nodiscard]] std::optional<std::vector<ResourceRecord>> lookup(const std::string& name, RecordType type) {
    const CacheKey key{name, type};
    const auto it = cache.find(key);
    if (it == cache.end()) {
      return std::nullopt;
    }
    if (it->second.expiry <= std::chrono::steady_clock::now()) {
      cache.erase(it);
      return std::nullopt;
    }
    return it->second.records;
  }

  void store(const std::string& name, RecordType type, const std::vector<ResourceRecord>& records) {
    if (records.empty() || options.max_entries == 0 || options.max_ttl.count() <= 0) {
      return;
    }
    std::uint32_t ttl = records.front().ttl;
    for (const auto& record : records) {
      ttl = std::min(ttl, record.ttl);
    }
    if (ttl == 0) {
      return; // do not retain an answer past its authoritative lifetime
    }
    const auto max_seconds = static_cast<std::uint64_t>(options.max_ttl.count());
    ttl = static_cast<std::uint32_t>(std::min<std::uint64_t>(ttl, max_seconds));
    evict_if_full();
    const CacheKey key{name, type};
    cache.insert_or_assign(key, CacheEntry{records, std::chrono::steady_clock::now() + std::chrono::seconds{ttl}});
  }

  void evict_if_full() {
    if (cache.size() < options.max_entries) {
      return;
    }
    const auto now = std::chrono::steady_clock::now();
    std::erase_if(cache, [now](const auto& item) { return item.second.expiry <= now; });
    if (cache.size() < options.max_entries) {
      return;
    }
    const auto victim = std::min_element(
        cache.begin(), cache.end(), [](const auto& a, const auto& b) { return a.second.expiry < b.second.expiry; });
    cache.erase(victim);
  }

  ResolverOptions options;
  Client client;
  std::unordered_map<CacheKey, CacheEntry, CacheKeyHash> cache;
};

Resolver::Resolver(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Resolver::Resolver(Resolver&& other) noexcept = default;
Resolver& Resolver::operator=(Resolver&& other) noexcept = default;
Resolver::~Resolver() = default;

dojio::Result<Resolver> Resolver::create(ResolverOptions options) {
  if (auto hydrated = detail::hydrate_from_resolv_conf(options.client, &options.search); !hydrated.has_value()) {
    return tl::unexpected(hydrated.error());
  }
  for (const auto& domain : options.search) {
    if (!is_valid_name(normalize_name(domain))) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
    }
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
      candidates.push_back(normalized + "." + domain);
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
    impl_->store(candidate, type, message->answers);
    return std::move(message->answers);
  }
  return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOENT}});
}

dojio::Result<std::vector<dojio::IpEndpoint>> Resolver::lookup_host(std::string_view name, std::uint16_t port) {
  auto ipv4 = resolve(name, RecordType::A);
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
  auto ipv6 = resolve(name, RecordType::Aaaa);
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
