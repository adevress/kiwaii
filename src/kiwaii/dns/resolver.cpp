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
#include <kiwaii/dns/resolv_conf.hpp>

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
  [[nodiscard]] std::size_t operator()(const CacheKey& key) const noexcept {
    std::uint64_t h = 1469598103934665603ULL;
    for (const char c : key.name) {
      h ^= static_cast<unsigned char>(c);
      h *= 1099511628211ULL;
    }
    h ^= static_cast<std::uint64_t>(key.type);
    return static_cast<std::size_t>(h);
  }
};

struct CacheEntry {
  std::vector<ResourceRecord> records;
  std::chrono::steady_clock::time_point expiry;
};

} // namespace

struct Resolver::Impl {
  explicit Impl(ResolverOptions opts) : options(std::move(opts)) {}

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
      if (record.ttl < ttl) {
        ttl = record.ttl;
      }
    }
    if (ttl == 0) {
      return; // do not retain an answer past its authoritative lifetime
    }
    const auto max_seconds = static_cast<std::uint64_t>(options.max_ttl.count());
    if (static_cast<std::uint64_t>(ttl) > max_seconds) {
      ttl = static_cast<std::uint32_t>(max_seconds);
    }
    evict_if_full();
    const CacheKey key{name, type};
    cache.insert_or_assign(key, CacheEntry{records, std::chrono::steady_clock::now() + std::chrono::seconds{ttl}});
  }

  void evict_if_full() {
    if (cache.size() < options.max_entries) {
      return;
    }
    const auto now = std::chrono::steady_clock::now();
    for (auto it = cache.begin(); it != cache.end();) {
      if (it->second.expiry <= now) {
        it = cache.erase(it);
      } else {
        ++it;
      }
    }
    if (cache.size() < options.max_entries) {
      return;
    }
    auto victim = cache.begin();
    for (auto it = cache.begin(); it != cache.end(); ++it) {
      if (it->second.expiry < victim->second.expiry) {
        victim = it;
      }
    }
    cache.erase(victim);
  }

  ResolverOptions options;
  std::unique_ptr<Client> client;
  std::unordered_map<CacheKey, CacheEntry, CacheKeyHash> cache;
};

Resolver::Resolver(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Resolver::Resolver(Resolver&& other) noexcept = default;
Resolver& Resolver::operator=(Resolver&& other) noexcept = default;
Resolver::~Resolver() = default;

dojio::Result<Resolver> Resolver::create(ResolverOptions options) {
  if (options.client.nameservers.empty()) {
    auto conf = load_resolv_conf();
    if (!conf.has_value()) {
      return tl::unexpected(conf.error());
    }
    for (const auto& nameserver : conf->nameservers) {
      if (auto ipv4 = dojio::Ipv4Endpoint::parse(nameserver.address, nameserver.port); ipv4.has_value()) {
        options.client.nameservers.emplace_back(*ipv4);
        continue;
      }
      if (auto ipv6 = dojio::Ipv6Endpoint::parse(nameserver.address, nameserver.port); ipv6.has_value()) {
        options.client.nameservers.emplace_back(*ipv6);
      }
    }
    if (options.search.empty()) {
      options.search = conf->search;
    }
    options.client.timeout = std::chrono::milliseconds{conf->timeout_ms};
    options.client.attempts = conf->attempts;
  }
  if (options.client.nameservers.empty()) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTSUP}});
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
  auto impl = std::make_unique<Impl>(std::move(options));
  impl->client = std::make_unique<Client>(std::move(*client));
  return Resolver{std::move(impl)};
}

bool Resolver::valid() const noexcept { return static_cast<bool>(impl_); }

const ResolverOptions& Resolver::options() const noexcept {
  static const ResolverOptions empty{};
  return impl_ ? impl_->options : empty;
}

dojio::Result<std::vector<ResourceRecord>> Resolver::resolve(std::string_view name, RecordType type) {
  if (!impl_ || !impl_->client) {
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
      if (!domain.empty()) {
        candidates.push_back(normalized + "." + domain);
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
    auto message = impl_->client->query(candidate, type);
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
      if (record.type == RecordType::A) {
        endpoints.emplace_back(dojio::Ipv4Endpoint{record.ipv4, port});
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
      if (record.type == RecordType::Aaaa) {
        endpoints.emplace_back(dojio::Ipv6Endpoint{record.ipv6, port});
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
