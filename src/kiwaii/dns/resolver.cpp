#include <kiwaii/dns/resolver.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <memory_resource>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <dojio/contracts.hpp>
#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/operations.hpp>
#include <dojio/result.hpp>

#include <kiwaii/detail/request_state.hpp>
#include <kiwaii/dns/name.hpp>
#include <kiwaii/dns/resolv_conf.hpp>

namespace kiwaii::dns {

namespace {

/// Maximum size of one TCP read chunk.
constexpr std::uint64_t tcp_chunk_size = 4096;

/// A cached answer lives at least this long, even when its records advertise a
/// smaller TTL (a 0 TTL would otherwise defeat the cache entirely).
constexpr std::chrono::seconds k_min_cache_ttl{30};

/// The cache allocator serves everything up to this allocation size from its
/// local pool; larger blocks fall through to the upstream resource.
constexpr std::size_t k_cache_pool_block_size = 2048;

} // namespace

// ---------------------------------------------------------------- ResolverCache

struct ResolverCache::Impl {
  struct Key {
    std::pmr::string name;
    RecordType type = RecordType::A;

    [[nodiscard]] bool operator==(const Key& other) const noexcept { return type == other.type && name == other.name; }
  };

  struct KeyHash {
    [[nodiscard]] std::uint64_t operator()(const Key& key) const noexcept {
      std::uint64_t hash = 1469598103934665603ULL; // FNV-1a offset basis
      for (const char c : key.name) {
        hash ^= static_cast<std::uint64_t>(static_cast<unsigned char>(c));
        hash *= 1099511628211ULL;
      }
      hash ^= static_cast<std::uint64_t>(key.type);
      hash *= 1099511628211ULL;
      return hash;
    }
  };

  struct Entry {
    std::vector<ResourceRecord> records;
    std::chrono::steady_clock::time_point expiry;
  };

  using Map = std::pmr::unordered_map<Key, Entry, KeyHash>;

  explicit Impl(ResolverCacheOptions options)
      : options_(options),
        pool_(std::pmr::pool_options{.max_blocks_per_chunk = 0, .largest_required_pool_block = k_cache_pool_block_size},
              options.resource),
        entries_(&pool_) {}

  /// Monotonic query id source: the resolver itself keeps no state.
  std::uint16_t next_id = 1;

  ResolverCacheOptions options_;
  std::pmr::unsynchronized_pool_resource pool_;
  Map entries_;
};

ResolverCache::ResolverCache() = default;

ResolverCache::ResolverCache(dojio::SharedValue<Impl> impl) : impl_(std::move(impl)) {}

ResolverCache ResolverCache::make(ResolverCacheOptions options) {
  if (options.resource == nullptr) {
    options.resource = std::pmr::get_default_resource();
  }
  return ResolverCache{dojio::SharedValue<Impl>::make_with_allocator(std::pmr::new_delete_resource(), options)};
}

ResolverCache::ResolverCache(ResolverCache&& other) noexcept = default;
ResolverCache& ResolverCache::operator=(ResolverCache&& other) noexcept = default;
ResolverCache::ResolverCache(const ResolverCache& other) noexcept = default;
ResolverCache& ResolverCache::operator=(const ResolverCache& other) noexcept = default;
ResolverCache::~ResolverCache() = default;

bool ResolverCache::valid() const noexcept { return static_cast<bool>(impl_); }

std::uint64_t ResolverCache::size() const { return impl_ ? static_cast<std::uint64_t>(impl_->entries_.size()) : 0; }

std::uint64_t ResolverCache::max_entries() const { return impl_ ? impl_->options_.max_entries : 0; }

std::pmr::memory_resource* ResolverCache::resource() const {
  return impl_ ? &impl_->pool_ : std::pmr::get_default_resource();
}

std::uint16_t ResolverCache::next_query_id() {
  if (!impl_) {
    return 1;
  }
  const std::uint16_t id = impl_->next_id;
  impl_->next_id = static_cast<std::uint16_t>(impl_->next_id + 1);
  return id;
}

void ResolverCache::clear() {
  if (impl_) {
    impl_->entries_.clear();
  }
}

std::optional<std::vector<ResourceRecord>> ResolverCache::lookup(std::string_view name, RecordType type) const {
  if (!impl_) {
    return std::nullopt;
  }
  const std::pmr::string key_name{name, &impl_->pool_};
  const auto it = impl_->entries_.find(Impl::Key{key_name, type});
  if (it == impl_->entries_.end()) {
    return std::nullopt;
  }
  if (std::chrono::steady_clock::now() >= it->second.expiry) {
    return std::nullopt; // expiry is enforced on read: no timer per entry
  }
  return it->second.records;
}

void ResolverCache::store(std::string_view name, RecordType type, const std::vector<ResourceRecord>& records) {
  if (!impl_) {
    return;
  }
  const std::uint64_t cap = impl_->options_.max_entries;
  if (cap == 0) {
    return;
  }
  // the cached entry lives for at least 30s, and for its TTL when longer. The
  // TTL of the entry is the smallest TTL of its records: the answer is stale as
  // soon as one of its records is.
  std::chrono::seconds ttl = k_min_cache_ttl;
  if (!records.empty()) {
    std::uint32_t record_ttl = records.front().ttl;
    for (const auto& record : records) {
      if (record.ttl < record_ttl) {
        record_ttl = record.ttl;
      }
    }
    const auto answer_ttl = std::chrono::seconds{record_ttl};
    if (answer_ttl > ttl) {
      ttl = answer_ttl;
    }
  }
  const auto expiry = std::chrono::steady_clock::now() + ttl;

  std::pmr::string key_name{name, &impl_->pool_};
  Impl::Key key{std::move(key_name), type};
  if (impl_->entries_.find(key) != impl_->entries_.end()) {
    auto& entry = impl_->entries_.at(key);
    entry.records = records;
    entry.expiry = expiry;
    return;
  }
  if (static_cast<std::uint64_t>(impl_->entries_.size()) >= cap) {
    // bound the cache: evict an expired entry first, then an arbitrary entry
    const auto now = std::chrono::steady_clock::now();
    bool evicted = false;
    for (auto it = impl_->entries_.begin(); it != impl_->entries_.end();) {
      if (now >= it->second.expiry) {
        it = impl_->entries_.erase(it);
        evicted = true;
        break;
      }
      ++it;
    }
    if (!evicted) {
      impl_->entries_.erase(impl_->entries_.begin());
    }
  }
  impl_->entries_.emplace(std::move(key), Impl::Entry{records, expiry});
}

namespace {

/// One in-flight resolution: a UDP query with retransmissions and a TCP
/// fallback when the response is truncated. Every reactor callback captures a
/// dojio::SharedValue to the query by value.
class Query {
public:
  /// Shared owner of a Query, captured by every reactor callback.
  using Ptr = dojio::SharedValue<Query>;

  Query(dojio::RingEngine& engine, const DnsRequestOptions& options, std::vector<dojio::Ipv4Endpoint> servers,
        std::vector<std::pmr::string> candidates, std::pmr::string requested_name, RecordType type,
        dojio::BoxPtr<detail::DnsContinuation> callback, std::uint16_t id, ResolverCache cache)
      : engine_(engine), options_(options), servers_(std::move(servers)), candidates_(std::move(candidates)),
        requested_(std::move(requested_name)), type_(type), callback_(std::move(callback)), id_(id),
        cache_(std::move(cache)), state_(cache_.resource()), wire_query_(state_.resource()),
        tcp_send_buf_(state_.resource()), tcp_accum_(state_.resource()) {}

  void start(const Ptr& self) { start_candidate(self); }

private:
  enum class TcpStage : std::uint8_t { Length, Body };

  // ---- candidate / server progression ------------------------------------

  void start_candidate(const Ptr& self) {
    if (done_) {
      return;
    }
    // a cached answer avoids the query entirely
    if (const auto cached = cache_.lookup(candidates_[candidate_index_], type_); cached.has_value()) {
      complete(dojio::Result<std::vector<ResourceRecord>>{*cached});
      return;
    }
    const std::vector<std::uint8_t> query =
        build_query(id_, candidates_[candidate_index_], type_, RecordClass::In, options_.recursion_desired);
    wire_query_.assign(query.begin(), query.end());
    attempt_ = 0;
    server_index_ = 0;
    start_udp(self);
  }

  void retry_or_fail(const Ptr& self, dojio::ErrorCode error) {
    if (done_) {
      return;
    }
    close_fd();
    attempt_ += 1;
    if (attempt_ < options_.attempts) {
      start_udp(self);
      return;
    }
    attempt_ = 0;
    server_index_ += 1;
    if (server_index_ < servers_.size()) {
      start_udp(self);
      return;
    }
    complete(tl::unexpected(error));
  }

  // ---- UDP ---------------------------------------------------------------

  void start_udp(const Ptr& self) {
    if (done_) {
      return;
    }
    close_fd();
    auto sock = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp,
                                     dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
    if (!sock.has_value()) {
      complete(tl::unexpected(sock.error()));
      return;
    }
    fd_ = *sock;
    engine_.submit(
        dojio::connect(fd_, servers_[server_index_]),
        [self](dojio::RingEngine&, dojio::Result<dojio::ConnectResult> r) { self->udp_connected(self, std::move(r)); });
  }

  void udp_connected(const Ptr& self, dojio::Result<dojio::ConnectResult> r) {
    if (done_) {
      return;
    }
    if (!r.has_value()) {
      retry_or_fail(self, r.error());
      return;
    }
    arm_timer(self);
    engine_.submit(dojio::send(fd_, std::span<const std::uint8_t>{wire_query_.data(), wire_query_.size()}),
                   [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::span<const std::uint8_t>>> sr) {
                     self->udp_sent(self, std::move(sr));
                   });
  }

  void udp_sent(const Ptr& self, dojio::Result<dojio::SendResult<std::span<const std::uint8_t>>> r) {
    if (done_) {
      return;
    }
    if (!r.has_value()) {
      retry_or_fail(self, r.error());
      return;
    }
    const std::uint64_t requested = static_cast<std::uint64_t>(options_.max_udp_response);
    const std::uint64_t size = requested < static_cast<std::uint64_t>(recv_buf_.size())
                                   ? requested
                                   : static_cast<std::uint64_t>(recv_buf_.size());
    engine_.submit(dojio::recv(fd_, std::span<std::uint8_t>{recv_buf_.data(), static_cast<std::size_t>(size)}),
                   [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::span<std::uint8_t>>> rr) {
                     self->udp_received(self, std::move(rr));
                   });
  }

  void udp_received(const Ptr& self, dojio::Result<dojio::RecvResult<std::span<std::uint8_t>>> r) {
    if (done_) {
      return;
    }
    cancel_timer();
    if (!r.has_value() || r->size == 0) {
      retry_or_fail(self, r.has_value() ? dojio::ErrorCode{dojio::IoError{-ECONNRESET}} : r.error());
      return;
    }
    auto message = parse_message(std::span<const std::uint8_t>(recv_buf_.data(), static_cast<std::size_t>(r->size)));
    if (!message.has_value()) {
      retry_or_fail(self, message.error());
      return;
    }
    if (message->id != id_) {
      retry_or_fail(self, dojio::IoError{-EBADMSG});
      return;
    }
    if (message->truncated()) {
      start_tcp(self); // retry over TCP (RFC 1035 section 4.2.2)
      return;
    }
    handle_response(self, std::move(*message));
  }

  // ---- TCP fallback ------------------------------------------------------

  void start_tcp(const Ptr& self) {
    if (done_) {
      return;
    }
    close_fd();
    auto sock = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp,
                                     dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
    if (!sock.has_value()) {
      complete(tl::unexpected(sock.error()));
      return;
    }
    fd_ = *sock;
    tcp_accum_.clear();
    tcp_send_offset_ = 0;
    tcp_stage_ = TcpStage::Length;
    engine_.submit(
        dojio::connect(fd_, servers_[server_index_]),
        [self](dojio::RingEngine&, dojio::Result<dojio::ConnectResult> r) { self->tcp_connected(self, std::move(r)); });
  }

  void tcp_connected(const Ptr& self, dojio::Result<dojio::ConnectResult> r) {
    if (done_) {
      return;
    }
    if (!r.has_value()) {
      retry_or_fail(self, r.error());
      return;
    }
    arm_timer(self);
    // DNS over TCP frames the message with a two-byte length prefix (RFC 1035 4.2.2)
    tcp_send_buf_.clear();
    tcp_send_buf_.push_back(static_cast<std::uint8_t>((wire_query_.size() >> 8) & 0xFF));
    tcp_send_buf_.push_back(static_cast<std::uint8_t>(wire_query_.size() & 0xFF));
    tcp_send_buf_.insert(tcp_send_buf_.end(), wire_query_.begin(), wire_query_.end());
    tcp_send_offset_ = 0;
    submit_tcp_send(self);
  }

  void submit_tcp_send(const Ptr& self) {
    engine_.submit(dojio::send(fd_, std::span<const std::uint8_t>{tcp_send_buf_.data() + tcp_send_offset_,
                                                                  tcp_send_buf_.size() - tcp_send_offset_}),
                   [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::span<const std::uint8_t>>> r) {
                     self->tcp_sent(self, std::move(r));
                   });
  }

  void tcp_sent(const Ptr& self, dojio::Result<dojio::SendResult<std::span<const std::uint8_t>>> r) {
    if (done_) {
      return;
    }
    if (!r.has_value() || r->size == 0) {
      retry_or_fail(self, r.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : r.error());
      return;
    }
    tcp_send_offset_ += r->size;
    if (tcp_send_offset_ < tcp_send_buf_.size()) {
      submit_tcp_send(self);
      return;
    }
    submit_tcp_recv(self);
  }

  void submit_tcp_recv(const Ptr& self) {
    engine_.submit(dojio::recv(fd_, std::span<std::uint8_t>{tcp_recv_buf_.data(), tcp_recv_buf_.size()}),
                   [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::span<std::uint8_t>>> r) {
                     self->tcp_received(self, std::move(r));
                   });
  }

  void tcp_received(const Ptr& self, dojio::Result<dojio::RecvResult<std::span<std::uint8_t>>> r) {
    if (done_) {
      return;
    }
    if (!r.has_value() || r->size == 0) {
      retry_or_fail(self, r.has_value() ? dojio::ErrorCode{dojio::IoError{-ECONNRESET}} : r.error());
      return;
    }
    tcp_accum_.insert(tcp_accum_.end(), tcp_recv_buf_.begin(),
                      tcp_recv_buf_.begin() + static_cast<std::ptrdiff_t>(r->size));
    if (tcp_stage_ == TcpStage::Length) {
      if (tcp_accum_.size() < 2) {
        submit_tcp_recv(self);
        return;
      }
      tcp_body_length_ = (static_cast<std::uint64_t>(tcp_accum_[0]) << 8) | static_cast<std::uint64_t>(tcp_accum_[1]);
      tcp_stage_ = TcpStage::Body;
    }
    if (tcp_accum_.size() < 2 + tcp_body_length_) {
      submit_tcp_recv(self);
      return;
    }
    cancel_timer();
    auto message =
        parse_message(std::span<const std::uint8_t>(tcp_accum_.data() + 2, static_cast<std::size_t>(tcp_body_length_)));
    if (!message.has_value()) {
      retry_or_fail(self, message.error());
      return;
    }
    if (message->id != id_) {
      retry_or_fail(self, dojio::IoError{-EBADMSG});
      return;
    }
    handle_response(self, std::move(*message));
  }

  // ---- shared helpers ----------------------------------------------------

  void arm_timer(const Ptr& self) {
    cancel_timer(); // never leave the previous timer armed
    timer_generation_ += 1;
    const std::uint64_t generation = timer_generation_;
    timer_id_ = engine_.submit(dojio::Timer{options_.timeout},
                               [self, generation](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> r) {
                                 if (self->timer_generation_ != generation) {
                                   return;
                                 }
                                 self->timer_id_ = dojio::k_invalid_operation_id;
                                 if (!r.has_value() || self->done_) {
                                   return;
                                 }
                                 self->retry_or_fail(self, dojio::IoError{-ETIMEDOUT});
                               });
  }

  void cancel_timer() {
    if (timer_id_.value != 0) {
      engine_.cancel(timer_id_);
      timer_id_ = dojio::k_invalid_operation_id;
    }
  }

  void close_fd() {
    if (fd_) {
      engine_.submit(dojio::close(fd_), [](dojio::RingEngine&, dojio::Result<dojio::CloseResult>) {});
      fd_ = dojio::FileDescriptor{-1};
    }
  }

  void handle_response(const Ptr& self, Message message) {
    if (message.rcode == ResponseCode::NameError) {
      // NXDOMAIN: try the next search-domain candidate, if any
      if (candidate_index_ + 1 < candidates_.size()) {
        candidate_index_ += 1;
        start_candidate(self);
        return;
      }
      complete(tl::unexpected(dojio::IoError{-ENOENT}));
      return;
    }
    if (message.rcode != ResponseCode::NoError) {
      complete(tl::unexpected(dojio::IoError{-EIO}));
      return;
    }
    // the answer is cached under the queried candidate and under the name the
    // caller asked for, so a later lookup with either spelling hits the cache
    cache_.store(candidates_[candidate_index_], type_, message.answers);
    if (requested_ != candidates_[candidate_index_]) {
      cache_.store(requested_, type_, message.answers);
    }
    complete(dojio::Result<std::vector<ResourceRecord>>{std::move(message.answers)});
  }

  void complete(dojio::Result<std::vector<ResourceRecord>> result) {
    if (done_) {
      return;
    }
    done_ = true;
    cancel_timer();
    close_fd();
    auto callback = std::move(callback_);
    if (callback) {
      (*callback)(engine_, std::move(result));
    }
  }

  dojio::RingEngine& engine_;
  DnsRequestOptions options_;
  std::vector<dojio::Ipv4Endpoint> servers_;
  std::vector<std::pmr::string> candidates_;
  std::pmr::string requested_;
  RecordType type_;
  dojio::BoxPtr<detail::DnsContinuation> callback_;
  std::uint16_t id_;
  ResolverCache cache_;
  kiwaii::detail::RequestState state_;
  std::pmr::vector<std::uint8_t> wire_query_;
  std::array<std::uint8_t, 4096> recv_buf_{};
  dojio::FileDescriptor fd_;
  dojio::OperationId timer_id_{dojio::k_invalid_operation_id};
  std::uint64_t timer_generation_ = 0;
  std::uint64_t candidate_index_ = 0;
  std::uint64_t server_index_ = 0;
  std::uint32_t attempt_ = 0;
  bool done_ = false;
  // TCP state
  TcpStage tcp_stage_ = TcpStage::Length;
  std::pmr::vector<std::uint8_t> tcp_send_buf_;
  std::uint64_t tcp_send_offset_ = 0;
  std::pmr::vector<std::uint8_t> tcp_accum_;
  std::uint64_t tcp_body_length_ = 0;
  std::array<std::uint8_t, tcp_chunk_size> tcp_recv_buf_{};
};

} // namespace

PreparedDnsRequest prepare_dns_request(RecordType query_type, std::string_view name, DnsRequestOptions options) {
  if (options.resource == nullptr) {
    options.resource = std::pmr::get_default_resource();
  }
  PreparedDnsRequest request{options.resource};
  request.query_type = query_type;
  request.name.assign(name.data(), name.size());
  request.options = std::move(options);
  return request;
}

dojio::OperationId submit(dojio::RingEngine& engine, PreparedDnsRequest request, ResolverCache cache,
                          dojio::BoxPtr<detail::DnsContinuation> callback) {
  if (!cache.valid()) {
    cache = ResolverCache::make();
  }

  // resolve the nameserver list (explicit or from /etc/resolv.conf)
  DnsRequestOptions options = std::move(request.options);
  if (options.resource == nullptr) {
    options.resource = std::pmr::get_default_resource();
  }
  std::vector<dojio::Ipv4Endpoint> servers = options.nameservers;
  if (servers.empty()) {
    auto conf = load_resolv_conf();
    if (!conf.has_value()) {
      if (callback) {
        (*callback)(engine, tl::unexpected(dojio::IoError{-EINVAL})); // no nameserver configuration
      }
      return dojio::k_invalid_operation_id;
    }
    for (const auto& nameserver : conf->nameservers) {
      auto endpoint = dojio::Ipv4Endpoint::parse(nameserver.address, nameserver.port);
      if (endpoint.has_value()) {
        servers.push_back(*endpoint); // IPv6 nameservers cannot be queried over dojio's IPv4 connect
      }
    }
    if (options.search.empty()) {
      options.search = conf->search;
    }
    options.timeout = std::chrono::milliseconds{conf->timeout_ms};
    options.attempts = conf->attempts;
  }
  if (servers.empty()) {
    if (callback) {
      (*callback)(engine, tl::unexpected(dojio::IoError{-EINVAL})); // no usable IPv4 nameserver
    }
    return dojio::k_invalid_operation_id;
  }

  const std::string normalized = normalize_name(request.name);
  const bool fully_qualified = !request.name.empty() && request.name.back() == '.';

  // resolv.conf(5) search semantics: a name with at least `ndots` dots is tried
  // as an absolute name first, then through the search list; below the
  // threshold the search list is tried first. An explicit trailing dot means
  // the name is already absolute and no search domain is appended.
  std::vector<std::pmr::string> candidates;
  // query bookkeeping outlives submit(): never allocate it from a request arena
  std::pmr::memory_resource* const query_resource = std::pmr::new_delete_resource();
  const auto push_candidate = [&](std::string_view candidate) {
    candidates.emplace_back(candidate.data(), candidate.size(), query_resource);
  };
  if (fully_qualified) {
    push_candidate(normalized);
  } else {
    const auto dots = static_cast<std::uint32_t>(std::count(normalized.begin(), normalized.end(), '.'));
    const bool absolute_first = dots >= options.ndots;
    if (absolute_first) {
      push_candidate(normalized);
    }
    for (const auto& domain : options.search) {
      if (!domain.empty()) {
        const std::string candidate = normalized + "." + domain;
        push_candidate(candidate);
      }
    }
    if (!absolute_first) {
      push_candidate(normalized);
    }
  }

  const std::uint16_t id = cache.next_query_id();
  std::pmr::string requested{normalized.data(), normalized.size(), query_resource};
  // the query state is held by reactor callbacks and may outlive the request
  // resource: its control block is allocated globally
  auto query = Query::Ptr::make_with_allocator(std::pmr::new_delete_resource(), engine, options, std::move(servers),
                                               std::move(candidates), std::move(requested), request.query_type,
                                               std::move(callback), id, std::move(cache));
  query->start(query);
  return dojio::k_invalid_operation_id;
}

} // namespace kiwaii::dns
