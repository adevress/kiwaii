#include <kiwaii/dns/resolver.hpp>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <unordered_map>
#include <utility>
#include <vector>

#include <dojio/contracts.hpp>
#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/operations.hpp>
#include <dojio/result.hpp>

#include <kiwaii/detail/scratch.hpp>
#include <kiwaii/dns/name.hpp>
#include <kiwaii/dns/resolv_conf.hpp>

namespace kiwaii::dns {

namespace {

/// Maximum size of one TCP read chunk.
constexpr std::uint64_t tcp_chunk_size = 4096;

/// Largest allocation served by the cache's local pool; larger blocks fall
/// through to the pool's upstream resource.
constexpr std::size_t k_local_pool_max_block = 2048;

} // namespace

/// Implementation of the shared ResolverCache: the parsed configuration, the
/// answer cache and the query id source. It holds no reference to itself.
struct ResolverCache::Impl {
  /// Key of a cached answer: a normalized (lowercase, no trailing dot) name and
  /// the queried record type.
  struct Key {
    std::pmr::string name;
    RecordType type = RecordType::A;
  };

  struct KeyHash {
    [[nodiscard]] std::size_t operator()(const Key& key) const noexcept {
      // FNV-1a over the name, then mixed with the type
      std::uint64_t h = 1469598103934665603ULL;
      for (const char c : key.name) {
        h ^= static_cast<unsigned char>(c);
        h *= 1099511628211ULL;
      }
      h ^= static_cast<std::uint64_t>(key.type);
      return static_cast<std::size_t>(h);
    }
  };

  struct KeyEqual {
    [[nodiscard]] bool operator()(const Key& a, const Key& b) const noexcept {
      return a.type == b.type && a.name == b.name;
    }
  };

  struct Entry {
    std::vector<ResourceRecord> records;
    std::chrono::steady_clock::time_point expiry;
  };

  using Map = std::pmr::unordered_map<Key, Entry, KeyHash, KeyEqual>;

  /// One in-flight resolution: a UDP query with retransmissions and a TCP
  /// fallback when the response is truncated. Every reactor callback captures a
  /// dojio::SharedValue to the query by value, so the query outlives the ops.
  struct Query;

  explicit Impl(ResolverCacheOptions opts)
      : options(std::move(opts)),
        pool(std::pmr::pool_options{.max_blocks_per_chunk = 0, .largest_required_pool_block = k_local_pool_max_block},
             options.resource),
        cache(&pool) {
    std::vector<dojio::Ipv4Endpoint> servers = options.nameservers;
    if (servers.empty()) {
      auto conf = load_resolv_conf();
      if (!conf.has_value()) {
        // no resolv.conf and no explicit nameserver: every resolve fails
        config_error = dojio::ErrorCode{dojio::IoError{-ENOENT}};
        return;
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
      config_error = dojio::ErrorCode{dojio::IoError{-ENOTSUP}};
      return;
    }
    nameservers = std::move(servers);
  }

  /// Returns the cached answer for name / type when present and not expired.
  [[nodiscard]] std::optional<std::vector<ResourceRecord>> lookup(const std::pmr::string& name, RecordType type) {
    const Key key{std::pmr::string{name, &pool}, type};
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

  /// Caches an answer for max(min_ttl, smallest record TTL), evicting entries
  /// when the cache is full.
  void store(const std::pmr::string& name, RecordType type, const std::vector<ResourceRecord>& records) {
    if (records.empty() || options.max_entries == 0) {
      return; // negative answers are not cached, a zero limit disables caching
    }
    std::uint32_t ttl = 0;
    bool first = true;
    for (const auto& record : records) {
      if (first || record.ttl < ttl) {
        ttl = record.ttl;
        first = false;
      }
    }
    const auto minimum = std::chrono::duration_cast<std::chrono::seconds>(options.min_ttl);
    const auto lifetime = std::max(minimum, std::chrono::seconds{ttl});
    evict_if_full();
    const Key key{std::pmr::string{name, &pool}, type};
    cache.insert_or_assign(key, Entry{records, std::chrono::steady_clock::now() + lifetime});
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
    // still full: drop the entry that expires first
    auto victim = cache.begin();
    for (auto it = cache.begin(); it != cache.end(); ++it) {
      if (it->second.expiry < victim->second.expiry) {
        victim = it;
      }
    }
    cache.erase(victim);
  }

  ResolverCacheOptions options;
  std::vector<dojio::Ipv4Endpoint> nameservers;
  std::optional<dojio::ErrorCode> config_error;
  std::uint16_t next_id = 1;
  /// Local pool of the cache: serves every allocation up to 2048 bytes, larger
  /// ones fall through to options.resource (global by default).
  std::pmr::unsynchronized_pool_resource pool;
  Map cache;
};

/// One in-flight DNS resolution. The state is owned by a dojio::SharedValue
/// captured by every reactor callback; it holds the cache alive for the
/// duration of the query and owns the 16 KiB scratch arena of the request.
struct ResolverCache::Impl::Query {
  using Ptr = dojio::SharedValue<Query>;

  Query(dojio::SharedValue<Impl> cache, dojio::RingEngine& engine, std::vector<std::string> candidates, RecordType type,
        dojio::BoxPtr<detail::DnsContinuation> callback, std::uint16_t id)
      : cache_(std::move(cache)), engine_(engine),
        scratch_(std::make_unique<kiwaii::detail::ScratchArena>(&cache_->pool)), candidates_(scratch_->resource()),
        type_(type), callback_(std::move(callback)), id_(id) {
    for (auto& candidate : candidates) {
      candidates_.push_back(std::pmr::string{candidate, scratch_->resource()});
    }
  }

  void start(const Ptr& self) { start_candidate(self); }

private:
  enum class TcpStage : std::uint8_t { Length, Body };

  // ---- candidate / server progression ------------------------------------

  void start_candidate(const Ptr& self) {
    if (done_) {
      return;
    }
    current_name_ = candidates_[candidate_index_];
    wire_query_ = build_query(id_, current_name_, type_, RecordClass::In, cache_->options.recursion_desired);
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
    if (attempt_ < cache_->options.attempts) {
      start_udp(self);
      return;
    }
    attempt_ = 0;
    server_index_ += 1;
    if (server_index_ < cache_->nameservers.size()) {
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
        dojio::connect(fd_, cache_->nameservers[server_index_]),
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
    engine_.submit(dojio::send(fd_, wire_query_),
                   [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::vector<std::uint8_t>>> sr) {
                     self->udp_sent(self, std::move(sr));
                   });
  }

  void udp_sent(const Ptr& self, dojio::Result<dojio::SendResult<std::vector<std::uint8_t>>> r) {
    if (done_) {
      return;
    }
    if (!r.has_value()) {
      retry_or_fail(self, r.error());
      return;
    }
    std::vector<std::uint8_t> buffer(static_cast<std::size_t>(cache_->options.max_udp_response), 0);
    engine_.submit(dojio::recv(fd_, std::move(buffer)),
                   [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::vector<std::uint8_t>>> rr) {
                     self->udp_received(self, std::move(rr));
                   });
  }

  void udp_received(const Ptr& self, dojio::Result<dojio::RecvResult<std::vector<std::uint8_t>>> r) {
    if (done_) {
      return;
    }
    cancel_timer();
    if (!r.has_value() || r->size == 0) {
      retry_or_fail(self, r.has_value() ? dojio::ErrorCode{dojio::IoError{-ECONNRESET}} : r.error());
      return;
    }
    auto message = parse_message(std::span<const std::uint8_t>(r->buffer.data(), static_cast<std::size_t>(r->size)));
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
        dojio::connect(fd_, cache_->nameservers[server_index_]),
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
    const std::string_view view{reinterpret_cast<const char*>(tcp_send_buf_.data()) + tcp_send_offset_,
                                tcp_send_buf_.size() - tcp_send_offset_};
    engine_.submit(dojio::send(fd_, view),
                   [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::string_view>> r) {
                     self->tcp_sent(self, std::move(r));
                   });
  }

  void tcp_sent(const Ptr& self, dojio::Result<dojio::SendResult<std::string_view>> r) {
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
    std::vector<std::uint8_t> chunk(static_cast<std::size_t>(tcp_chunk_size), 0);
    engine_.submit(dojio::recv(fd_, std::move(chunk)),
                   [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::vector<std::uint8_t>>> r) {
                     self->tcp_received(self, std::move(r));
                   });
  }

  void tcp_received(const Ptr& self, dojio::Result<dojio::RecvResult<std::vector<std::uint8_t>>> r) {
    if (done_) {
      return;
    }
    if (!r.has_value() || r->size == 0) {
      retry_or_fail(self, r.has_value() ? dojio::ErrorCode{dojio::IoError{-ECONNRESET}} : r.error());
      return;
    }
    tcp_accum_.insert(tcp_accum_.end(), r->buffer.begin(), r->buffer.begin() + static_cast<std::ptrdiff_t>(r->size));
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
    timer_generation_ += 1;
    const std::uint64_t generation = timer_generation_;
    timer_id_ = engine_.submit(dojio::Timer{cache_->options.timeout},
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

  /// True when the response answers the question that was asked (same
  /// normalized name, type and class). A mismatched question must not be
  /// accepted, and above all must not be cached under the requested name.
  [[nodiscard]] bool question_matches(const Message& message) const {
    if (!message.is_response() || message.questions.size() != 1) {
      return false;
    }
    const Question& question = message.questions.front();
    const std::string normalized_question = normalize_name(question.name);
    return question.type == type_ && question.klass == RecordClass::In &&
           normalized_question == std::string_view{current_name_};
  }

  void handle_response(const Ptr& self, Message message) {
    if (!question_matches(message)) {
      retry_or_fail(self, dojio::IoError{-EBADMSG});
      return;
    }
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
    cache_->store(current_name_, type_, message.answers);
    complete(std::move(message.answers));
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

  dojio::SharedValue<Impl> cache_;
  dojio::RingEngine& engine_;
  std::unique_ptr<kiwaii::detail::ScratchArena> scratch_;
  std::pmr::vector<std::pmr::string> candidates_;
  RecordType type_;
  dojio::BoxPtr<detail::DnsContinuation> callback_;
  std::uint16_t id_;
  std::uint64_t candidate_index_ = 0;
  std::uint64_t server_index_ = 0;
  std::uint32_t attempt_ = 0;
  std::pmr::string current_name_;
  std::vector<std::uint8_t> wire_query_;
  dojio::FileDescriptor fd_;
  dojio::OperationId timer_id_{dojio::k_invalid_operation_id};
  std::uint64_t timer_generation_ = 0;
  bool done_ = false;
  // TCP state
  TcpStage tcp_stage_ = TcpStage::Length;
  std::vector<std::uint8_t> tcp_send_buf_;
  std::uint64_t tcp_send_offset_ = 0;
  std::vector<std::uint8_t> tcp_accum_;
  std::uint64_t tcp_body_length_ = 0;
};

// ---------------------------------------------------------------- ResolverCache

ResolverCache::ResolverCache() = default;
ResolverCache::ResolverCache(const ResolverCache& other) = default;
ResolverCache::ResolverCache(ResolverCache&& other) noexcept = default;
ResolverCache& ResolverCache::operator=(const ResolverCache& other) = default;
ResolverCache& ResolverCache::operator=(ResolverCache&& other) noexcept = default;
ResolverCache::~ResolverCache() = default;

ResolverCache::ResolverCache(dojio::SharedValue<Impl> impl) : impl_(std::move(impl)) {}

ResolverCache ResolverCache::make(ResolverCacheOptions options) {
  auto impl = dojio::SharedValue<Impl>::make_with_allocator(options.resource, std::move(options));
  return ResolverCache{std::move(impl)};
}

bool ResolverCache::valid() const noexcept { return static_cast<bool>(impl_); }

const ResolverCacheOptions& ResolverCache::options() const {
  static const ResolverCacheOptions empty{};
  return impl_ ? impl_->options : empty;
}

dojio::OperationId ResolverCache::resolve(dojio::RingEngine& engine, std::string_view name, RecordType type,
                                          dojio::BoxPtr<detail::DnsContinuation> callback) const {
  if (!impl_) {
    if (callback) {
      (*callback)(engine, tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}}));
    }
    return dojio::k_invalid_operation_id;
  }
  if (impl_->config_error.has_value()) {
    if (callback) {
      (*callback)(engine, tl::unexpected(*impl_->config_error));
    }
    return dojio::k_invalid_operation_id;
  }

  const std::string normalized = normalize_name(name);
  if (!is_valid_name(normalized)) {
    // an invalid name would otherwise be encoded as a root query and possibly
    // cached under a bogus key
    if (callback) {
      (*callback)(engine, tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}}));
    }
    return dojio::k_invalid_operation_id;
  }
  const bool fully_qualified = !name.empty() && name.back() == '.';

  // resolv.conf(5) search semantics: a name with at least `ndots` dots is tried
  // as an absolute name first, then through the search list; below the
  // threshold the search list is tried first. An explicit trailing dot means
  // the name is already absolute and no search domain is appended.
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

  // a cached candidate answers without any I/O
  for (const auto& candidate : candidates) {
    const std::pmr::string candidate_name{candidate, &impl_->pool};
    if (auto hit = impl_->lookup(candidate_name, type); hit.has_value()) {
      if (callback) {
        (*callback)(engine, dojio::Result<std::vector<ResourceRecord>>{std::move(*hit)});
      }
      return dojio::k_invalid_operation_id;
    }
  }

  const std::uint16_t id = impl_->next_id;
  impl_->next_id = static_cast<std::uint16_t>(impl_->next_id + 1);
  auto query = Impl::Query::Ptr::make_with_allocator(impl_->options.resource, impl_, engine, std::move(candidates),
                                                     type, std::move(callback), id);
  query->start(query);
  return dojio::k_invalid_operation_id;
}

DnsRequest prepare_dns_request(RecordType type, std::string_view name, std::pmr::memory_resource* resource) {
  return DnsRequest{type, std::string{name}, resource};
}

} // namespace kiwaii::dns
