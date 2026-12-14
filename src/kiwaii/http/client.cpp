#include <kiwaii/http/client.hpp>

#include <unistd.h>

#include <bitset>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <kiwaii/detail/scratch.hpp>
#include <kiwaii/http/compression.hpp>
#include <kiwaii/http/parser.hpp>
#include <kiwaii/tls/tls.hpp>

#include "socket_internal.hpp"

namespace kiwaii::client {

namespace {

/// Appends the decimal representation of value to out.
void append_uint(std::string& out, std::uint64_t value) {
  char buf[20];
  const auto [end, ec] = std::to_chars(buf, buf + sizeof(buf), value);
  (void)ec;
  out.append(buf, static_cast<std::size_t>(end - buf));
}

/// Formats value into buf and returns the view (hot path: no fmt).
std::string_view format_uint(char* buf, std::size_t size, std::uint64_t value) {
  const auto [end, ec] = std::to_chars(buf, buf + size, value);
  (void)ec;
  return std::string_view{buf, static_cast<std::size_t>(end - buf)};
}

/// Maps a cancelled I/O operation (the inactivity timer cancels the socket op)
/// to a timeout; any other error is forwarded unchanged.
[[nodiscard]] dojio::ErrorCode as_error(dojio::ErrorCode error) {
  if (std::holds_alternative<dojio::Cancelled>(error)) {
    return dojio::ErrorCode{dojio::IoError{-ETIMEDOUT}};
  }
  return error;
}

} // namespace

/// Implementation of the shared HttpSessionCache: the idle keep-alive
/// connections, the local pool every request arena falls back to, and the DNS
/// resolver cache.
struct HttpSessionCache::Impl {
  /// Pooling key of a connection: scheme (TLS), host and port.
  struct Origin {
    std::pmr::string host;
    std::uint16_t port = 80;
    bool tls = false;
  };

  struct OriginHash {
    [[nodiscard]] std::size_t operator()(const Origin& origin) const noexcept {
      std::uint64_t h = 1469598103934665603ULL;
      for (const char c : origin.host) {
        h ^= static_cast<unsigned char>(c);
        h *= 1099511628211ULL;
      }
      h ^= static_cast<std::uint64_t>(origin.port) << 1U;
      h ^= origin.tls ? 0x9E3779B97F4A7C15ULL : 0ULL;
      return static_cast<std::size_t>(h);
    }
  };

  struct OriginEqual {
    [[nodiscard]] bool operator()(const Origin& a, const Origin& b) const noexcept {
      return a.tls == b.tls && a.port == b.port && a.host == b.host;
    }
  };

  /// One keep-alive connection (defined below).
  struct Connection;

  explicit Impl(SessionCacheOptions opts, dns::ResolverCache res)
      : options(std::move(opts)), resolver(std::move(res)), pool(options.resource), idle(&pool) {}

  using ConnectionPtr = dojio::BoxPtr<Connection>;
  using IdleMap = std::pmr::unordered_map<Origin, std::pmr::vector<ConnectionPtr>, OriginHash, OriginEqual>;

  /// Takes a connection for origin out of the idle pool, or creates a fresh one.
  /// The connection is owned by the caller (and by the request callbacks it is
  /// moved into) until release() returns it to the pool.
  ConnectionPtr acquire(dojio::RingEngine& engine, const Origin& origin);
  /// Returns a live connection to the pool for reuse; a closed one is dropped.
  void release(const Origin& origin, ConnectionPtr connection);

  SessionCacheOptions options;
  dns::ResolverCache resolver;
  /// Local pool of the cache: the fallback of every per-request scratch arena.
  std::pmr::unsynchronized_pool_resource pool;
  IdleMap idle;
  std::uint64_t idle_count = 0;
};

/// One HTTP/1.1 keep-alive connection.
///
/// The connection has a single owner at a time: the session cache owns it while
/// it is idle in the pool, and a request moves the dojio::BoxPtr into its
/// reactor callbacks for the duration of the exchange. Only one socket
/// operation (connect, send or receive) is ever in flight, so no refcount is
/// needed; the inactivity timer is a lightweight canceller that captures only
/// the socket operation id, never the connection.
struct HttpSessionCache::Impl::Connection {
  using Ptr = dojio::BoxPtr<Connection>;

  /// Why the socket is currently read / written (which handler continues).
  enum class ReadPurpose : std::uint8_t { Plain, Handshake, App };
  enum class SendPurpose : std::uint8_t { Plain, Handshake, App };

  Connection(dojio::RingEngine& reactor, std::pmr::memory_resource* resource, Origin origin)
      : reactor_(reactor), origin_(std::move(origin)), resource_(resource),
        read_buf_(static_cast<std::size_t>(4096), '\0') {}

  ~Connection() {
    if (fd_) {
      ::close(fd_.value()); // C API boundary
      fd_ = dojio::FileDescriptor{-1};
    }
  }

  Connection(const Connection&) = delete;
  Connection& operator=(const Connection&) = delete;

  // ---- request setup / entry ---------------------------------------------

  /// Fills the per-request state, serializes the request and starts the
  /// exchange. self is moved through the reactor callbacks from here on.
  static void begin(Ptr self, dojio::SharedValue<Impl> impl, dojio::BoxPtr<detail::HttpResponseCallback> callback,
                    PreparedHttpRequest request);

  static void start(Ptr self, dojio::SharedValue<Impl> impl);

  // ---- connection / resolution -------------------------------------------

  static void on_resolved(Ptr self, dojio::SharedValue<Impl> impl,
                          dojio::Result<std::vector<dns::ResourceRecord>> result);
  static void connect(Ptr self, dojio::SharedValue<Impl> impl);
  static void on_connect(Ptr self, dojio::SharedValue<Impl> impl, dojio::Result<dojio::ConnectResult> r);

  // ---- plain socket I/O ---------------------------------------------------

  static void send_request(Ptr self, dojio::SharedValue<Impl> impl);
  static void on_send(Ptr self, dojio::SharedValue<Impl> impl, dojio::Result<dojio::SendResult<std::string_view>> r);
  static void recv(Ptr self, dojio::SharedValue<Impl> impl);
  static void on_recv(Ptr self, dojio::SharedValue<Impl> impl, dojio::Result<dojio::RecvResult<std::string>> r);
  static void on_eof(Ptr self, dojio::SharedValue<Impl> impl);
  static void finish(Ptr self, dojio::SharedValue<Impl> impl, dojio::Result<http::Response> result);
  static void fail(Ptr self, dojio::SharedValue<Impl> impl, dojio::ErrorCode error);

  // ---- TLS ----------------------------------------------------------------

  static bool start_tls(Ptr self, dojio::SharedValue<Impl> impl);
  static void tls_step(Ptr self, dojio::SharedValue<Impl> impl);
  static void tls_flush_handshake(Ptr self, dojio::SharedValue<Impl> impl);
  static void tls_read_handshake(Ptr self, dojio::SharedValue<Impl> impl);
  static void tls_drain(Ptr self, dojio::SharedValue<Impl> impl);
  static void tls_encrypt_and_send(Ptr self, dojio::SharedValue<Impl> impl);
  static void tls_flush_app(Ptr self, dojio::SharedValue<Impl> impl);

  // ---- response parsing ---------------------------------------------------

  enum class FeedResult : std::uint8_t { NeedMore, Complete, Error };
  [[nodiscard]] FeedResult feed(std::string_view data);

  // ---- timers -------------------------------------------------------------

  /// Arms the inactivity timer for the socket operation io_id: on expiry it
  /// cancels that operation, whose completion then reports a timeout.
  void arm_timer(const dojio::SharedValue<Impl>& impl, dojio::OperationId io_id);
  void cancel_timer();

  // ---- data ---------------------------------------------------------------

  dojio::RingEngine& reactor_;
  Origin origin_;
  std::pmr::memory_resource* resource_;
  dojio::FileDescriptor fd_{-1};
  dojio::Ipv4Endpoint endpoint_{};
  dojio::SharedValue<tls::Context> tls_context_;
  std::unique_ptr<tls::Session> tls_;

  // persistent socket / TLS buffers (reused across keep-alive requests)
  std::string read_buf_;
  std::string socket_buf_;  // ciphertext received from the socket
  std::string tls_out_buf_; // ciphertext to send to the socket
  std::uint64_t tls_out_offset_ = 0;
  std::string tls_plain_buf_; // decrypted plaintext scratch
  ReadPurpose read_purpose_ = ReadPurpose::Plain;
  SendPurpose send_purpose_ = SendPurpose::Plain;

  // per-request state
  dojio::BoxPtr<detail::HttpResponseCallback> callback_;
  std::unique_ptr<kiwaii::detail::ScratchArena> scratch_;
  std::unique_ptr<http::ResponseParser> parser_;
  std::string wire_; // serialized request
  std::uint64_t send_offset_ = 0;
  bool done_ = false;

  dojio::OperationId timer_id_{dojio::k_invalid_operation_id};

  /// Flag bit positions packed in a std::bitset (no multiple bool members).
  static constexpr std::size_t k_connecting = 0;
  static constexpr std::size_t k_connected = 1;
  static constexpr std::size_t k_closed = 2;
  static constexpr std::size_t k_server_close = 3;
  static constexpr std::size_t k_io_in_flight = 4;
  static constexpr std::size_t k_tls_handshake_done = 5;
  using Flags = std::bitset<6>;
  Flags flags_{};

  [[nodiscard]] bool connecting() const noexcept { return flags_.test(k_connecting); }
  void set_connecting(bool value) noexcept { flags_.set(k_connecting, value); }
  [[nodiscard]] bool connected() const noexcept { return flags_.test(k_connected); }
  void set_connected(bool value) noexcept { flags_.set(k_connected, value); }
  [[nodiscard]] bool closed() const noexcept { return flags_.test(k_closed); }
  void set_closed(bool value) noexcept { flags_.set(k_closed, value); }
  [[nodiscard]] bool server_close() const noexcept { return flags_.test(k_server_close); }
  void set_server_close(bool value) noexcept { flags_.set(k_server_close, value); }
  [[nodiscard]] bool io_in_flight() const noexcept { return flags_.test(k_io_in_flight); }
  void set_io_in_flight(bool value) noexcept { flags_.set(k_io_in_flight, value); }
  [[nodiscard]] bool tls_handshake_done() const noexcept { return flags_.test(k_tls_handshake_done); }
  void set_tls_handshake_done(bool value) noexcept { flags_.set(k_tls_handshake_done, value); }

  /// True when the connection is still usable for a new request.
  [[nodiscard]] bool reusable() const noexcept { return !closed() && !server_close(); }
};

// ---------------------------------------------------------------- timers

void HttpSessionCache::Impl::Connection::arm_timer(const dojio::SharedValue<Impl>& impl, dojio::OperationId io_id) {
  if (impl->options.timeout.count() <= 0 || timer_id_.value != 0) {
    return;
  }
  // The timer owns nothing: on expiry it cancels the socket operation, whose
  // completion (which owns the connection) reports the timeout.
  timer_id_ = reactor_.submit(dojio::Timer{impl->options.timeout},
                              [io_id](dojio::RingEngine& engine, dojio::Result<dojio::TimeoutResult> r) {
                                if (r.has_value()) {
                                  engine.cancel(io_id);
                                }
                              });
}

void HttpSessionCache::Impl::Connection::cancel_timer() {
  if (timer_id_.value != 0) {
    reactor_.cancel(timer_id_);
    timer_id_ = dojio::k_invalid_operation_id;
  }
}

// ---------------------------------------------------------------- Impl pool

HttpSessionCache::Impl::ConnectionPtr HttpSessionCache::Impl::acquire(dojio::RingEngine& engine, const Origin& origin) {
  const auto it = idle.find(origin);
  if (it != idle.end()) {
    while (!it->second.empty()) {
      ConnectionPtr connection = std::move(it->second.back());
      it->second.pop_back();
      idle_count -= 1;
      if (!connection->closed()) {
        return connection;
      }
    }
  }
  std::pmr::polymorphic_allocator<Connection> allocator{&pool};
  return ConnectionPtr::make_with_allocator(allocator, engine, &pool, origin);
}

void HttpSessionCache::Impl::release(const Origin& origin, ConnectionPtr connection) {
  if (!connection || !connection->reusable()) {
    return;
  }
  if (idle_count >= options.max_connections) {
    return; // the pool is full: drop the connection
  }
  idle[origin].push_back(std::move(connection));
  idle_count += 1;
}

// ---------------------------------------------------------------- request setup

void HttpSessionCache::Impl::Connection::begin(Ptr self, dojio::SharedValue<Impl> impl,
                                               dojio::BoxPtr<detail::HttpResponseCallback> callback,
                                               PreparedHttpRequest request) {
  const auto& cache_options = impl->options;
  http::ClientRequest out{cache_options.resource};
  out.method = request.method;
  out.target = std::move(request.url.target);
  out.headers = std::move(request.headers);
  out.body = std::move(request.body);
  if (!out.headers.contains("host")) {
    std::string host{self->origin_.host};
    const std::uint16_t default_port = self->origin_.tls ? 443 : 80;
    if (self->origin_.port != default_port) {
      host += ':';
      append_uint(host, self->origin_.port);
    }
    out.headers.set("host", host);
  }
  if (!out.headers.contains("user-agent")) {
    out.headers.set("user-agent", cache_options.user_agent);
  }
  if (cache_options.compression && !out.headers.contains("accept-encoding")) {
    out.headers.set("accept-encoding", "gzip, deflate");
  }
  if (!out.headers.contains("connection")) {
    out.headers.set("connection", "keep-alive");
  }
  out.version = http::Version::Http11;

  const bool head = request.method == http::Method::Head;
  self->callback_ = std::move(callback);
  self->scratch_ = std::make_unique<kiwaii::detail::ScratchArena>(&impl->pool);
  self->parser_ = std::make_unique<http::ResponseParser>(cache_options.max_header_size, cache_options.max_body_size,
                                                         head, cache_options.resource, self->scratch_->resource());
  self->wire_ = http::serialize_request(out);
  self->send_offset_ = 0;
  self->done_ = false;
  start(std::move(self), std::move(impl));
}

void HttpSessionCache::Impl::Connection::start(Ptr self, dojio::SharedValue<Impl> impl) {
  if (self->connected()) {
    send_request(std::move(self), std::move(impl));
    return;
  }
  if (auto literal = dojio::Ipv4Endpoint::parse(self->origin_.host, self->origin_.port); literal.has_value()) {
    self->endpoint_ = *literal;
    connect(std::move(self), std::move(impl));
    return;
  }
  // resolve the host name through the cache's DNS resolver (A records only:
  // dojio connects over IPv4)
  dojio::RingEngine& reactor = self->reactor_;
  const std::pmr::string host{self->origin_.host};
  auto resolver_callback = kiwaii::detail::make_callback<dojio::Result<std::vector<dns::ResourceRecord>>>(
      impl->options.resource, [self = std::move(self), impl](
                                  dojio::RingEngine&, dojio::Result<std::vector<dns::ResourceRecord>> result) mutable {
        on_resolved(std::move(self), std::move(impl), std::move(result));
      });
  impl->resolver.resolve(reactor, host, dns::RecordType::A, std::move(resolver_callback));
}

void HttpSessionCache::Impl::Connection::on_resolved(Ptr self, dojio::SharedValue<Impl> impl,
                                                     dojio::Result<std::vector<dns::ResourceRecord>> result) {
  if (self->closed()) {
    return;
  }
  if (!result.has_value() || result->empty()) {
    fail(std::move(self), std::move(impl),
         result.has_value() ? dojio::ErrorCode{dojio::IoError{-ENOENT}} : result.error());
    return;
  }
  self->endpoint_ = dojio::Ipv4Endpoint{result->front().ipv4, self->origin_.port};
  connect(std::move(self), std::move(impl));
}

void HttpSessionCache::Impl::Connection::connect(Ptr self, dojio::SharedValue<Impl> impl) {
  auto sock = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp,
                                   dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
  if (!sock.has_value()) {
    fail(std::move(self), std::move(impl), sock.error());
    return;
  }
  self->fd_ = *sock;
  http::detail::set_tcp_nodelay(self->fd_.value(), impl->options.tcp_nodelay);
  self->set_connecting(true);
  self->set_io_in_flight(true);
  Connection* raw = self.get();
  const dojio::OperationId io = self->reactor_.submit(
      dojio::connect(self->fd_, self->endpoint_),
      [self = std::move(self), impl](dojio::RingEngine&, dojio::Result<dojio::ConnectResult> r) mutable {
        self->set_io_in_flight(false);
        on_connect(std::move(self), std::move(impl), std::move(r));
      });
  raw->arm_timer(impl, io);
}

void HttpSessionCache::Impl::Connection::on_connect(Ptr self, dojio::SharedValue<Impl> impl,
                                                    dojio::Result<dojio::ConnectResult> r) {
  self->cancel_timer();
  self->set_connecting(false);
  if (!r.has_value()) {
    fail(std::move(self), std::move(impl), as_error(r.error()));
    return;
  }
  if (self->origin_.tls) {
    if (!start_tls(std::move(self), std::move(impl))) {
      return; // start_tls fails the request itself
    }
    return;
  }
  self->set_connected(true);
  send_request(std::move(self), std::move(impl));
}

// ---------------------------------------------------------------- plain I/O

void HttpSessionCache::Impl::Connection::send_request(Ptr self, dojio::SharedValue<Impl> impl) {
  if (self->origin_.tls) {
    tls_encrypt_and_send(std::move(self), std::move(impl));
    return;
  }
  const std::string_view view{self->wire_.data() + static_cast<std::size_t>(self->send_offset_),
                              self->wire_.size() - static_cast<std::size_t>(self->send_offset_)};
  self->set_io_in_flight(true);
  Connection* raw = self.get();
  const dojio::OperationId io = self->reactor_.submit(
      dojio::send(self->fd_, view),
      [self = std::move(self), impl](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::string_view>> r) mutable {
        self->set_io_in_flight(false);
        on_send(std::move(self), std::move(impl), std::move(r));
      });
  raw->arm_timer(impl, io);
}

void HttpSessionCache::Impl::Connection::on_send(Ptr self, dojio::SharedValue<Impl> impl,
                                                 dojio::Result<dojio::SendResult<std::string_view>> r) {
  self->cancel_timer();
  if (!r.has_value() || r->size == 0) {
    fail(std::move(self), std::move(impl),
         r.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : as_error(r.error()));
    return;
  }
  self->send_offset_ += r->size;
  if (self->send_offset_ < static_cast<std::uint64_t>(self->wire_.size())) {
    send_request(std::move(self), std::move(impl)); // partial write: send the rest
    return;
  }
  self->wire_.clear();
  self->send_offset_ = 0;
  recv(std::move(self), std::move(impl));
}

void HttpSessionCache::Impl::Connection::recv(Ptr self, dojio::SharedValue<Impl> impl) {
  if (self->origin_.tls) {
    self->read_purpose_ = ReadPurpose::App;
    self->socket_buf_.resize(static_cast<std::size_t>(impl->options.read_buffer_size));
    Connection* raw = self.get();
    const dojio::OperationId io = self->reactor_.submit(
        dojio::recv(self->fd_, std::move(self->socket_buf_)),
        [self = std::move(self), impl](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::string>> r) mutable {
          self->set_io_in_flight(false);
          if (r.has_value()) {
            self->socket_buf_ = std::move(r->buffer);
          }
          on_recv(std::move(self), std::move(impl), std::move(r));
        });
    raw->arm_timer(impl, io);
    return;
  }
  self->read_purpose_ = ReadPurpose::Plain;
  self->set_io_in_flight(true);
  Connection* raw = self.get();
  const dojio::OperationId io = self->reactor_.submit(
      dojio::recv(self->fd_, std::move(self->read_buf_)),
      [self = std::move(self), impl](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::string>> r) mutable {
        self->set_io_in_flight(false);
        if (r.has_value()) {
          self->read_buf_ = std::move(r->buffer);
        }
        on_recv(std::move(self), std::move(impl), std::move(r));
      });
  raw->arm_timer(impl, io);
}

void HttpSessionCache::Impl::Connection::on_recv(Ptr self, dojio::SharedValue<Impl> impl,
                                                 dojio::Result<dojio::RecvResult<std::string>> r) {
  self->cancel_timer();
  if (self->closed()) {
    return;
  }
  if (!r.has_value()) {
    fail(std::move(self), std::move(impl), as_error(r.error()));
    return;
  }
  if (r->size == 0) {
    on_eof(std::move(self), std::move(impl));
    return;
  }
  if (self->origin_.tls) {
    const auto bytes = std::span<const std::byte>(reinterpret_cast<const std::byte*>(self->socket_buf_.data()),
                                                  static_cast<std::size_t>(r->size));
    self->tls_->feed(bytes);
    tls_drain(std::move(self), std::move(impl));
    return;
  }
  const std::string_view data{self->read_buf_.data(), static_cast<std::size_t>(r->size)};
  switch (self->feed(data)) {
  case FeedResult::Complete: {
    http::Response response = self->parser_->take_response();
    finish(std::move(self), std::move(impl), dojio::Result<http::Response>{std::move(response)});
    return;
  }
  case FeedResult::Error:
    fail(std::move(self), std::move(impl), dojio::ErrorCode{dojio::IoError{-EBADMSG}});
    return;
  case FeedResult::NeedMore:
    break;
  }
  recv(std::move(self), std::move(impl));
}

void HttpSessionCache::Impl::Connection::on_eof(Ptr self, dojio::SharedValue<Impl> impl) {
  // a read-until-close body completes at EOF (RFC 9112 section 6.3)
  auto step = self->parser_->feed_eof();
  if (step.step == http::ResponseParser::Step::Message) {
    http::Response response = self->parser_->take_response();
    finish(std::move(self), std::move(impl), dojio::Result<http::Response>{std::move(response)});
    return;
  }
  fail(std::move(self), std::move(impl), dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
}

HttpSessionCache::Impl::Connection::FeedResult HttpSessionCache::Impl::Connection::feed(std::string_view data) {
  while (!data.empty()) {
    auto fr = parser_->feed(data);
    data = fr.rest;
    switch (fr.step) {
    case http::ResponseParser::Step::NeedMore:
      return FeedResult::NeedMore;
    case http::ResponseParser::Step::Error:
      return FeedResult::Error;
    case http::ResponseParser::Step::Interim:
      break; // 1xx: the parser already reset, keep feeding
    case http::ResponseParser::Step::Message:
      return FeedResult::Complete;
    }
  }
  return FeedResult::NeedMore;
}

// ---------------------------------------------------------------- completion

void HttpSessionCache::Impl::Connection::finish(Ptr self, dojio::SharedValue<Impl> impl,
                                                dojio::Result<http::Response> result) {
  self->cancel_timer();
  self->done_ = true;
  // transparently decode a negotiated content encoding (RFC 9110 section 8.4)
  if (result.has_value()) {
    http::Response& res = *result;
    if (const auto ce = res.headers.get("content-encoding"); ce.has_value() && !ce->empty()) {
      if (const auto enc = http::parse_encoding(*ce); enc.has_value() && *enc != http::Encoding::Identity) {
        auto dec = http::decompress(*enc, res.body, impl->options.max_body_size);
        if (!dec.has_value()) {
          result = tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
        } else {
          res.body = std::move(*dec);
          http::HeadersWriter rewritten{impl->options.resource};
          for (const auto& [name, header_value] : res.headers) {
            if (!http::header_name_equals(name, "content-encoding")) {
              rewritten.append(name, header_value);
            }
          }
          char len_buf[20];
          rewritten.set("content-length", format_uint(len_buf, sizeof(len_buf), res.body.size()));
          auto blob = rewritten.finalize();
          if (blob.has_value()) {
            auto reader = http::HeadersReader::create(std::move(*blob));
            if (reader.has_value()) {
              res.headers = std::move(*reader);
            }
          }
        }
      }
    }
    if (!result->keep_alive()) {
      self->set_server_close(true);
    }
  }
  dojio::BoxPtr<detail::HttpResponseCallback> callback = std::move(self->callback_);
  dojio::RingEngine& reactor = self->reactor_;
  const bool reuse = result.has_value() && self->reusable();
  // release the connection before invoking the callback so a request submitted
  // from the callback can reuse it
  if (reuse) {
    impl->release(self->origin_, std::move(self));
  } else {
    self.reset();
  }
  if (callback) {
    (*callback)(reactor, std::move(result));
  }
}

void HttpSessionCache::Impl::Connection::fail(Ptr self, dojio::SharedValue<Impl> impl, dojio::ErrorCode error) {
  (void)impl;
  self->cancel_timer();
  dojio::BoxPtr<detail::HttpResponseCallback> callback = std::move(self->callback_);
  dojio::RingEngine& reactor = self->reactor_;
  self.reset(); // a failed connection is never reused
  if (callback) {
    (*callback)(reactor, tl::unexpected(error));
  }
}

// ---------------------------------------------------------------- TLS

bool HttpSessionCache::Impl::Connection::start_tls(Ptr self, dojio::SharedValue<Impl> impl) {
  self->tls_context_ = tls::Context::create(impl->options.ca_file, impl->options.verify_peer);
  if (!self->tls_context_) {
    fail(std::move(self), std::move(impl), dojio::ErrorCode{dojio::IoError{-EIO}});
    return false;
  }
  auto session = tls::Session::create(*self->tls_context_, std::string{self->origin_.host});
  if (!session.has_value()) {
    fail(std::move(self), std::move(impl), dojio::ErrorCode{dojio::IoError{-EINVAL}});
    return false;
  }
  self->tls_ = std::move(*session);
  tls_step(std::move(self), std::move(impl));
  return true;
}

void HttpSessionCache::Impl::Connection::tls_step(Ptr self, dojio::SharedValue<Impl> impl) {
  if (self->closed()) {
    return;
  }
  const auto status = self->tls_->handshake();
  switch (status) {
  case tls::Session::Status::Ok:
    if (impl->options.verify_peer && !self->tls_->verify_ok()) {
      fail(std::move(self), std::move(impl), dojio::ErrorCode{dojio::IoError{-EACCES}});
      return;
    }
    self->set_tls_handshake_done(true);
    self->set_connected(true);
    send_request(std::move(self), std::move(impl));
    return;
  case tls::Session::Status::WantWrite:
    tls_flush_handshake(std::move(self), std::move(impl));
    return;
  case tls::Session::Status::WantRead:
    // the handshake may want to read while it still has bytes to send (the
    // ClientHello): flush them before waiting for the server
    if (self->tls_->pending_output() > 0) {
      tls_flush_handshake(std::move(self), std::move(impl));
      return;
    }
    tls_read_handshake(std::move(self), std::move(impl));
    return;
  default:
    fail(std::move(self), std::move(impl), dojio::ErrorCode{dojio::IoError{-EIO}});
    return;
  }
}

void HttpSessionCache::Impl::Connection::tls_flush_handshake(Ptr self, dojio::SharedValue<Impl> impl) {
  const std::uint64_t pending = self->tls_->pending_output();
  if (pending == 0) {
    tls_step(std::move(self), std::move(impl));
    return;
  }
  self->tls_out_buf_.resize(static_cast<std::size_t>(pending));
  const std::uint64_t drained = self->tls_->drain_output(
      std::span<std::byte>(reinterpret_cast<std::byte*>(self->tls_out_buf_.data()), self->tls_out_buf_.size()));
  self->tls_out_buf_.resize(static_cast<std::size_t>(drained));
  self->tls_out_offset_ = 0;
  if (self->tls_out_buf_.empty()) {
    tls_step(std::move(self), std::move(impl));
    return;
  }
  self->send_purpose_ = SendPurpose::Handshake;
  const std::string_view view{self->tls_out_buf_.data(), self->tls_out_buf_.size()};
  self->set_io_in_flight(true);
  Connection* raw = self.get();
  const dojio::OperationId io = self->reactor_.submit(
      dojio::send(self->fd_, view),
      [self = std::move(self), impl](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::string_view>> r) mutable {
        self->set_io_in_flight(false);
        self->cancel_timer();
        if (!r.has_value() || r->size == 0) {
          fail(std::move(self), std::move(impl),
               r.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : as_error(r.error()));
          return;
        }
        self->tls_out_offset_ += r->size;
        if (self->tls_out_offset_ < static_cast<std::uint64_t>(self->tls_out_buf_.size())) {
          // partial ciphertext write: resubmit the rest
          tls_flush_handshake(std::move(self), std::move(impl));
          return;
        }
        self->tls_out_buf_.clear();
        self->tls_out_offset_ = 0;
        tls_step(std::move(self), std::move(impl));
      });
  raw->arm_timer(impl, io);
}

void HttpSessionCache::Impl::Connection::tls_read_handshake(Ptr self, dojio::SharedValue<Impl> impl) {
  self->read_purpose_ = ReadPurpose::Handshake;
  self->socket_buf_.resize(static_cast<std::size_t>(impl->options.read_buffer_size));
  self->set_io_in_flight(true);
  Connection* raw = self.get();
  const dojio::OperationId io = self->reactor_.submit(
      dojio::recv(self->fd_, std::move(self->socket_buf_)),
      [self = std::move(self), impl](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::string>> r) mutable {
        self->set_io_in_flight(false);
        self->cancel_timer();
        if (!r.has_value()) {
          fail(std::move(self), std::move(impl), as_error(r.error()));
          return;
        }
        if (r->size == 0) {
          fail(std::move(self), std::move(impl), dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
          return;
        }
        self->socket_buf_ = std::move(r->buffer);
        const auto bytes = std::span<const std::byte>(reinterpret_cast<const std::byte*>(self->socket_buf_.data()),
                                                      static_cast<std::size_t>(r->size));
        self->tls_->feed(bytes);
        tls_step(std::move(self), std::move(impl));
      });
  raw->arm_timer(impl, io);
}

void HttpSessionCache::Impl::Connection::tls_drain(Ptr self, dojio::SharedValue<Impl> impl) {
  if (self->tls_plain_buf_.size() != static_cast<std::size_t>(impl->options.read_buffer_size)) {
    self->tls_plain_buf_.resize(static_cast<std::size_t>(impl->options.read_buffer_size));
  }
  for (;;) {
    std::uint64_t n = 0;
    const auto status = self->tls_->read(
        std::span<std::byte>(reinterpret_cast<std::byte*>(self->tls_plain_buf_.data()), self->tls_plain_buf_.size()),
        n);
    if (n > 0) {
      const std::string_view data{self->tls_plain_buf_.data(), static_cast<std::size_t>(n)};
      const FeedResult feed_result = self->feed(data);
      if (feed_result == FeedResult::Complete) {
        http::Response response = self->parser_->take_response();
        finish(std::move(self), std::move(impl), dojio::Result<http::Response>{std::move(response)});
        return;
      }
      if (feed_result == FeedResult::Error) {
        fail(std::move(self), std::move(impl), dojio::ErrorCode{dojio::IoError{-EBADMSG}});
        return;
      }
    }
    switch (status) {
    case tls::Session::Status::Ok:
      if (n == 0) {
        recv(std::move(self), std::move(impl));
        return;
      }
      break; // more plaintext may be buffered: decrypt again
    case tls::Session::Status::WantRead:
      recv(std::move(self), std::move(impl));
      return;
    case tls::Session::Status::WantWrite:
      tls_flush_app(std::move(self), std::move(impl)); // a TLS 1.3 key update
      return;
    case tls::Session::Status::Closed:
      on_eof(std::move(self), std::move(impl));
      return;
    case tls::Session::Status::Error:
      fail(std::move(self), std::move(impl), dojio::ErrorCode{dojio::IoError{-EBADMSG}});
      return;
    }
  }
}

void HttpSessionCache::Impl::Connection::tls_encrypt_and_send(Ptr self, dojio::SharedValue<Impl> impl) {
  if (self->tls_->pending_output() > 0) {
    tls_flush_app(std::move(self), std::move(impl));
    return;
  }
  const std::string_view view{self->wire_.data() + static_cast<std::size_t>(self->send_offset_),
                              self->wire_.size() - static_cast<std::size_t>(self->send_offset_)};
  std::uint64_t n = 0;
  const auto status =
      self->tls_->write(std::span<const std::byte>(reinterpret_cast<const std::byte*>(view.data()), view.size()), n);
  self->send_offset_ += n;
  if (status == tls::Session::Status::Error || status == tls::Session::Status::Closed) {
    fail(std::move(self), std::move(impl), dojio::ErrorCode{dojio::IoError{-EIO}});
    return;
  }
  if (self->tls_->pending_output() > 0) {
    tls_flush_app(std::move(self), std::move(impl));
    return;
  }
  if (self->send_offset_ >= static_cast<std::uint64_t>(self->wire_.size())) {
    self->wire_.clear();
    self->send_offset_ = 0;
    recv(std::move(self), std::move(impl));
    return;
  }
  tls_encrypt_and_send(std::move(self), std::move(impl)); // nothing pending but plaintext left
}

void HttpSessionCache::Impl::Connection::tls_flush_app(Ptr self, dojio::SharedValue<Impl> impl) {
  const std::uint64_t pending = self->tls_->pending_output();
  if (pending == 0) {
    if (self->send_offset_ >= static_cast<std::uint64_t>(self->wire_.size())) {
      self->wire_.clear();
      self->send_offset_ = 0;
      recv(std::move(self), std::move(impl));
    } else {
      tls_encrypt_and_send(std::move(self), std::move(impl));
    }
    return;
  }
  self->tls_out_buf_.resize(static_cast<std::size_t>(pending));
  const std::uint64_t drained = self->tls_->drain_output(
      std::span<std::byte>(reinterpret_cast<std::byte*>(self->tls_out_buf_.data()), self->tls_out_buf_.size()));
  self->tls_out_buf_.resize(static_cast<std::size_t>(drained));
  self->tls_out_offset_ = 0;
  self->send_purpose_ = SendPurpose::App;
  const std::string_view view{self->tls_out_buf_.data(), self->tls_out_buf_.size()};
  self->set_io_in_flight(true);
  Connection* raw = self.get();
  const dojio::OperationId io = self->reactor_.submit(
      dojio::send(self->fd_, view),
      [self = std::move(self), impl](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::string_view>> r) mutable {
        self->set_io_in_flight(false);
        self->cancel_timer();
        if (!r.has_value() || r->size == 0) {
          fail(std::move(self), std::move(impl),
               r.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : as_error(r.error()));
          return;
        }
        self->tls_out_offset_ += r->size;
        if (self->tls_out_offset_ < static_cast<std::uint64_t>(self->tls_out_buf_.size())) {
          tls_flush_app(std::move(self), std::move(impl)); // partial ciphertext write
          return;
        }
        self->tls_out_buf_.clear();
        self->tls_out_offset_ = 0;
        if (self->send_offset_ >= static_cast<std::uint64_t>(self->wire_.size())) {
          self->wire_.clear();
          self->send_offset_ = 0;
          recv(std::move(self), std::move(impl));
        } else {
          tls_encrypt_and_send(std::move(self), std::move(impl));
        }
      });
  raw->arm_timer(impl, io);
}

// ---------------------------------------------------------------- HttpSessionCache

HttpSessionCache::HttpSessionCache() = default;
HttpSessionCache::HttpSessionCache(const HttpSessionCache& other) = default;
HttpSessionCache::HttpSessionCache(HttpSessionCache&& other) noexcept = default;
HttpSessionCache& HttpSessionCache::operator=(const HttpSessionCache& other) = default;
HttpSessionCache& HttpSessionCache::operator=(HttpSessionCache&& other) noexcept = default;
HttpSessionCache::~HttpSessionCache() = default;

HttpSessionCache::HttpSessionCache(dojio::SharedValue<Impl> impl) : impl_(std::move(impl)) {}

HttpSessionCache HttpSessionCache::make(SessionCacheOptions options, dns::ResolverCache resolver) {
  auto impl = dojio::SharedValue<Impl>::make_with_allocator(options.resource, std::move(options), std::move(resolver));
  return HttpSessionCache{std::move(impl)};
}

bool HttpSessionCache::valid() const noexcept { return static_cast<bool>(impl_); }

dojio::OperationId HttpSessionCache::send(dojio::RingEngine& engine, PreparedHttpRequest request,
                                          dojio::BoxPtr<detail::HttpResponseCallback> callback) const {
  if (!impl_) {
    if (callback) {
      (*callback)(engine, tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}}));
    }
    return dojio::k_invalid_operation_id;
  }
  // the target is serialized into the request line verbatim: a caller may have
  // mutated it after prepare_http_request(), so re-validate it here
  const bool valid_target = !request.url.target.empty() && request.url.target.front() == '/' && [&request] {
    for (const char c : request.url.target) {
      const auto u = static_cast<unsigned char>(c);
      if (u <= 0x20 || u == 0x7F) {
        return false;
      }
    }
    return true;
  }();
  if (!valid_target || request.url.host.empty()) {
    if (callback) {
      (*callback)(engine, tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}}));
    }
    return dojio::k_invalid_operation_id;
  }
  const bool tls = request.url.is_tls();
  const Impl::Origin origin{std::pmr::string{request.url.host, &impl_->pool}, request.url.port, tls};
  Impl::ConnectionPtr connection = impl_->acquire(engine, origin);
  Impl::Connection::begin(std::move(connection), impl_, std::move(callback), std::move(request));
  return dojio::k_invalid_operation_id;
}

PreparedHttpRequest prepare_http_request(http::Method method, http::Url url, HttpRequestOptions options) {
  PreparedHttpRequest request{options.resource};
  request.method = method;
  request.url = std::move(url);
  request.body = std::pmr::string{options.body, options.resource};
  if (!request.url.host.empty()) {
    std::string host{request.url.host};
    const std::uint16_t default_port = request.url.is_tls() ? 443 : 80;
    if (request.url.port != default_port) {
      host += ':';
      append_uint(host, request.url.port);
    }
    request.headers.set("host", host);
  }
  if (!request.body.empty()) {
    request.headers.set("content-type", options.content_type);
  }
  return request;
}

} // namespace kiwaii::client
