#include <kiwaii/http/client.hpp>

#include <unistd.h>

#include <bitset>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <deque>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>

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

} // namespace

/// Implementation of the shared HttpSessionCache: the pooled connections, the
/// local pool every request arena falls back to, and the DNS resolver cache.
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

  /// One pooled connection (defined below).
  struct Connection;

  explicit Impl(SessionCacheOptions opts, dns::ResolverCache res)
      : options(std::move(opts)), resolver(std::move(res)), pool(options.resource), connections(&pool) {}

  using ConnectionMap = std::pmr::unordered_map<Origin, dojio::SharedValue<Connection>, OriginHash, OriginEqual>;

  /// Returns the pooled connection of origin, replacing a closed one by a fresh
  /// connection (the old one is kept alive by its in-flight callbacks).
  dojio::SharedValue<Connection> get_or_create(dojio::RingEngine& engine, const Origin& origin);

  SessionCacheOptions options;
  dns::ResolverCache resolver;
  /// Local pool of the cache: the fallback of every per-request scratch arena.
  std::pmr::unsynchronized_pool_resource pool;
  ConnectionMap connections;
};

/// One pooled HTTP/1.1 connection. It is owned by the cache and driven by
/// reactor callbacks that capture a dojio::SharedValue to the cache (keeping it
/// alive) plus a raw pointer to this connection; the connection never holds a
/// shared pointer to the cache, so no reference cycle forms.
struct HttpSessionCache::Impl::Connection {
  using Ptr = dojio::SharedValue<Connection>;

  Connection(dojio::RingEngine& reactor, std::pmr::memory_resource* resource, std::pmr::string host, std::uint16_t port,
             bool tls)
      : reactor_(reactor), host_(std::move(host)), port_(port), use_tls_(tls),
        read_buf_(static_cast<std::size_t>(4096), '\0'), resource_(resource) {}

  ~Connection() {
    if (fd_) {
      set_closed(true);
      ::close(fd_.value()); // C API boundary
      fd_ = dojio::FileDescriptor{-1};
    }
  }

  Connection(const Connection&) = delete;
  Connection& operator=(const Connection&) = delete;

  /// One queued request: its completion, its own response parser and the 16 KiB
  /// scratch arena backing that parser's transient header accumulation.
  struct Pending {
    dojio::BoxPtr<detail::HttpResponseCallback> cb;
    bool head = false;
    std::unique_ptr<kiwaii::detail::ScratchArena> scratch;
    std::unique_ptr<http::ResponseParser> parser;
  };

  enum class ReadPurpose : std::uint8_t { Plain, Handshake, App };
  enum class SendPurpose : std::uint8_t { Plain, Handshake, App };

  // ---- timers -------------------------------------------------------------

  void arm_timer(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    if (impl->options.timeout.count() <= 0 || timer_id_.value != 0) {
      return;
    }
    timer_generation_ += 1;
    const std::uint64_t generation = timer_generation_;
    timer_in_flight_ = true; // a cancelled timer still completes through its callback
    timer_id_ = reactor_.submit(dojio::Timer{impl->options.timeout},
                                [impl, self, generation](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> r) {
                                  if (self->timer_generation_ != generation) {
                                    return; // a newer timer owns timer_in_flight_
                                  }
                                  self->timer_in_flight_ = false;
                                  self->timer_id_ = dojio::k_invalid_operation_id;
                                  if (!r.has_value() || self->closed()) {
                                    return;
                                  }
                                  self->fail_all(impl, self, dojio::IoError{-ETIMEDOUT});
                                  self->shutdown(impl, self);
                                });
  }

  void cancel_timer() {
    if (timer_id_.value != 0) {
      reactor_.cancel(timer_id_);
      timer_id_ = dojio::k_invalid_operation_id;
    }
  }

  // ---- request admission --------------------------------------------------

  void enqueue(const dojio::SharedValue<Impl>& impl, const Ptr& self, PreparedHttpRequest request,
               dojio::BoxPtr<detail::HttpResponseCallback> callback) {
    const auto& cache_options = impl->options;
    http::ClientRequest out{cache_options.resource};
    out.method = request.method;
    out.target = std::move(request.url.target);
    out.headers = std::move(request.headers);
    out.body = std::move(request.body);
    if (!out.headers.contains("host")) {
      std::string host{host_};
      const std::uint16_t default_port = use_tls_ ? 443 : 80;
      if (port_ != default_port) {
        host += ':';
        append_uint(host, port_);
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

    Pending pending;
    pending.head = request.method == http::Method::Head;
    pending.cb = std::move(callback);
    pending.scratch = std::make_unique<kiwaii::detail::ScratchArena>(&impl->pool);
    pending.parser =
        std::make_unique<http::ResponseParser>(cache_options.max_header_size, cache_options.max_body_size, pending.head,
                                               cache_options.resource, pending.scratch->resource());
    pending_.push_back(std::move(pending));
    write_queue_.push_back(http::serialize_request(out));
    arm_timer(impl, self);
    if (!started_) {
      started_ = true;
      start(impl, self);
      return;
    }
    if (connected() && !connecting()) {
      kick_writer(impl, self);
    }
  }

  // ---- resolution / connection -------------------------------------------

  void start(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    if (auto literal = dojio::Ipv4Endpoint::parse(host_, port_); literal.has_value()) {
      endpoint_ = *literal;
      begin_connect(impl, self);
      return;
    }
    // resolve the host name through the cache's DNS resolver (A records only:
    // dojio connects over IPv4)
    resolving_ = true;
    auto callback = kiwaii::detail::make_callback<dojio::Result<std::vector<dns::ResourceRecord>>>(
        impl->options.resource,
        [impl, self](dojio::RingEngine&, dojio::Result<std::vector<dns::ResourceRecord>> result) {
          self->on_resolved(impl, self, std::move(result));
        });
    impl->resolver.resolve(reactor_, host_, dns::RecordType::A, std::move(callback));
  }

  void on_resolved(const dojio::SharedValue<Impl>& impl, const Ptr& self,
                   dojio::Result<std::vector<dns::ResourceRecord>> result) {
    resolving_ = false;
    if (closed()) {
      return;
    }
    if (!result.has_value() || result->empty()) {
      fail_all(impl, self, result.has_value() ? dojio::ErrorCode{dojio::IoError{-ENOENT}} : result.error());
      shutdown(impl, self);
      return;
    }
    endpoint_ = dojio::Ipv4Endpoint{result->front().ipv4, port_};
    begin_connect(impl, self);
  }

  void begin_connect(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    auto sock = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp,
                                     dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
    if (!sock.has_value()) {
      fail_all(impl, self, sock.error());
      shutdown(impl, self);
      return;
    }
    fd_ = *sock;
    http::detail::set_tcp_nodelay(fd_.value(), impl->options.tcp_nodelay);
    set_connecting(true);
    arm_timer(impl, self);
    reactor_.submit(dojio::connect(fd_, endpoint_),
                    [impl, self](dojio::RingEngine&, dojio::Result<dojio::ConnectResult> r) {
                      self->on_connect(impl, self, std::move(r));
                    });
  }

  void on_connect(const dojio::SharedValue<Impl>& impl, const Ptr& self, dojio::Result<dojio::ConnectResult> r) {
    cancel_timer();
    if (!r.has_value()) {
      set_connecting(false);
      fail_all(impl, self, r.error());
      shutdown(impl, self);
      return;
    }
    if (use_tls_) {
      if (!start_tls(impl, self)) {
        fail_all(impl, self, dojio::ErrorCode{dojio::IoError{-EIO}});
        shutdown(impl, self);
      }
      return;
    }
    set_connecting(false);
    set_connected(true);
    do_read(impl, self);
    kick_writer(impl, self);
  }

  // ---- TLS ----------------------------------------------------------------

  bool start_tls(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    tls_context_ = tls::Context::create(impl->options.ca_file, impl->options.verify_peer);
    if (!tls_context_) {
      return false;
    }
    auto session = tls::Session::create(*tls_context_, std::string{host_});
    if (!session.has_value()) {
      return false;
    }
    tls_ = std::move(*session);
    tls_handshake_step(impl, self);
    return true;
  }

  void tls_handshake_step(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    if (closed()) {
      return;
    }
    const auto status = tls_->handshake();
    switch (status) {
    case tls::Session::Status::Ok:
      if (impl->options.verify_peer && !tls_->verify_ok()) {
        fail_all(impl, self, dojio::ErrorCode{dojio::IoError{-EACCES}});
        shutdown(impl, self);
        return;
      }
      set_tls_handshake_done(true);
      set_connecting(false);
      set_connected(true);
      do_read(impl, self);
      kick_writer(impl, self);
      return;
    case tls::Session::Status::WantWrite:
      tls_flush_handshake(impl, self);
      return;
    case tls::Session::Status::WantRead:
      if (tls_->pending_output() > 0) {
        tls_flush_handshake(impl, self);
        return;
      }
      tls_read_handshake(impl, self);
      return;
    default:
      fail_all(impl, self, dojio::ErrorCode{dojio::IoError{-EIO}});
      shutdown(impl, self);
      return;
    }
  }

  void tls_flush_handshake(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    const std::uint64_t pending = tls_->pending_output();
    if (pending == 0) {
      tls_handshake_step(impl, self);
      return;
    }
    tls_out_buf_.resize(static_cast<std::size_t>(pending));
    const std::uint64_t drained = tls_->drain_output(
        std::span<std::byte>(reinterpret_cast<std::byte*>(tls_out_buf_.data()), tls_out_buf_.size()));
    tls_out_buf_.resize(static_cast<std::size_t>(drained));
    tls_out_offset_ = 0;
    if (tls_out_buf_.empty()) {
      tls_handshake_step(impl, self);
      return;
    }
    set_send_in_flight(true);
    send_purpose_ = SendPurpose::Handshake;
    submit_socket_send(impl, self);
  }

  void tls_read_handshake(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    if (recv_in_flight()) {
      return;
    }
    set_recv_in_flight(true);
    read_purpose_ = ReadPurpose::Handshake;
    arm_timer(impl, self);
    socket_buf_.resize(static_cast<std::size_t>(impl->options.read_buffer_size));
    submit_socket_recv(impl, self);
  }

  void submit_socket_send(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    const std::string_view view{tls_out_buf_.data() + static_cast<std::size_t>(tls_out_offset_),
                                tls_out_buf_.size() - static_cast<std::size_t>(tls_out_offset_)};
    send_op_id_ = reactor_.submit(
        dojio::send(fd_, view), [impl, self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::string_view>> r) {
          self->on_socket_send(impl, self, std::move(r));
        });
  }

  void on_socket_send(const dojio::SharedValue<Impl>& impl, const Ptr& self,
                      dojio::Result<dojio::SendResult<std::string_view>> r) {
    set_send_in_flight(false);
    send_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close(impl, self);
      return;
    }
    if (!r.has_value() || r->size == 0) {
      fail_all(impl, self, r.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : r.error());
      shutdown(impl, self);
      return;
    }
    tls_out_offset_ += r->size;
    if (tls_out_offset_ < static_cast<std::uint64_t>(tls_out_buf_.size())) {
      set_send_in_flight(true);
      submit_socket_send(impl, self);
      return;
    }
    tls_out_buf_.clear();
    tls_out_offset_ = 0;
    if (send_purpose_ == SendPurpose::Handshake) {
      tls_handshake_step(impl, self);
      return;
    }
    if (resume_read_after_flush()) {
      set_resume_read_after_flush(false);
      tls_drain_plaintext(impl, self);
      return;
    }
    if (write_busy()) {
      if (send_offset_ < static_cast<std::uint64_t>(send_buf_.size())) {
        tls_encrypt_and_send(impl, self);
        return;
      }
      finish_app_send(impl, self);
    }
  }

  void submit_socket_recv(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    recv_op_id_ = reactor_.submit(dojio::recv(fd_, std::move(socket_buf_)),
                                  [impl, self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::string>> r) {
                                    self->on_socket_recv(impl, self, std::move(r));
                                  });
  }

  void on_socket_recv(const dojio::SharedValue<Impl>& impl, const Ptr& self,
                      dojio::Result<dojio::RecvResult<std::string>> r) {
    set_recv_in_flight(false);
    recv_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close(impl, self);
      return;
    }
    if (!r.has_value()) {
      fail_all(impl, self, r.error());
      shutdown(impl, self);
      return;
    }
    if (r->size == 0) {
      if (read_purpose_ == ReadPurpose::Handshake) {
        fail_all(impl, self, dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
        shutdown(impl, self);
        return;
      }
      on_eof(impl, self);
      return;
    }
    socket_buf_ = std::move(r->buffer);
    const auto bytes = std::span<const std::byte>(reinterpret_cast<const std::byte*>(socket_buf_.data()),
                                                  static_cast<std::size_t>(r->size));
    tls_->feed(bytes);
    if (read_purpose_ == ReadPurpose::Handshake) {
      tls_handshake_step(impl, self);
      return;
    }
    tls_drain_plaintext(impl, self);
  }

  void tls_drain_plaintext(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    cancel_timer();
    if (tls_plain_buf_.size() != static_cast<std::size_t>(impl->options.read_buffer_size)) {
      tls_plain_buf_.resize(static_cast<std::size_t>(impl->options.read_buffer_size));
    }
    for (;;) {
      std::uint64_t n = 0;
      const auto status = tls_->read(
          std::span<std::byte>(reinterpret_cast<std::byte*>(tls_plain_buf_.data()), tls_plain_buf_.size()), n);
      if (n > 0) {
        feed(impl, self, std::string_view{tls_plain_buf_.data(), static_cast<std::size_t>(n)});
        if (closed()) {
          return;
        }
      }
      switch (status) {
      case tls::Session::Status::Ok:
        if (n == 0) {
          if (server_close() && pending_.empty()) {
            shutdown(impl, self);
            return;
          }
          do_read(impl, self);
          return;
        }
        break;
      case tls::Session::Status::WantRead:
        if (server_close() && pending_.empty()) {
          shutdown(impl, self);
          return;
        }
        do_read(impl, self);
        return;
      case tls::Session::Status::WantWrite:
        set_resume_read_after_flush(true);
        tls_flush_output(impl, self);
        return;
      case tls::Session::Status::Closed:
        on_eof(impl, self);
        return;
      case tls::Session::Status::Error:
        fail_all(impl, self, dojio::ErrorCode{dojio::IoError{-EBADMSG}});
        shutdown(impl, self);
        return;
      }
    }
  }

  void tls_encrypt_and_send(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    if (closed()) {
      return;
    }
    if (tls_->pending_output() > 0) {
      tls_flush_output(impl, self);
      return;
    }
    const std::string_view view{send_buf_.data() + static_cast<std::size_t>(send_offset_),
                                send_buf_.size() - static_cast<std::size_t>(send_offset_)};
    std::uint64_t n = 0;
    const auto status =
        tls_->write(std::span<const std::byte>(reinterpret_cast<const std::byte*>(view.data()), view.size()), n);
    send_offset_ += n;
    if (status == tls::Session::Status::Error || status == tls::Session::Status::Closed) {
      fail_all(impl, self, dojio::ErrorCode{dojio::IoError{-EIO}});
      shutdown(impl, self);
      return;
    }
    if (tls_->pending_output() > 0) {
      tls_flush_output(impl, self);
      return;
    }
    if (send_offset_ >= static_cast<std::uint64_t>(send_buf_.size())) {
      finish_app_send(impl, self);
      return;
    }
    tls_encrypt_and_send(impl, self);
  }

  void tls_flush_output(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    const std::uint64_t pending = tls_->pending_output();
    if (pending == 0) {
      return;
    }
    tls_out_buf_.resize(static_cast<std::size_t>(pending));
    const std::uint64_t drained = tls_->drain_output(
        std::span<std::byte>(reinterpret_cast<std::byte*>(tls_out_buf_.data()), tls_out_buf_.size()));
    tls_out_buf_.resize(static_cast<std::size_t>(drained));
    tls_out_offset_ = 0;
    set_send_in_flight(true);
    send_purpose_ = SendPurpose::App;
    submit_socket_send(impl, self);
  }

  void finish_app_send(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    set_write_busy(false);
    send_buf_.clear();
    send_offset_ = 0;
    if (closed()) {
      maybe_do_close(impl, self);
      return;
    }
    if (!write_queue_.empty()) {
      do_write(impl, self);
      return;
    }
    arm_timer(impl, self);
  }

  // ---- responses ----------------------------------------------------------

  void deliver(const dojio::SharedValue<Impl>& impl, const Ptr& self, http::Response res, Pending pending) {
    (void)self;
    const bool keep_alive = res.keep_alive();
    // transparently decode a negotiated content encoding (RFC 9110 section 8.4)
    if (const auto ce = res.headers.get("content-encoding"); ce.has_value() && !ce->empty()) {
      if (const auto enc = http::parse_encoding(*ce); enc.has_value() && *enc != http::Encoding::Identity) {
        auto dec = decompress(*enc, res.body, impl->options.max_body_size);
        if (!dec.has_value()) {
          if (pending.cb) {
            (*pending.cb)(reactor_, tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}}));
          }
          return;
        }
        res.body = std::move(*dec);
        // the header section is an immutable reader: rebuild it without the
        // Content-Encoding field and with the decoded length
        http::HeadersWriter rewritten{impl->options.resource};
        for (const auto& [name, header_value, hash] : res.headers) {
          (void)hash;
          if (!http::header_name_equals(name, "content-encoding")) {
            rewritten.set(name, header_value);
          }
        }
        char len_buf[20];
        rewritten.set("content-length", format_uint(len_buf, sizeof(len_buf), res.body.size()));
        auto rewritten_blob = rewritten.finalize();
        if (rewritten_blob.has_value()) {
          auto rewritten_reader = http::HeadersReader::create(std::move(*rewritten_blob));
          if (rewritten_reader.has_value()) {
            res.headers = std::move(*rewritten_reader);
          }
        }
      }
    }
    if (!keep_alive) {
      set_server_close(true);
    }
    if (pending.cb) {
      (*pending.cb)(reactor_, dojio::Result<http::Response>{std::move(res)});
    }
  }

  void feed(const dojio::SharedValue<Impl>& impl, const Ptr& self, std::string_view data) {
    while (!data.empty() && !closed()) {
      if (pending_.empty()) {
        fail_all(impl, self, dojio::IoError{-EBADMSG});
        shutdown(impl, self);
        return;
      }
      auto fr = pending_.front().parser->feed(data);
      data = fr.rest;
      switch (fr.step) {
      case http::ResponseParser::Step::NeedMore:
        return;
      case http::ResponseParser::Step::Error:
        fail_all(impl, self, dojio::IoError{-EBADMSG});
        shutdown(impl, self);
        return;
      case http::ResponseParser::Step::Interim:
        break;
      case http::ResponseParser::Step::Message: {
        http::Response res = pending_.front().parser->take_response();
        Pending pending = std::move(pending_.front());
        pending_.pop_front();
        deliver(impl, self, std::move(res), std::move(pending));
        if (pending_.empty()) {
          cancel_timer();
        } else {
          arm_timer(impl, self);
        }
        break;
      }
      }
    }
  }

  // ---- reading ------------------------------------------------------------

  void do_read(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    if (closed() || !connected() || recv_in_flight()) {
      return;
    }
    set_recv_in_flight(true);
    arm_timer(impl, self);
    if (use_tls_) {
      read_purpose_ = ReadPurpose::App;
      socket_buf_.resize(static_cast<std::size_t>(impl->options.read_buffer_size));
      submit_socket_recv(impl, self);
      return;
    }
    read_purpose_ = ReadPurpose::Plain;
    recv_op_id_ = reactor_.submit(dojio::recv(fd_, std::move(read_buf_)),
                                  [impl, self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::string>> r) {
                                    self->on_recv(impl, self, std::move(r));
                                  });
  }

  void on_recv(const dojio::SharedValue<Impl>& impl, const Ptr& self, dojio::Result<dojio::RecvResult<std::string>> r) {
    set_recv_in_flight(false);
    recv_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close(impl, self);
      return;
    }
    if (!r.has_value()) {
      fail_all(impl, self, r.error());
      shutdown(impl, self);
      return;
    }
    if (r->size == 0) {
      on_eof(impl, self);
      return;
    }
    cancel_timer();
    read_buf_ = std::move(r->buffer);
    const std::string_view data{read_buf_.data(), static_cast<std::size_t>(r->size)};
    feed(impl, self, data);
    read_buf_.resize(static_cast<std::size_t>(impl->options.read_buffer_size));
    if (closed()) {
      return;
    }
    if (server_close() && pending_.empty()) {
      shutdown(impl, self);
    } else {
      do_read(impl, self);
    }
  }

  void on_eof(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    if (!pending_.empty()) {
      auto fr = pending_.front().parser->feed_eof();
      if (fr.step == http::ResponseParser::Step::Message) {
        http::Response res = pending_.front().parser->take_response();
        Pending pending = std::move(pending_.front());
        pending_.pop_front();
        deliver(impl, self, std::move(res), std::move(pending));
      }
    }
    if (!pending_.empty()) {
      fail_all(impl, self, dojio::IoError{-ECONNRESET});
    }
    shutdown(impl, self);
  }

  // ---- writing ------------------------------------------------------------

  void kick_writer(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    if (!closed() && connected() && !connecting() && !send_in_flight() && !write_busy() && !write_queue_.empty()) {
      do_write(impl, self);
    }
  }

  void do_write(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    send_buf_.clear();
    while (!write_queue_.empty()) {
      send_buf_ += write_queue_.front();
      write_queue_.pop_front();
    }
    send_offset_ = 0;
    if (tls_) {
      set_write_busy(true);
      tls_encrypt_and_send(impl, self);
      return;
    }
    set_send_in_flight(true);
    submit_send(impl, self);
  }

  void submit_send(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    cancel_timer();
    const std::string_view view{send_buf_.data() + static_cast<std::size_t>(send_offset_),
                                send_buf_.size() - static_cast<std::size_t>(send_offset_)};
    send_op_id_ = reactor_.submit(
        dojio::send(fd_, view), [impl, self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::string_view>> r) {
          self->on_send(impl, self, std::move(r));
        });
  }

  void on_send(const dojio::SharedValue<Impl>& impl, const Ptr& self,
               dojio::Result<dojio::SendResult<std::string_view>> r) {
    set_send_in_flight(false);
    send_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close(impl, self);
      return;
    }
    if (!r.has_value() || r->size == 0) {
      fail_all(impl, self, r.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : r.error());
      shutdown(impl, self);
      return;
    }
    send_offset_ += r->size;
    if (send_offset_ < static_cast<std::uint64_t>(send_buf_.size())) {
      submit_send(impl, self);
      return;
    }
    send_buf_.clear();
    send_offset_ = 0;
    if (!write_queue_.empty()) {
      do_write(impl, self);
      return;
    }
    arm_timer(impl, self);
  }

  // ---- shutdown -----------------------------------------------------------

  void fail_all(const dojio::SharedValue<Impl>& impl, const Ptr& self, dojio::ErrorCode error) {
    (void)impl;
    (void)self;
    while (!pending_.empty()) {
      Pending pending = std::move(pending_.front());
      pending_.pop_front();
      if (pending.cb) {
        (*pending.cb)(reactor_, tl::unexpected(error));
      }
    }
  }

  void shutdown(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    (void)impl;
    if (closed()) {
      return;
    }
    set_closed(true);
    set_connecting(false); // a failed TLS handshake leaves it set otherwise
    cancel_timer();
    if (recv_op_id_.value != 0) {
      reactor_.cancel(recv_op_id_);
      recv_op_id_ = dojio::k_invalid_operation_id;
    }
    if (send_op_id_.value != 0) {
      reactor_.cancel(send_op_id_);
      send_op_id_ = dojio::k_invalid_operation_id;
    }
    maybe_do_close(impl, self);
  }

  void maybe_do_close(const dojio::SharedValue<Impl>& impl, const Ptr& self) {
    (void)impl;
    (void)self;
    if (!recv_in_flight() && !send_in_flight() && !write_busy()) {
      do_close();
    }
  }

  void do_close() {
    if (fd_) {
      reactor_.submit(dojio::close(fd_), [](dojio::RingEngine&, dojio::Result<dojio::CloseResult>) {});
      fd_ = dojio::FileDescriptor{-1};
    }
  }

  dojio::RingEngine& reactor_;
  std::pmr::string host_;
  std::uint16_t port_ = 80;
  bool use_tls_ = false;
  dojio::FileDescriptor fd_{-1};
  dojio::Ipv4Endpoint endpoint_{};
  std::deque<Pending> pending_;
  std::string read_buf_;
  std::deque<std::string> write_queue_;
  std::string send_buf_;
  std::uint64_t send_offset_ = 0;
  dojio::OperationId timer_id_{dojio::k_invalid_operation_id};
  std::uint64_t timer_generation_ = 0;
  dojio::OperationId recv_op_id_{dojio::k_invalid_operation_id};
  dojio::OperationId send_op_id_{dojio::k_invalid_operation_id};
  dojio::SharedValue<tls::Context> tls_context_;
  std::unique_ptr<tls::Session> tls_;
  ReadPurpose read_purpose_ = ReadPurpose::Plain;
  SendPurpose send_purpose_ = SendPurpose::Plain;
  std::string socket_buf_;
  std::string tls_out_buf_;
  std::uint64_t tls_out_offset_ = 0;
  std::string tls_plain_buf_;
  std::pmr::memory_resource* resource_;

  static constexpr std::size_t k_connecting = 0;
  static constexpr std::size_t k_connected = 1;
  static constexpr std::size_t k_closed = 2;
  static constexpr std::size_t k_server_close = 3;
  static constexpr std::size_t k_send_in_flight = 4;
  static constexpr std::size_t k_write_busy = 5;
  static constexpr std::size_t k_recv_in_flight = 6;
  static constexpr std::size_t k_tls_handshake_done = 7;
  static constexpr std::size_t k_resume_read_after_flush = 8;
  using Flags = std::bitset<9>;
  Flags flags_{};
  bool started_ = false;
  /// True while a DNS resolve of the connection's host is in flight.
  bool resolving_ = false;
  /// True while a timer completion (possibly a cancellation) is pending.
  bool timer_in_flight_ = false;

  /// True when no operation of this connection is in flight, so it is safe to
  /// destroy it even though a reactor callback may still reference it.
  [[nodiscard]] bool idle() const noexcept {
    return !recv_in_flight() && !send_in_flight() && !write_busy() && !connecting() && !resolving_ && !timer_in_flight_;
  }

  /// True when a new request may be queued on this connection: it is neither
  /// closed nor about to be closed by the server (Connection: close).
  [[nodiscard]] bool reusable() const noexcept { return !closed() && !server_close(); }

  [[nodiscard]] bool connecting() const noexcept { return flags_.test(k_connecting); }
  void set_connecting(bool value) noexcept { flags_.set(k_connecting, value); }
  [[nodiscard]] bool connected() const noexcept { return flags_.test(k_connected); }
  void set_connected(bool value) noexcept { flags_.set(k_connected, value); }
  [[nodiscard]] bool closed() const noexcept { return flags_.test(k_closed); }
  void set_closed(bool value) noexcept { flags_.set(k_closed, value); }
  [[nodiscard]] bool server_close() const noexcept { return flags_.test(k_server_close); }
  void set_server_close(bool value) noexcept { flags_.set(k_server_close, value); }
  [[nodiscard]] bool send_in_flight() const noexcept { return flags_.test(k_send_in_flight); }
  void set_send_in_flight(bool value) noexcept { flags_.set(k_send_in_flight, value); }
  [[nodiscard]] bool write_busy() const noexcept { return flags_.test(k_write_busy); }
  void set_write_busy(bool value) noexcept { flags_.set(k_write_busy, value); }
  [[nodiscard]] bool recv_in_flight() const noexcept { return flags_.test(k_recv_in_flight); }
  void set_recv_in_flight(bool value) noexcept { flags_.set(k_recv_in_flight, value); }
  [[nodiscard]] bool tls_handshake_done() const noexcept { return flags_.test(k_tls_handshake_done); }
  void set_tls_handshake_done(bool value) noexcept { flags_.set(k_tls_handshake_done, value); }
  [[nodiscard]] bool resume_read_after_flush() const noexcept { return flags_.test(k_resume_read_after_flush); }
  void set_resume_read_after_flush(bool value) noexcept { flags_.set(k_resume_read_after_flush, value); }
};

dojio::SharedValue<HttpSessionCache::Impl::Connection> HttpSessionCache::Impl::get_or_create(dojio::RingEngine& engine,
                                                                                             const Origin& origin) {
  const auto it = connections.find(origin);
  if (it != connections.end() && it->second->reusable()) {
    return it->second;
  }
  if (connections.size() >= options.max_connections) {
    // Evict a closed connection; any in-flight callback holds its own reference
    // so it stays alive until that callback completes.
    for (auto scan = connections.begin(); scan != connections.end(); ++scan) {
      if (scan->second->closed()) {
        connections.erase(scan);
        break;
      }
    }
  }
  auto connection = dojio::SharedValue<Connection>::make_with_allocator(
      &pool, engine, &pool, std::pmr::string{origin.host, &pool}, origin.port, origin.tls);
  if (it != connections.end()) {
    it->second = connection; // replace the closed connection for this origin
    return connection;
  }
  connections.emplace(Origin{std::pmr::string{origin.host, &pool}, origin.port, origin.tls}, connection);
  return connection;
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
  dojio::SharedValue<Impl::Connection> connection = impl_->get_or_create(engine, origin);
  connection->enqueue(impl_, connection, std::move(request), std::move(callback));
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
