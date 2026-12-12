#include <kiwaii/http/client.hpp>

#include <unistd.h>

#include <algorithm>
#include <bitset>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstring>
#include <deque>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <kiwaii/http/compression.hpp>
#include <kiwaii/http/parser.hpp>
#include <kiwaii/tls/tls.hpp>
#include <kiwaii/version.hpp>

namespace {

/// Capacity of the reusable default User-Agent buffer:
/// "Kiwaii-client/" plus three up-to-3-digit version fields.
constexpr std::uint32_t k_default_user_agent_capacity = 32;

} // namespace

#include "socket_internal.hpp"

namespace kiwaii::http {

namespace {

/// Formats value into buf and returns the view (hot path: no fmt).
std::string_view format_uint(char* buf, std::size_t size, std::uint64_t value) {
  const auto [end, ec] = std::to_chars(buf, buf + size, value);
  (void)ec;
  return std::string_view{buf, static_cast<std::size_t>(end - buf)};
}

/// Appends the decimal representation of value to out.
void append_uint(std::pmr::string& out, std::uint64_t value) {
  char buf[20];
  out.append(format_uint(buf, sizeof(buf), value));
}

/// Builds the default User-Agent value once per session.
std::pmr::string make_default_user_agent(std::pmr::memory_resource* resource) {
  std::pmr::string out{resource};
  out.reserve(k_default_user_agent_capacity);
  const auto [major, minor, patch] = version();
  char buf[20];
  out.append("Kiwaii-client/");
  out.append(format_uint(buf, sizeof(buf), major));
  out.push_back('.');
  out.append(format_uint(buf, sizeof(buf), minor));
  out.push_back('.');
  out.append(format_uint(buf, sizeof(buf), patch));
  return out;
}

/// Value of the Host header for url (host[:port], port omitted at the default).
std::pmr::string host_header(const Url& url, std::pmr::memory_resource* resource) {
  std::pmr::string host{url.host.data(), url.host.size(), resource};
  const std::uint16_t default_port = url.is_tls() ? 443 : 80;
  if (url.port != default_port) {
    host.push_back(':');
    append_uint(host, url.port);
  }
  return host;
}

} // namespace

namespace {

/// Pool behind every session of one cache.
///
/// It is held by a SharedValue that each session also holds, so the pool (and
/// every allocation made from it) outlives the cache itself: a reactor callback
/// that still references a session keeps the pool alive, which makes closing or
/// destroying a cache safe even while I/O is in flight.
struct HttpResourcePool {
  HttpResourcePool(std::pmr::memory_resource* upstream, std::uint64_t buffer_size, std::uint64_t buffer_count)
      : pool(std::pmr::pool_options{.max_blocks_per_chunk = 0, .largest_required_pool_block = 2048}, upstream),
        buffer_size_(buffer_size), buffer_count_(buffer_count) {}

  /// Creates the shared io_uring registered buffer pool on first use. The pool
  /// is fixed: buffer_count_ slots of buffer_size_ bytes, used for all the
  /// network buffers (request send, receive and TLS).
  [[nodiscard]] bool ensure_registered(dojio::RingEngine& engine) {
    if (registered_.has_value()) {
      return true;
    }
    if (registration_failed_) {
      return false;
    }
    auto created = dojio::RegisteredMemoryPool::create(engine.ring(), buffer_size_, buffer_count_);
    if (!created.has_value()) {
      registration_failed_ = true;
      return false;
    }
    registered_.emplace(std::move(*created));
    return true;
  }

  /// Borrows one registered network buffer. Never allocates: the pool has a
  /// fixed number of slots.
  [[nodiscard]] tl::expected<dojio::RegisteredBuffer, dojio::ErrorCode> borrow() {
    if (!registered_.has_value()) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOMEM}});
    }
    auto buffer = registered_->borrow();
    if (!buffer.has_value()) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOMEM}});
    }
    return tl::expected<dojio::RegisteredBuffer, dojio::ErrorCode>{std::move(*buffer)};
  }

  /// Number of slots currently available for borrowing.
  [[nodiscard]] std::uint64_t available() const { return registered_.has_value() ? registered_->available() : 0; }

  std::pmr::unsynchronized_pool_resource pool;
  std::uint64_t buffer_size_ = 0;
  std::uint64_t buffer_count_ = 0;

private:
  std::optional<dojio::RegisteredMemoryPool> registered_;
  bool registration_failed_ = false;
};

/// One queued request: its per-request scratch state, the caller callback and
/// whether the response must be parsed as a HEAD response.
struct PendingRequest {
  PendingRequest(kiwaii::detail::RequestState request_state, dojio::BoxPtr<detail::HttpContinuation> completion)
      : state(std::move(request_state)), callback(std::move(completion)) {}

  kiwaii::detail::RequestState state;
  dojio::BoxPtr<detail::HttpContinuation> callback;
  bool head = false;
};

} // namespace

/// One keep-alive HTTP/1.1 connection to one origin.
///
/// The connection state is shared by its reactor callbacks through a
/// dojio::SharedValue; it never references the session cache that owns it, so
/// the cache holds no cycle. Requests are pipelined: the parser and the pending
/// queue deliver responses in request order.
class HttpSession {
public:
  using Ptr = dojio::SharedValue<HttpSession>;

  HttpSession(dojio::RingEngine& reactor, const Url& url, RequestOptions options, dns::ResolverCache resolver_cache,
              dojio::SharedValue<HttpResourcePool> resources)
      : resources_(std::move(resources)), reactor_(reactor), options_(&resources_->pool),
        resolver_cache_(std::move(resolver_cache)), resource_(&resources_->pool), tls_enabled_(url.is_tls()),
        host_(url.host.data(), url.host.size(), resource_), port_(url.port),
        default_user_agent_(make_default_user_agent(resource_)),
        parser_(options.max_header_size, options.max_body_size, false, resource_) {
    // re-anchor every retained option string in the session pool: the request
    // resource only has to outlive submit(), not the cached session
    options_.max_header_size = options.max_header_size;
    options_.max_body_size = options.max_body_size;
    options_.timeout = options.timeout;
    options_.user_agent = options.user_agent;
    options_.server_name = options.server_name;
    options_.ca_file = options.ca_file;
    options_.connect_to = options.connect_to;
    options_.dns = std::move(options.dns);
    options_.flags = options.flags;
    options_.resource = options.resource;
  }

  HttpSession(const HttpSession&) = delete;
  HttpSession& operator=(const HttpSession&) = delete;

  /// Last-resort cleanup: when the last SharedValue handle drops, close the
  /// descriptor synchronously if the connection was not shut down properly.
  ~HttpSession() {
    if (fd_) {
      set_closed(true);
      ::close(fd_.value()); // C API boundary
      fd_ = dojio::FileDescriptor{-1};
    }
  }

  [[nodiscard]] bool closed() const noexcept { return flags_.test(k_closed); }

  /// Queues one request, starting the resolve / connect / TLS chain when the
  /// session is idle.
  void enqueue(const Ptr& self, PreparedHttpRequest request, dojio::BoxPtr<detail::HttpContinuation> callback) {
    if (closed()) {
      if (callback) {
        (*callback)(reactor_, tl::unexpected(dojio::IoError{-ENOTCONN}));
      }
      return;
    }
    // fill the defaults the client owns
    if (!request.headers.contains("user-agent")) {
      request.headers.set("user-agent", options_.user_agent.empty() ? std::string_view{default_user_agent_}
                                                                    : std::string_view{options_.user_agent});
    }
    if (options_.compression() && !request.headers.contains("accept-encoding")) {
      request.headers.set("accept-encoding", "gzip, deflate");
    }
    if (!request.headers.contains("connection")) {
      request.headers.set("connection", "keep-alive");
    }
    if (!request.headers.contains("content-length") && !request.headers.contains("transfer-encoding")) {
      char len_buf[20];
      request.headers.set("content-length", format_uint(len_buf, sizeof(len_buf), request.body.size()));
    }

    const bool head = request.method == Method::Head;
    kiwaii::detail::RequestState state{resource_};

    // validate the header section through the writer: a duplicate or injected
    // field fails the request instead of reaching the wire
    auto header_block = request.headers.finalize();
    if (!header_block.has_value()) {
      if (callback) {
        (*callback)(reactor_, tl::unexpected(dojio::IoError{-EINVAL}));
      }
      return;
    }

    // any Transfer-Encoding framing is supported only as chunked: send the body
    // with chunked framing (a request TE without chunked is unusual and the
    // server rejects it, but it must never be sent unframed)
    const bool chunked = request.headers.contains("transfer-encoding");
    char size_buf[20];
    std::string_view chunk_size;
    if (chunked && !request.body.empty()) {
      const auto [end, ec] = std::to_chars(size_buf, size_buf + sizeof(size_buf), request.body.size(), 16);
      (void)ec;
      chunk_size = std::string_view{size_buf, static_cast<std::size_t>(end - size_buf)};
    }

    // preflight the number of registered slots the request needs: the byte
    // stream is assembled directly in registered buffers, so a slot shortage
    // fails the request instead of corrupting the connection stream
    const std::uint64_t head_size = static_cast<std::uint64_t>(to_string(request.method).size()) + 1 +
                                    static_cast<std::uint64_t>(request.url.target.size()) + 1 +
                                    static_cast<std::uint64_t>(to_string(Version::Http11).size()) + 2 +
                                    static_cast<std::uint64_t>(header_block->size()) + 2;
    std::uint64_t body_size = static_cast<std::uint64_t>(request.body.size());
    if (chunked) {
      body_size = request.body.empty() ? 5
                                       : static_cast<std::uint64_t>(chunk_size.size()) + 2 +
                                             static_cast<std::uint64_t>(request.body.size()) + 2 + 5;
    }
    const std::uint64_t slot_size = resources_->buffer_size_ > 0 ? resources_->buffer_size_ : 1;
    const std::uint64_t total = head_size + body_size;
    const std::uint64_t needed_slots = (total + slot_size - 1) / slot_size;
    if (resources_->available() < needed_slots) {
      if (callback) {
        (*callback)(reactor_, tl::unexpected(dojio::IoError{-ENOMEM}));
      }
      return;
    }
    const std::uint64_t queue_before = static_cast<std::uint64_t>(write_queue_.size());
    const std::uint64_t tail_before = write_queue_.empty() ? 0 : write_queue_.back().size();
    const auto rollback = [&]() {
      while (static_cast<std::uint64_t>(write_queue_.size()) > queue_before) {
        write_queue_.pop_back();
      }
      if (!write_queue_.empty()) {
        write_queue_.back().resize(tail_before);
      }
    };
    const bool assembled =
        append_wire(to_string(request.method)) && append_wire(" ") && append_wire(request.url.target) &&
        append_wire(" ") && append_wire(to_string(Version::Http11)) && append_wire("\r\n") &&
        append_wire(*header_block) && append_wire("\r\n") &&
        (!chunked || request.body.empty()
             ? append_wire(request.body)
             : append_wire(chunk_size) && append_wire("\r\n") && append_wire(request.body) && append_wire("\r\n")) &&
        (!chunked || append_wire("0\r\n\r\n"));
    if (!assembled) {
      rollback();
      if (callback) {
        (*callback)(reactor_, tl::unexpected(dojio::IoError{-ENOMEM}));
      }
      return;
    }

    pending_.push_back(PendingRequest{std::move(state), std::move(callback)});
    pending_.back().head = head;
    arm_timer(self);
    if (!connecting() && !connected()) {
      begin_connect(self); // may fail synchronously: the queued request is failed
    }
    if (connected() && !connecting()) {
      kick_writer(self);
    }
  }

  /// Fails every pending request and closes the connection.
  void close() {
    if (closed()) {
      return;
    }
    fail_all(dojio::Cancelled{});
    shutdown();
  }

private:
  /// Appends bytes to the tail registered send buffer, borrowing a new slot
  /// from the pool when the tail is full. Returns false when the pool is
  /// exhausted.
  [[nodiscard]] bool append_wire(std::string_view bytes) {
    while (!bytes.empty()) {
      if (write_queue_.empty() || write_queue_.back().size() == write_queue_.back().capacity()) {
        auto borrowed = resources_->borrow();
        if (!borrowed.has_value()) {
          return false;
        }
        write_queue_.push_back(std::move(*borrowed));
      }
      dojio::RegisteredBuffer& tail = write_queue_.back();
      const std::uint64_t room = tail.capacity() - tail.size();
      const std::uint64_t take =
          room < static_cast<std::uint64_t>(bytes.size()) ? room : static_cast<std::uint64_t>(bytes.size());
      tail.append(bytes.substr(0, static_cast<std::size_t>(take)));
      bytes.remove_prefix(static_cast<std::size_t>(take));
    }
    return true;
  }

  /// Makes sure buffer holds a borrowed registered buffer.
  [[nodiscard]] bool ensure_buffer(dojio::RegisteredBuffer& buffer) {
    if (buffer) {
      return true;
    }
    auto borrowed = resources_->borrow();
    if (!borrowed.has_value()) {
      return false;
    }
    buffer = std::move(*borrowed);
    return true;
  }

  /// Drops the sent prefix of a registered buffer (partial send) by moving the
  /// remainder to the front; clear()s the buffer when everything was sent.
  static void consume_prefix(dojio::RegisteredBuffer& buffer, std::uint64_t sent) {
    if (sent >= buffer.size()) {
      buffer.clear();
      return;
    }
    const std::uint64_t remaining = buffer.size() - sent;
    std::memmove(buffer.data(), buffer.data() + sent, static_cast<std::size_t>(remaining));
    buffer.resize(remaining);
  }

  /// Picks the next queued request buffer to send, if any.
  [[nodiscard]] bool next_send_buffer() {
    if (send_buf_) {
      return true;
    }
    if (write_queue_.empty()) {
      return false;
    }
    send_buf_ = std::move(write_queue_.front());
    write_queue_.pop_front();
    send_offset_ = 0;
    return true;
  }
  /// Why a socket recv was submitted (which handler continues the flow).
  enum class ReadPurpose : std::uint8_t { Plain, Handshake };
  /// Why a socket send was submitted (which handler continues the flow).
  enum class SendPurpose : std::uint8_t { Plain, Handshake, App };

  // ---- name resolution ----------------------------------------------------

  void begin_connect(const Ptr& self) {
    set_connecting(true);
    if (options_.connect_to.has_value()) {
      connect_endpoint(self, *options_.connect_to);
      return;
    }
    // an IP literal needs no DNS query
    if (auto literal = dojio::Ipv4Endpoint::parse(host_, port_); literal.has_value()) {
      connect_endpoint(self, *literal);
      return;
    }
    if (host_ == "localhost") {
      connect_endpoint(self, dojio::Ipv4Endpoint::loopback(port_));
      return;
    }
    dns::DnsRequestOptions dns_options = options_.dns;
    dns_options.resource = std::pmr::new_delete_resource(); // DNS query state outlives the session pool
    dns::submit(reactor_, dns::prepare_dns_request(dns::RecordType::A, host_, std::move(dns_options)), resolver_cache_,
                [self](dojio::RingEngine&, dojio::Result<dns::DnsResponse> result, dns::ResolverCache) {
                  self->on_resolved(self, std::move(result));
                });
  }

  void on_resolved(const Ptr& self, dojio::Result<dns::DnsResponse> result) {
    if (closed()) {
      return;
    }
    if (!result.has_value()) {
      set_connecting(false);
      fail_all(result.error());
      shutdown();
      return;
    }
    const dns::ResourceRecord* address = nullptr;
    for (const auto& record : *result) {
      if (record.type == dns::RecordType::A) {
        address = &record;
        break;
      }
    }
    if (address == nullptr) {
      set_connecting(false);
      fail_all(dojio::IoError{-ENOENT});
      shutdown();
      return;
    }
    connect_endpoint(self, dojio::Ipv4Endpoint{address->ipv4, port_});
  }

  void connect_endpoint(const Ptr& self, dojio::Ipv4Endpoint endpoint) {
    if (closed()) {
      return;
    }
    auto sock = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp,
                                     dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
    if (!sock.has_value()) {
      set_connecting(false);
      fail_all(sock.error());
      shutdown();
      return;
    }
    fd_ = *sock;
    endpoint_ = endpoint;
    detail::set_tcp_nodelay(fd_.value(), options_.tcp_nodelay());
    arm_timer(self); // connect timeout
    reactor_.submit(dojio::connect(fd_, endpoint), [self](dojio::RingEngine&, dojio::Result<dojio::ConnectResult> r) {
      self->on_connect(self, std::move(r));
    });
  }

  void on_connect(const Ptr& self, dojio::Result<dojio::ConnectResult> r) {
    cancel_timer();
    if (!r.has_value()) {
      set_connecting(false);
      set_closed(true);
      if (fd_) {
        ::close(fd_.value()); // C API boundary
        fd_ = dojio::FileDescriptor{-1};
      }
      fail_all(r.error());
      return;
    }
    if (tls_enabled_) {
      if (!start_tls(self)) {
        tls_fail_connect(dojio::ErrorCode{dojio::IoError{-EIO}});
      }
      return; // the connection is usable once the handshake completes
    }
    set_connecting(false);
    set_connected(true);
    do_read(self);
    kick_writer(self); // flush requests queued while connecting
  }

  // ---- TLS ----------------------------------------------------------------

  [[nodiscard]] std::string_view server_name() const {
    return options_.server_name.empty() ? std::string_view{host_} : std::string_view{options_.server_name};
  }

  bool start_tls(const Ptr& self) {
    const std::string_view name = server_name();
    if (name.empty()) {
      return false;
    }
    tls_context_ = tls::Context::create(options_.ca_file, options_.verify_peer());
    if (!tls_context_) {
      return false;
    }
    auto session = tls::Session::create(*tls_context_, std::string{name});
    if (!session.has_value()) {
      return false;
    }
    tls_ = std::move(*session);
    tls_handshake_step(self);
    return true;
  }

  void tls_handshake_step(const Ptr& self) {
    if (closed()) {
      return;
    }
    const auto status = tls_->handshake();
    switch (status) {
    case tls::Session::Status::Ok:
      if (options_.verify_peer() && !tls_->verify_ok()) {
        tls_fail_connect(dojio::ErrorCode{dojio::IoError{-EACCES}});
        return;
      }
      set_tls_handshake_done(true);
      set_connecting(false);
      set_connected(true);
      do_read(self);
      kick_writer(self);
      return;
    case tls::Session::Status::WantWrite:
      tls_flush_handshake(self);
      return;
    case tls::Session::Status::WantRead:
      // the handshake may want to read while it still has bytes to send (the
      // ClientHello): flush them before waiting for the server
      if (tls_->pending_output() > 0) {
        tls_flush_handshake(self);
        return;
      }
      tls_read_handshake(self);
      return;
    default:
      tls_fail_connect(dojio::ErrorCode{dojio::IoError{-EIO}});
      return;
    }
  }

  void tls_flush_handshake(const Ptr& self) {
    const std::uint64_t pending = tls_->pending_output();
    if (pending == 0) {
      tls_handshake_step(self);
      return;
    }
    if (!ensure_buffer(tls_out_buf_)) {
      tls_fail_connect(dojio::ErrorCode{dojio::IoError{-ENOMEM}});
      return;
    }
    const std::uint64_t chunk = pending < tls_out_buf_.capacity() ? pending : tls_out_buf_.capacity();
    tls_out_buf_.resize(chunk);
    const std::uint64_t drained =
        tls_->drain_output(std::span<std::byte>(tls_out_buf_.data(), static_cast<std::size_t>(chunk)));
    tls_out_buf_.resize(drained);
    if (tls_out_buf_.size() == 0) {
      tls_handshake_step(self);
      return;
    }
    set_send_in_flight(true);
    send_purpose_ = SendPurpose::Handshake;
    submit_socket_send(self);
  }

  void tls_read_handshake(const Ptr& self) {
    if (recv_in_flight()) {
      return;
    }
    if (!ensure_buffer(socket_buf_)) {
      tls_fail_connect(dojio::ErrorCode{dojio::IoError{-ENOMEM}});
      return;
    }
    set_recv_in_flight(true);
    read_purpose_ = ReadPurpose::Handshake;
    arm_timer(self);
    submit_socket_recv(self);
  }

  /// Fails the connect (handshake failure) and tears the connection down.
  void tls_fail_connect(dojio::ErrorCode error) {
    set_connecting(false);
    fail_all(error);
    shutdown();
  }

  void submit_socket_send(const Ptr& self) {
    send_op_id_ =
        reactor_.submit(dojio::send(fd_, std::move(tls_out_buf_)),
                        [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<dojio::RegisteredBuffer>> r) {
                          self->on_socket_send(self, std::move(r));
                        });
  }

  void on_socket_send(const Ptr& self, dojio::Result<dojio::SendResult<dojio::RegisteredBuffer>> r) {
    set_send_in_flight(false);
    send_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close(); // cancelled for shutdown
      return;
    }
    if (!r.has_value()) {
      fail_all(r.error());
      shutdown();
      return;
    }
    tls_out_buf_ = std::move(r->buffer);
    if (r->size == 0) {
      fail_all(dojio::ErrorCode{dojio::IoError{-EIO}});
      shutdown();
      return;
    }
    if (r->size < tls_out_buf_.size()) {
      consume_prefix(tls_out_buf_, r->size);
      set_send_in_flight(true);
      submit_socket_send(self); // partial ciphertext write
      return;
    }
    tls_out_buf_.clear(); // keep the slot for the next record
    if (send_purpose_ == SendPurpose::Handshake) {
      if (tls_->pending_output() > 0) {
        tls_flush_handshake(self);
        return;
      }
      tls_handshake_step(self);
      return;
    }
    if (resume_read_after_flush()) {
      set_resume_read_after_flush(false);
      tls_drain_plaintext(self);
      return;
    }
    if (write_busy()) {
      if (tls_->pending_output() > 0) {
        tls_flush_output(self);
        return;
      }
      if (send_offset_ < send_buf_.size()) {
        tls_encrypt_and_send(self);
        return;
      }
      finish_app_send(self);
    }
  }

  void submit_socket_recv(const Ptr& self) {
    recv_op_id_ =
        reactor_.submit(dojio::recv(fd_, std::move(socket_buf_)),
                        [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<dojio::RegisteredBuffer>> r) {
                          self->on_socket_recv(self, std::move(r));
                        });
  }

  void on_socket_recv(const Ptr& self, dojio::Result<dojio::RecvResult<dojio::RegisteredBuffer>> r) {
    set_recv_in_flight(false);
    recv_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close();
      return;
    }
    if (!r.has_value()) {
      fail_all(r.error());
      shutdown();
      return;
    }
    if (r->size == 0) {
      if (read_purpose_ == ReadPurpose::Handshake) {
        tls_fail_connect(dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
        return;
      }
      on_eof();
      return;
    }
    socket_buf_ = std::move(r->buffer);
    tls_->feed(std::span<const std::byte>(socket_buf_.data(), static_cast<std::size_t>(r->size)));
    if (read_purpose_ == ReadPurpose::Handshake) {
      tls_handshake_step(self);
      return;
    }
    tls_drain_plaintext(self);
  }

  /// Decrypts all buffered plaintext into the HTTP parser; when the TLS layer
  /// needs more ciphertext, submits the next socket recv.
  void tls_drain_plaintext(const Ptr& self) {
    cancel_timer();
    if (!ensure_buffer(tls_plain_buf_)) {
      fail_all(dojio::ErrorCode{dojio::IoError{-ENOMEM}});
      shutdown();
      return;
    }
    const std::uint64_t plain_capacity = tls_plain_buf_.capacity();
    for (;;) {
      std::uint64_t n = 0;
      const auto status =
          tls_->read(std::span<std::byte>(tls_plain_buf_.data(), static_cast<std::size_t>(plain_capacity)), n);
      if (n > 0) {
        feed(self, std::string_view{reinterpret_cast<const char*>(tls_plain_buf_.data()), static_cast<std::size_t>(n)});
        if (closed()) {
          return;
        }
      }
      switch (status) {
      case tls::Session::Status::Ok:
        if (n == 0) {
          if (server_close() && pending_.empty()) {
            shutdown();
            return;
          }
          do_read(self);
          return;
        }
        break; // more plaintext may be buffered: decrypt again
      case tls::Session::Status::WantRead:
        if (server_close() && pending_.empty()) {
          shutdown();
          return;
        }
        do_read(self);
        return;
      case tls::Session::Status::WantWrite:
        // a TLS 1.3 key update: flush the control records, then resume reading
        set_resume_read_after_flush(true);
        tls_flush_output(self);
        return;
      case tls::Session::Status::Closed:
        on_eof();
        return;
      case tls::Session::Status::Error:
        fail_all(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
        shutdown();
        return;
      }
    }
  }

  /// Encrypts as much of send_buf_ as possible and flushes the ciphertext.
  void tls_encrypt_and_send(const Ptr& self) {
    if (closed()) {
      return;
    }
    if (tls_->pending_output() > 0) {
      tls_flush_output(self);
      return;
    }
    const std::span<const std::byte> plaintext(send_buf_.data() + static_cast<std::size_t>(send_offset_),
                                               static_cast<std::size_t>(send_buf_.size() - send_offset_));
    std::uint64_t n = 0;
    const auto status = tls_->write(plaintext, n);
    send_offset_ += n;
    if (status == tls::Session::Status::Error || status == tls::Session::Status::Closed) {
      fail_all(dojio::ErrorCode{dojio::IoError{-EIO}});
      shutdown();
      return;
    }
    if (tls_->pending_output() > 0) {
      tls_flush_output(self);
      return;
    }
    if (send_offset_ >= send_buf_.size()) {
      finish_app_send(self);
      return;
    }
    tls_encrypt_and_send(self); // nothing pending but plaintext left: retry
  }

  /// Drains the pending ciphertext into tls_out_buf_ and submits a socket send.
  void tls_flush_output(const Ptr& self) {
    const std::uint64_t pending = tls_->pending_output();
    if (pending == 0) {
      return;
    }
    if (!ensure_buffer(tls_out_buf_)) {
      fail_all(dojio::ErrorCode{dojio::IoError{-ENOMEM}});
      shutdown();
      return;
    }
    const std::uint64_t chunk = pending < tls_out_buf_.capacity() ? pending : tls_out_buf_.capacity();
    tls_out_buf_.resize(chunk);
    const std::uint64_t drained =
        tls_->drain_output(std::span<std::byte>(tls_out_buf_.data(), static_cast<std::size_t>(chunk)));
    tls_out_buf_.resize(drained);
    if (tls_out_buf_.size() == 0) {
      fail_all(dojio::ErrorCode{dojio::IoError{-EIO}});
      shutdown();
      return;
    }
    set_send_in_flight(true);
    send_purpose_ = SendPurpose::App;
    submit_socket_send(self);
  }

  void finish_app_send(const Ptr& self) {
    set_write_busy(false);
    send_buf_ = dojio::RegisteredBuffer{}; // return the slot to the pool
    send_offset_ = 0;
    if (closed()) {
      maybe_do_close();
      return;
    }
    if (!write_queue_.empty()) {
      do_write(self);
      return;
    }
    arm_timer(self);
  }

  // ---- requests / responses ------------------------------------------------

  /// Copies a parsed response into self-contained storage: the reader, its blob,
  /// the body and the trailers must outlive the request arena and the session.
  [[nodiscard]] static dojio::Result<HttpResponse> stabilize(HttpResponse&& parsed) {
    std::pmr::memory_resource* const stable = std::pmr::new_delete_resource();
    std::pmr::string blob{parsed.headers.blob(), stable};
    auto reader = HeadersReader::create(std::move(blob), stable);
    if (!reader.has_value()) {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
    HttpResponse out{stable};
    out.status = parsed.status;
    out.version = parsed.version;
    out.headers = std::move(*reader);
    out.body.assign(parsed.body.data(), parsed.body.size());
    for (const auto& [name, value, hash] : parsed.trailers) {
      (void)hash;
      out.trailers.append(name, value);
    }
    return out;
  }

  void deliver(HttpResponse res, PendingRequest pending) {
    const bool keep_alive = res.keep_alive();
    // transparently decode a negotiated content encoding (RFC 9110 section 8.4)
    if (const auto ce = res.header("content-encoding"); ce.has_value() && !ce->empty()) {
      if (const auto enc = parse_encoding(*ce); enc.has_value() && *enc != Encoding::Identity) {
        auto dec = decompress(*enc, res.body, options_.max_body_size);
        if (!dec.has_value()) {
          if (pending.callback) {
            (*pending.callback)(reactor_, tl::unexpected(dojio::IoError{-EBADMSG}));
          }
          return;
        }
        // rebuild the header section without Content-Encoding and with the
        // decoded length, using the per-request arena for the header work
        HeadersWriter writer = HeadersWriter::create(pending.state.resource());
        for (const HeaderField field : res.headers) {
          if (!header_name_equals(field.name, "content-encoding")) {
            writer.append(field.name, field.value);
          }
        }
        char len_buf[20];
        writer.set("content-length", format_uint(len_buf, sizeof(len_buf), dec->size()));
        auto block = writer.finalize();
        if (!block.has_value()) {
          if (pending.callback) {
            (*pending.callback)(reactor_, tl::unexpected(dojio::IoError{-EBADMSG}));
          }
          return;
        }
        auto rebuilt = HeadersReader::create(std::move(*block), pending.state.resource());
        if (!rebuilt.has_value()) {
          if (pending.callback) {
            (*pending.callback)(reactor_, tl::unexpected(dojio::IoError{-EBADMSG}));
          }
          return;
        }
        res.headers = std::move(*rebuilt);
        res.body.assign(dec->data(), dec->size());
      }
    }
    if (!keep_alive) {
      set_server_close(true); // the server will close after this response
    }
    auto stable = stabilize(std::move(res));
    if (pending.callback) {
      if (stable.has_value()) {
        (*pending.callback)(reactor_, dojio::Result<HttpResponse>{std::move(*stable)});
      } else {
        (*pending.callback)(reactor_, tl::unexpected(stable.error()));
      }
    }
  }

  void feed(const Ptr& self, std::string_view data) {
    while (!data.empty() && !closed()) {
      if (pending_.empty()) {
        fail_all(dojio::IoError{-EBADMSG}); // response without a pending request
        shutdown();
        return;
      }
      parser_.set_head_request(pending_.front().head);
      auto fr = parser_.feed(data);
      data = fr.rest;
      switch (fr.step) {
      case ResponseParser::Step::NeedMore:
        return;
      case ResponseParser::Step::Error:
        fail_all(dojio::IoError{-EBADMSG});
        shutdown();
        return;
      case ResponseParser::Step::Interim:
        break; // 1xx: parser already reset, keep feeding
      case ResponseParser::Step::Message: {
        HttpResponse res = parser_.take_response();
        parser_.reset();
        PendingRequest pending = std::move(pending_.front());
        pending_.pop_front();
        deliver(std::move(res), std::move(pending));
        if (closed()) {
          return;
        }
        if (pending_.empty()) {
          cancel_timer();
        } else {
          arm_timer(self);
        }
        break;
      }
      }
    }
  }

  // ---- reading ------------------------------------------------------------

  void do_read(const Ptr& self) {
    if (closed() || !connected() || recv_in_flight()) {
      return;
    }
    arm_timer(self);
    if (tls_enabled_) {
      if (!ensure_buffer(socket_buf_)) {
        fail_all(dojio::ErrorCode{dojio::IoError{-ENOMEM}});
        shutdown();
        return;
      }
      set_recv_in_flight(true);
      read_purpose_ = ReadPurpose::Plain;
      submit_socket_recv(self);
      return;
    }
    if (!ensure_buffer(read_buf_)) {
      fail_all(dojio::ErrorCode{dojio::IoError{-ENOMEM}});
      shutdown();
      return;
    }
    set_recv_in_flight(true);
    read_purpose_ = ReadPurpose::Plain;
    recv_op_id_ =
        reactor_.submit(dojio::recv(fd_, std::move(read_buf_)),
                        [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<dojio::RegisteredBuffer>> r) {
                          self->on_recv(self, std::move(r));
                        });
  }

  void on_recv(const Ptr& self, dojio::Result<dojio::RecvResult<dojio::RegisteredBuffer>> r) {
    set_recv_in_flight(false);
    recv_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close(); // the recv was cancelled for shutdown: close now that it completed
      return;
    }
    if (!r.has_value()) {
      fail_all(r.error());
      shutdown();
      return;
    }
    if (r->size == 0) {
      on_eof();
      return;
    }
    cancel_timer();
    read_buf_ = std::move(r->buffer);
    feed(self, std::string_view{reinterpret_cast<const char*>(read_buf_.data()), static_cast<std::size_t>(r->size)});
    read_buf_.clear(); // keep the slot for the next recv
    if (closed()) {
      return;
    }
    if (server_close() && pending_.empty()) {
      shutdown();
    } else {
      do_read(self);
    }
  }

  void on_eof() {
    // a read-until-close body completes at EOF (RFC 9112 section 6.3)
    if (!pending_.empty()) {
      auto fr = parser_.feed_eof();
      if (fr.step == ResponseParser::Step::Message) {
        HttpResponse res = parser_.take_response();
        parser_.reset();
        PendingRequest pending = std::move(pending_.front());
        pending_.pop_front();
        deliver(std::move(res), std::move(pending));
      }
    }
    if (!pending_.empty()) {
      fail_all(dojio::IoError{-ECONNRESET});
    }
    shutdown();
  }

  // ---- writing ------------------------------------------------------------

  void kick_writer(const Ptr& self) {
    if (!closed() && connected() && !connecting() && !send_in_flight() && !write_busy() && !write_queue_.empty()) {
      do_write(self);
    }
  }

  void do_write(const Ptr& self) {
    if (!next_send_buffer()) {
      arm_timer(self);
      return;
    }
    send_offset_ = 0;
    if (tls_enabled_) {
      set_write_busy(true);
      tls_encrypt_and_send(self);
      return;
    }
    set_send_in_flight(true);
    submit_send(self);
  }

  void submit_send(const Ptr& self) {
    cancel_timer();
    send_op_id_ =
        reactor_.submit(dojio::send(fd_, std::move(send_buf_)),
                        [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<dojio::RegisteredBuffer>> r) {
                          self->on_send(self, std::move(r));
                        });
  }

  void on_send(const Ptr& self, dojio::Result<dojio::SendResult<dojio::RegisteredBuffer>> r) {
    set_send_in_flight(false);
    send_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close(); // the send was cancelled for shutdown: close now that it completed
      return;
    }
    if (!r.has_value()) {
      fail_all(r.error());
      shutdown();
      return;
    }
    send_buf_ = std::move(r->buffer);
    if (r->size == 0) {
      fail_all(dojio::ErrorCode{dojio::IoError{-EIO}});
      shutdown();
      return;
    }
    if (r->size < send_buf_.size()) {
      consume_prefix(send_buf_, r->size);
      set_send_in_flight(true);
      submit_send(self); // partial write: send the rest of this slot
      return;
    }
    send_buf_ = dojio::RegisteredBuffer{}; // return the slot to the pool
    send_offset_ = 0;
    if (!write_queue_.empty()) {
      do_write(self);
      return;
    }
    arm_timer(self);
  }

  // ---- timers -------------------------------------------------------------

  void arm_timer(const Ptr& self) {
    if (options_.timeout.count() <= 0 || timer_id_.value != 0) {
      return;
    }
    timer_generation_ += 1;
    const std::uint64_t generation = timer_generation_;
    timer_id_ = reactor_.submit(dojio::Timer{options_.timeout},
                                [self, generation](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> r) {
                                  // a stale cancellation must not clear the id of a freshly armed timer
                                  if (self->timer_generation_ != generation) {
                                    return;
                                  }
                                  self->timer_id_ = dojio::k_invalid_operation_id;
                                  if (!r.has_value() || self->closed()) {
                                    return; // cancelled, or already closing
                                  }
                                  self->fail_all(dojio::IoError{-ETIMEDOUT});
                                  self->shutdown();
                                });
  }

  void cancel_timer() {
    if (timer_id_.value != 0) {
      reactor_.cancel(timer_id_);
      timer_id_ = dojio::k_invalid_operation_id;
    }
  }

  // ---- shutdown -----------------------------------------------------------

  void fail_all(dojio::ErrorCode error) {
    while (!pending_.empty()) {
      PendingRequest pending = std::move(pending_.front());
      pending_.pop_front();
      if (pending.callback) {
        (*pending.callback)(reactor_, tl::unexpected(error));
      }
    }
  }

  /// Marks the connection closed and closes the fd once no I/O is in flight.
  void shutdown() {
    if (closed()) {
      return;
    }
    set_closed(true);
    cancel_timer();
    // return every registered slot still held by this session to the shared pool
    send_buf_ = dojio::RegisteredBuffer{};
    write_queue_.clear();
    read_buf_ = dojio::RegisteredBuffer{};
    socket_buf_ = dojio::RegisteredBuffer{};
    tls_out_buf_ = dojio::RegisteredBuffer{};
    tls_plain_buf_ = dojio::RegisteredBuffer{};
    if (recv_op_id_.value != 0) {
      reactor_.cancel(recv_op_id_);
      recv_op_id_ = dojio::k_invalid_operation_id;
    }
    if (send_op_id_.value != 0) {
      reactor_.cancel(send_op_id_);
      send_op_id_ = dojio::k_invalid_operation_id;
    }
    maybe_do_close();
  }

  void maybe_do_close() {
    if (!recv_in_flight() && !send_in_flight() && !write_busy()) {
      do_close();
    }
  }

  void do_close() {
    if (fd_) {
      // the close operation touches no member, so it captures nothing and does
      // not keep the session alive
      reactor_.submit(dojio::close(fd_), [](dojio::RingEngine&, dojio::Result<dojio::CloseResult>) {});
      fd_ = dojio::FileDescriptor{-1}; // closed by the operation
    }
  }

  /// Declared first so it is destroyed last: every pmr member below allocates
  /// from resources_->pool.
  dojio::SharedValue<HttpResourcePool> resources_;
  dojio::RingEngine& reactor_;
  RequestOptions options_;
  dns::ResolverCache resolver_cache_;
  std::pmr::memory_resource* resource_;
  bool tls_enabled_ = false;
  std::pmr::string host_;
  std::uint16_t port_ = 80;
  std::pmr::string default_user_agent_;
  dojio::FileDescriptor fd_{-1};
  dojio::Ipv4Endpoint endpoint_{};
  std::deque<PendingRequest> pending_;
  ResponseParser parser_;
  // Network buffers are borrowed from the shared io_uring registered pool:
  // recv/send operations take the fixed-buffer (zero-copy) path and no network
  // buffer allocates from a pmr resource.
  dojio::RegisteredBuffer read_buf_;
  dojio::RegisteredBuffer send_buf_;
  std::deque<dojio::RegisteredBuffer> write_queue_;
  std::uint64_t send_offset_ = 0;
  dojio::OperationId timer_id_{dojio::k_invalid_operation_id};
  std::uint64_t timer_generation_ = 0;
  dojio::OperationId recv_op_id_{dojio::k_invalid_operation_id};
  dojio::OperationId send_op_id_{dojio::k_invalid_operation_id};
  // TLS state
  dojio::SharedValue<tls::Context> tls_context_;
  std::unique_ptr<tls::Session> tls_;
  ReadPurpose read_purpose_ = ReadPurpose::Plain;
  SendPurpose send_purpose_ = SendPurpose::Plain;
  dojio::RegisteredBuffer socket_buf_;    // ciphertext received from the socket
  dojio::RegisteredBuffer tls_out_buf_;   // ciphertext to send to the socket
  dojio::RegisteredBuffer tls_plain_buf_; // decrypted plaintext scratch

  /// Flag bit positions packed in a std::bitset (no multiple bool members).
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

  [[nodiscard]] bool connecting() const noexcept { return flags_.test(k_connecting); }
  void set_connecting(bool value) noexcept { flags_.set(k_connecting, value); }
  [[nodiscard]] bool connected() const noexcept { return flags_.test(k_connected); }
  void set_connected(bool value) noexcept { flags_.set(k_connected, value); }
  void set_closed(bool value) noexcept { flags_.set(k_closed, value); }
  [[nodiscard]] bool server_close() const noexcept { return flags_.test(k_server_close); }
  void set_server_close(bool value) noexcept { flags_.set(k_server_close, value); }
  [[nodiscard]] bool send_in_flight() const noexcept { return flags_.test(k_send_in_flight); }
  void set_send_in_flight(bool value) noexcept { flags_.set(k_send_in_flight, value); }
  [[nodiscard]] bool write_busy() const noexcept { return flags_.test(k_write_busy); }
  void set_write_busy(bool value) noexcept { flags_.set(k_write_busy, value); }
  [[nodiscard]] bool recv_in_flight() const noexcept { return flags_.test(k_recv_in_flight); }
  void set_recv_in_flight(bool value) noexcept { flags_.set(k_recv_in_flight, value); }
  void set_tls_handshake_done(bool value) noexcept { flags_.set(k_tls_handshake_done, value); }
  [[nodiscard]] bool resume_read_after_flush() const noexcept { return flags_.test(k_resume_read_after_flush); }
  void set_resume_read_after_flush(bool value) noexcept { flags_.set(k_resume_read_after_flush, value); }
};

// ------------------------------------------------------------ HttpSessionCache

struct HttpSessionCache::Impl {
  struct Key {
    std::pmr::string scheme;
    std::pmr::string host;
    std::uint16_t port = 0;

    [[nodiscard]] bool operator==(const Key& other) const noexcept {
      return port == other.port && scheme == other.scheme && host == other.host;
    }
  };

  struct KeyHash {
    [[nodiscard]] std::uint64_t operator()(const Key& key) const noexcept {
      std::uint64_t hash = 1469598103934665603ULL;
      const auto mix = [&hash](std::string_view text) {
        for (const char c : text) {
          hash ^= static_cast<std::uint64_t>(static_cast<unsigned char>(c));
          hash *= 1099511628211ULL;
        }
      };
      mix(key.scheme);
      mix("://");
      mix(key.host);
      hash ^= static_cast<std::uint64_t>(key.port);
      hash *= 1099511628211ULL;
      return hash;
    }
  };

  struct Slot {
    dojio::SharedValue<HttpSession> session;
    std::chrono::steady_clock::time_point idle_since = std::chrono::steady_clock::now();
  };

  using Map = std::pmr::unordered_map<Key, Slot, KeyHash>;

  Impl(SessionCacheOptions options, dns::ResolverCache resolver_cache)
      : options_(options), resolver_cache_(std::move(resolver_cache)),
        resources_(dojio::SharedValue<HttpResourcePool>::make_with_allocator(
            std::pmr::new_delete_resource(), options.resource, options.buffer_size, options.buffer_count)),
        sessions_(&resources_->pool) {}

  /// Returns the live session of url's origin, creating it when needed.
  [[nodiscard]] dojio::SharedValue<HttpSession> session_for(dojio::RingEngine& engine, const Url& url,
                                                            const RequestOptions& options) {
    Key key{std::pmr::string{url.scheme.data(), url.scheme.size(), &resources_->pool},
            std::pmr::string{url.host.data(), url.host.size(), &resources_->pool}, url.port};
    if (const auto it = sessions_.find(key); it != sessions_.end()) {
      if (!it->second.session->closed()) {
        it->second.idle_since = std::chrono::steady_clock::now();
        return it->second.session;
      }
      sessions_.erase(it);
    }
    if (static_cast<std::uint64_t>(sessions_.size()) >= options_.max_sessions) {
      evict();
    }
    // the session handle itself is allocated globally: its destructor releases
    // the pool handle last, so the pool may die inside the destruction and must
    // not also own the session's control block
    if (!resources_->ensure_registered(engine)) {
      return {};
    }
    auto session = dojio::SharedValue<HttpSession>::make_with_allocator(std::pmr::new_delete_resource(), engine, url,
                                                                        options, resolver_cache_, resources_);
    sessions_.emplace(std::move(key), Slot{session, std::chrono::steady_clock::now()});
    return session;
  }

  void evict() {
    const auto now = std::chrono::steady_clock::now();
    for (auto it = sessions_.begin(); it != sessions_.end(); ++it) {
      if (it->second.session->closed() || now - it->second.idle_since >= options_.idle_timeout) {
        sessions_.erase(it);
        return;
      }
    }
    if (!sessions_.empty()) {
      sessions_.erase(sessions_.begin());
    }
  }

  SessionCacheOptions options_;
  dns::ResolverCache resolver_cache_;
  /// Declared before sessions_: sessions hold a copy, and their destruction (or
  /// a still-pending reactor callback referencing one) keeps the pool alive.
  dojio::SharedValue<HttpResourcePool> resources_;
  Map sessions_;
};

HttpSessionCache::HttpSessionCache() = default;

HttpSessionCache::HttpSessionCache(dojio::SharedValue<Impl> impl) : impl_(std::move(impl)) {}

HttpSessionCache HttpSessionCache::make(SessionCacheOptions options, dns::ResolverCache resolver_cache) {
  if (options.resource == nullptr) {
    options.resource = std::pmr::get_default_resource();
  }
  if (!resolver_cache.valid()) {
    resolver_cache =
        dns::ResolverCache::make(dns::ResolverCacheOptions{.max_entries = 1024, .resource = options.resource});
  }
  return HttpSessionCache{dojio::SharedValue<Impl>::make_with_allocator(std::pmr::new_delete_resource(), options,
                                                                        std::move(resolver_cache))};
}

HttpSessionCache::HttpSessionCache(HttpSessionCache&& other) noexcept = default;
HttpSessionCache& HttpSessionCache::operator=(HttpSessionCache&& other) noexcept = default;
HttpSessionCache::HttpSessionCache(const HttpSessionCache& other) noexcept = default;
HttpSessionCache& HttpSessionCache::operator=(const HttpSessionCache& other) noexcept = default;
HttpSessionCache::~HttpSessionCache() = default;

bool HttpSessionCache::valid() const noexcept { return static_cast<bool>(impl_); }

std::uint64_t HttpSessionCache::session_count() const {
  return impl_ ? static_cast<std::uint64_t>(impl_->sessions_.size()) : 0;
}

std::uint64_t HttpSessionCache::max_sessions() const { return impl_ ? impl_->options_.max_sessions : 0; }

std::uint64_t HttpSessionCache::buffer_size() const { return impl_ ? impl_->options_.buffer_size : 0; }

std::uint64_t HttpSessionCache::buffer_count() const { return impl_ ? impl_->options_.buffer_count : 0; }

std::pmr::memory_resource* HttpSessionCache::resource() const {
  return impl_ ? static_cast<std::pmr::memory_resource*>(&impl_->resources_->pool) : std::pmr::get_default_resource();
}

dns::ResolverCache HttpSessionCache::resolver_cache() const {
  return impl_ ? impl_->resolver_cache_ : dns::ResolverCache::make();
}

void HttpSessionCache::close_all() {
  if (!impl_) {
    return;
  }
  for (auto& [key, slot] : impl_->sessions_) {
    (void)key;
    slot.session->close();
  }
  impl_->sessions_.clear();
}

namespace detail {

dojio::SharedValue<HttpSessionCache::Impl>& HttpSessionCacheAccess::impl(HttpSessionCache& cache) noexcept {
  return cache.impl_;
}

const dojio::SharedValue<HttpSessionCache::Impl>& HttpSessionCacheAccess::impl(const HttpSessionCache& cache) noexcept {
  return cache.impl_;
}

dojio::OperationId submit_http(dojio::RingEngine& engine, PreparedHttpRequest request, HttpSessionCache cache,
                               dojio::BoxPtr<HttpContinuation> callback) {
  if (!cache.valid()) {
    cache = HttpSessionCache::make();
  }
  if (request.url.host.empty()) {
    if (callback) {
      (*callback)(engine, tl::unexpected(dojio::IoError{-EINVAL}));
    }
    return dojio::k_invalid_operation_id;
  }
  auto& impl = *HttpSessionCacheAccess::impl(cache);
  auto session = impl.session_for(engine, request.url, request.options);
  if (!session) {
    if (callback) {
      (*callback)(engine, tl::unexpected(dojio::IoError{-ENOMEM})); // registered buffer pool unavailable
    }
    return dojio::k_invalid_operation_id;
  }
  session->enqueue(session, std::move(request), std::move(callback));
  return dojio::k_invalid_operation_id;
}

} // namespace detail

PreparedHttpRequest prepare_http_request(Method method, const Url& url, RequestOptions options) {
  if (options.resource == nullptr) {
    options.resource = std::pmr::get_default_resource();
  }
  std::pmr::memory_resource* const resource = options.resource;
  PreparedHttpRequest request{resource};
  request.method = method;
  request.url.scheme.assign(url.scheme.data(), url.scheme.size());
  request.url.host.assign(url.host.data(), url.host.size());
  request.url.port = url.port;
  request.url.target.assign(url.target.data(), url.target.size());
  request.headers = HeadersWriter::create(resource, 8);
  request.body = std::pmr::string{options.body.data(), options.body.size(), resource};
  request.options = std::move(options);
  request.headers.set("host", host_header(request.url, resource));
  if (!request.body.empty()) {
    request.headers.set("content-type", request.options.content_type);
  }
  return request;
}

} // namespace kiwaii::http
