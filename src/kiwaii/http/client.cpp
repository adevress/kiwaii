#include <kiwaii/http/client.hpp>

#include <unistd.h>

#include <bitset>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <deque>
#include <memory_resource>
#include <span>
#include <string_view>
#include <utility>

#include <kiwaii/http/compression.hpp>
#include <kiwaii/http/parser.hpp>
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
void append_uint(std::string& out, std::uint64_t value) {
  char buf[20];
  out.append(format_uint(buf, sizeof(buf), value));
}

} // namespace

/// Shared connection state; every reactor callback holds a dojio::SharedValue to
/// it, so the state outlives the HttpClient handle itself. dojio::SharedValue is
/// the non-atomic, single-allocation shared owner dojio recommends over
/// std::shared_ptr between callbacks.
///
/// When TLS is enabled the socket carries ciphertext only: received bytes are
/// fed to a kiwaii::tls::Session and decrypted into the HTTP parser, and the
/// outgoing HTTP bytes are encrypted before hitting the socket. The whole TLS
/// exchange (handshake included) is driven by the same non-blocking ops.
struct HttpClient::State {
  /// Shared owner of a State; a copy is captured by every reactor callback.
  using Ptr = dojio::SharedValue<State>;

  State(dojio::RingEngine& reactor, ClientOptions options)
      : reactor_(reactor), options_(std::move(options)), default_user_agent_(options_.resource),
        parser_(options_.max_header_size, options_.max_body_size, options_.resource),
        read_buf_(static_cast<std::size_t>(options_.read_buffer_size), '\0') {
    // format the default User-Agent once into a pre-allocated, reusable buffer
    // instead of allocating a fresh std::string per options instance
    if (options_.user_agent.empty()) {
      default_user_agent_.reserve(k_default_user_agent_capacity);
      const auto [major, minor, patch] = version();
      // built with std::to_chars (allocating only once, up front) to keep this
      // cold path out of fmt, like the rest of client.cpp
      default_user_agent_.append("Kiwaii-client/");
      char buf[20];
      default_user_agent_.append(format_uint(buf, sizeof(buf), major));
      default_user_agent_.push_back('.');
      default_user_agent_.append(format_uint(buf, sizeof(buf), minor));
      default_user_agent_.push_back('.');
      default_user_agent_.append(format_uint(buf, sizeof(buf), patch));
    }
  }

  /// User-Agent header value: the configured one, or the built-in version one.
  [[nodiscard]] std::string_view user_agent() const {
    return options_.user_agent.empty() ? std::string_view{default_user_agent_} : std::string_view{options_.user_agent};
  }

  /// Last-resort cleanup: when the last SharedValue handle drops, close the
  /// descriptor synchronously if the connection was not shut down properly.
  ~State() {
    if (fd_) {
      set_closed(true);
      ::close(fd_.value()); // C API boundary
      fd_ = dojio::FileDescriptor{-1};
    }
  }

  struct Pending {
    dojio::BoxPtr<detail::ResponseCallback> cb;
    bool head = false;
  };

  /// Why a socket recv was submitted (which handler continues the flow).
  enum class ReadPurpose : std::uint8_t { Plain, Handshake, App };
  /// Why a socket send was submitted (which handler continues the flow).
  enum class SendPurpose : std::uint8_t { Plain, Handshake, App };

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

  // ---- connection ---------------------------------------------------------

  void on_connect(const Ptr& self, dojio::Result<dojio::ConnectResult> r) {
    cancel_timer();
    if (!r.has_value()) {
      set_connecting(false);
      set_closed(true);
      if (fd_) {
        ::close(fd_.value()); // C API boundary
        fd_ = dojio::FileDescriptor{-1};
      }
      auto cb = std::move(connect_cb_);
      if (cb) {
        (*cb)(reactor_, tl::unexpected(r.error()));
      }
      return;
    }
    if (options_.tls()) {
      if (!start_tls(self)) {
        tls_fail_connect(dojio::ErrorCode{dojio::IoError{-EIO}});
      }
      return; // the connect callback fires once the handshake completes
    }
    set_connecting(false);
    set_connected(true);
    auto cb = std::move(connect_cb_);
    if (cb) {
      (*cb)(reactor_, dojio::Result<void>{});
    }
    // a callback that started a TLS upgrade has set options_.tls: the handshake
    // drives the reads and the writer stays parked until it completes
    if (!options_.tls()) {
      do_read(self);
    }
    kick_writer(self); // flush requests queued while connecting
  }

  // ---- TLS ----------------------------------------------------------------

  bool start_tls(const Ptr& self) {
    if (options_.server_name.empty()) {
      return false;
    }
    tls_context_ = tls::Context::create(options_.ca_file, options_.verify_peer());
    if (!tls_context_) {
      return false;
    }
    auto session = tls::Session::create(*tls_context_, options_.server_name);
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
      {
        auto cb = std::move(connect_cb_);
        if (cb) {
          (*cb)(reactor_, dojio::Result<void>{});
        }
      }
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
    tls_out_buf_.resize(static_cast<std::size_t>(pending));
    const std::uint64_t drained = tls_->drain_output(
        std::span<std::byte>(reinterpret_cast<std::byte*>(tls_out_buf_.data()), tls_out_buf_.size()));
    tls_out_buf_.resize(static_cast<std::size_t>(drained));
    tls_out_offset_ = 0;
    if (tls_out_buf_.empty()) {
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
    set_recv_in_flight(true);
    read_purpose_ = ReadPurpose::Handshake;
    arm_timer(self);
    socket_buf_.resize(static_cast<std::size_t>(options_.read_buffer_size));
    submit_socket_recv(self);
  }

  /// Fails the connect (handshake failure) and tears the connection down.
  void tls_fail_connect(dojio::ErrorCode error) {
    set_connecting(false);
    auto cb = std::move(connect_cb_);
    if (cb) {
      (*cb)(reactor_, tl::unexpected(error));
    }
    fail_all(error);
    shutdown();
  }

  void submit_socket_send(const Ptr& self) {
    const std::string_view view{tls_out_buf_.data() + static_cast<std::size_t>(tls_out_offset_),
                                tls_out_buf_.size() - static_cast<std::size_t>(tls_out_offset_)};
    send_op_id_ = reactor_.submit(dojio::send(fd_, view),
                                  [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::string_view>> r) {
                                    self->on_socket_send(self, std::move(r));
                                  });
  }

  void on_socket_send(const Ptr& self, dojio::Result<dojio::SendResult<std::string_view>> r) {
    set_send_in_flight(false);
    send_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close(); // cancelled for shutdown
      return;
    }
    if (!r.has_value() || r->size == 0) {
      fail_all(r.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : r.error());
      shutdown();
      return;
    }
    tls_out_offset_ += r->size;
    if (tls_out_offset_ < static_cast<std::uint64_t>(tls_out_buf_.size())) {
      set_send_in_flight(true);
      submit_socket_send(self); // partial ciphertext write
      return;
    }
    tls_out_buf_.clear();
    tls_out_offset_ = 0;
    if (send_purpose_ == SendPurpose::Handshake) {
      tls_handshake_step(self);
      return;
    }
    if (resume_read_after_flush()) {
      set_resume_read_after_flush(false);
      tls_drain_plaintext(self);
      return;
    }
    if (write_busy()) {
      if (send_offset_ < static_cast<std::uint64_t>(send_buf_.size())) {
        tls_encrypt_and_send(self);
        return;
      }
      finish_app_send(self);
    }
  }

  void submit_socket_recv(const Ptr& self) {
    recv_op_id_ = reactor_.submit(dojio::recv(fd_, std::move(socket_buf_)),
                                  [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::string>> r) {
                                    self->on_socket_recv(self, std::move(r));
                                  });
  }

  void on_socket_recv(const Ptr& self, dojio::Result<dojio::RecvResult<std::string>> r) {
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
    const auto bytes = std::span<const std::byte>(reinterpret_cast<const std::byte*>(socket_buf_.data()),
                                                  static_cast<std::size_t>(r->size));
    tls_->feed(bytes);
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
    if (tls_plain_buf_.size() != static_cast<std::size_t>(options_.read_buffer_size)) {
      tls_plain_buf_.resize(static_cast<std::size_t>(options_.read_buffer_size));
    }
    for (;;) {
      std::uint64_t n = 0;
      const auto status = tls_->read(
          std::span<std::byte>(reinterpret_cast<std::byte*>(tls_plain_buf_.data()), tls_plain_buf_.size()), n);
      if (n > 0) {
        feed(self,
             std::string_view{tls_plain_buf_.data(), static_cast<std::size_t>(n)}); // the parser copies what it keeps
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
    const std::string_view view{send_buf_.data() + static_cast<std::size_t>(send_offset_),
                                send_buf_.size() - static_cast<std::size_t>(send_offset_)};
    std::uint64_t n = 0;
    const auto status =
        tls_->write(std::span<const std::byte>(reinterpret_cast<const std::byte*>(view.data()), view.size()), n);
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
    if (send_offset_ >= static_cast<std::uint64_t>(send_buf_.size())) {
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
    tls_out_buf_.resize(static_cast<std::size_t>(pending));
    const std::uint64_t drained = tls_->drain_output(
        std::span<std::byte>(reinterpret_cast<std::byte*>(tls_out_buf_.data()), tls_out_buf_.size()));
    tls_out_buf_.resize(static_cast<std::size_t>(drained));
    tls_out_offset_ = 0;
    set_send_in_flight(true);
    send_purpose_ = SendPurpose::App;
    submit_socket_send(self);
  }

  void finish_app_send(const Ptr& self) {
    set_write_busy(false);
    send_buf_.clear();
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

  void deliver(Response res, Pending p) {
    const bool keep_alive = res.keep_alive();
    // transparently decode a negotiated content encoding (RFC 9110 section 8.4)
    if (const auto ce = res.headers.get("content-encoding"); ce.has_value() && !ce->empty()) {
      if (const auto enc = parse_encoding(*ce); enc.has_value() && *enc != Encoding::Identity) {
        auto dec = decompress(*enc, res.body, options_.max_body_size);
        if (!dec.has_value()) {
          if (p.cb) {
            (*p.cb)(reactor_, tl::unexpected(dojio::IoError{-EBADMSG}));
          }
          return;
        }
        res.body = std::move(*dec);
        res.headers.erase("content-encoding");
        char len_buf[20];
        res.headers.set("content-length", format_uint(len_buf, sizeof(len_buf), res.body.size()));
      }
    }
    if (!keep_alive) {
      set_server_close(true); // the server will close after this response
    }
    if (p.cb) {
      (*p.cb)(reactor_, dojio::Result<Response>{std::move(res)});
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
        Response res = parser_.take_response();
        parser_.reset();
        Pending p = std::move(pending_.front());
        pending_.pop_front();
        deliver(std::move(res), std::move(p));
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
    set_recv_in_flight(true);
    arm_timer(self);
    if (options_.tls()) {
      read_purpose_ = ReadPurpose::App;
      socket_buf_.resize(static_cast<std::size_t>(options_.read_buffer_size));
      submit_socket_recv(self);
      return;
    }
    read_purpose_ = ReadPurpose::Plain;
    recv_op_id_ = reactor_.submit(dojio::recv(fd_, std::move(read_buf_)),
                                  [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::string>> r) {
                                    self->on_recv(self, std::move(r));
                                  });
  }

  void on_recv(const Ptr& self, dojio::Result<dojio::RecvResult<std::string>> r) {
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
    const std::string_view data{read_buf_.data(), static_cast<std::size_t>(r->size)};
    feed(self, data); // the parser copies what it keeps
    read_buf_.resize(static_cast<std::size_t>(options_.read_buffer_size));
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
        Response res = parser_.take_response();
        parser_.reset();
        Pending p = std::move(pending_.front());
        pending_.pop_front();
        deliver(std::move(res), std::move(p));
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
    // coalesce every queued request into one buffer (one send per batch instead
    // of one send per request)
    send_buf_.clear();
    while (!write_queue_.empty()) {
      send_buf_ += write_queue_.front();
      write_queue_.pop_front();
    }
    send_offset_ = 0;
    if (options_.tls()) {
      set_write_busy(true);
      tls_encrypt_and_send(self);
      return;
    }
    set_send_in_flight(true);
    submit_send(self);
  }

  void submit_send(const Ptr& self) {
    cancel_timer();
    const std::string_view view{send_buf_.data() + static_cast<std::size_t>(send_offset_),
                                send_buf_.size() - static_cast<std::size_t>(send_offset_)};
    send_op_id_ = reactor_.submit(dojio::send(fd_, view),
                                  [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::string_view>> r) {
                                    self->on_send(self, std::move(r));
                                  });
  }

  void on_send(const Ptr& self, dojio::Result<dojio::SendResult<std::string_view>> r) {
    set_send_in_flight(false);
    send_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close(); // the send was cancelled for shutdown: close now that it completed
      return;
    }
    if (!r.has_value() || r->size == 0) {
      fail_all(r.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : r.error());
      shutdown();
      return;
    }
    send_offset_ += r->size;
    if (send_offset_ < static_cast<std::uint64_t>(send_buf_.size())) {
      submit_send(self); // partial write: send the rest
      return;
    }
    send_buf_.clear();
    send_offset_ = 0;
    if (!write_queue_.empty()) {
      do_write(self);
      return;
    }
    arm_timer(self);
  }

  // ---- shutdown -----------------------------------------------------------

  void fail_all(dojio::ErrorCode error) {
    if (connect_cb_ && connecting()) {
      auto cb = std::move(connect_cb_);
      if (cb) {
        (*cb)(reactor_, tl::unexpected(error));
      }
    }
    while (!pending_.empty()) {
      auto p = std::move(pending_.front());
      pending_.pop_front();
      if (p.cb) {
        (*p.cb)(reactor_, tl::unexpected(error));
      }
    }
  }

  /// Marks the connection closed and closes the fd once no I/O is in flight.
  ///
  /// A pending io_uring operation holds a reference on the file, so closing
  /// the fd does not cancel it: in-flight ops are cancelled explicitly first
  /// (their cancellation completions then trigger do_close()).
  void shutdown() {
    if (closed()) {
      return;
    }
    set_closed(true);
    cancel_timer();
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
      // the close operation touches no State member, so it captures nothing and
      // does not keep the state alive
      reactor_.submit(dojio::close(fd_), [](dojio::RingEngine&, dojio::Result<dojio::CloseResult>) {});
      fd_ = dojio::FileDescriptor{-1}; // closed by the operation
    }
  }

  dojio::RingEngine& reactor_;
  ClientOptions options_;
  std::pmr::string default_user_agent_;
  dojio::FileDescriptor fd_{-1};
  dojio::Ipv4Endpoint endpoint_{};
  dojio::BoxPtr<detail::ConnectCallback> connect_cb_;
  std::deque<Pending> pending_;
  ResponseParser parser_;
  std::string read_buf_;
  std::deque<std::string> write_queue_;
  std::string send_buf_;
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
  std::string socket_buf_;  // ciphertext received from the socket
  std::string tls_out_buf_; // ciphertext to send to the socket
  std::uint64_t tls_out_offset_ = 0;
  std::string tls_plain_buf_; // decrypted plaintext scratch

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

// ---------------------------------------------------------------- HttpClient

HttpClient::HttpClient(dojio::RingEngine& reactor, ClientOptions options)
    : state_(dojio::SharedValue<State>::make_with_allocator(std::pmr::new_delete_resource(), reactor,
                                                            std::move(options))) {}

HttpClient::HttpClient(dojio::SharedValue<State> state) : state_(std::move(state)) {}

HttpClient::~HttpClient() = default;

HttpClient::HttpClient(HttpClient&& other) noexcept = default;
HttpClient& HttpClient::operator=(HttpClient&& other) noexcept = default;

dojio::OperationId HttpClient::connect(dojio::Ipv4Endpoint endpoint,
                                       dojio::BoxPtr<detail::ConnectCallback> callback) const {
  auto& s = *state_;
  if (s.closed() || s.connected() || s.connecting()) {
    if (callback) {
      (*callback)(s.reactor_, tl::unexpected(dojio::IoError{-EALREADY}));
    }
    return dojio::k_invalid_operation_id;
  }
  auto sock = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp,
                                   dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
  if (!sock.has_value()) {
    if (callback) {
      (*callback)(s.reactor_, tl::unexpected(sock.error()));
    }
    return dojio::k_invalid_operation_id;
  }
  s.fd_ = *sock;
  s.endpoint_ = endpoint;
  detail::set_tcp_nodelay(s.fd_.value(), s.options_.tcp_nodelay());
  s.set_connecting(true);
  s.connect_cb_ = std::move(callback);
  s.arm_timer(state_); // connect timeout
  return s.reactor_.submit(dojio::connect(s.fd_, endpoint),
                           [self = state_](dojio::RingEngine&, dojio::Result<dojio::ConnectResult> r) {
                             self->on_connect(self, std::move(r));
                           });
}

dojio::OperationId HttpClient::start_tls(dojio::SharedValue<tls::Context> context, ClientOptions options,
                                         dojio::BoxPtr<detail::ConnectCallback> callback) const {
  auto& s = *state_;
  if (s.closed() || !s.connected() || s.connecting() || s.options_.tls()) {
    if (callback) {
      (*callback)(s.reactor_, tl::unexpected(dojio::IoError{-EALREADY}));
    }
    return dojio::k_invalid_operation_id;
  }
  s.options_.set_tls(true);
  s.options_.server_name = std::move(options.server_name);
  s.options_.ca_file = std::move(options.ca_file);
  s.options_.set_verify_peer(options.verify_peer());
  s.connect_cb_ = std::move(callback);
  s.set_connecting(true);
  s.tls_context_ = std::move(context);
  if (!s.tls_context_ || s.options_.server_name.empty()) {
    s.tls_fail_connect(dojio::ErrorCode{dojio::IoError{-EINVAL}});
    return dojio::k_invalid_operation_id;
  }
  auto session = tls::Session::create(*s.tls_context_, s.options_.server_name);
  if (!session.has_value()) {
    s.tls_fail_connect(dojio::ErrorCode{dojio::IoError{-EINVAL}});
    return dojio::k_invalid_operation_id;
  }
  s.tls_ = std::move(*session);
  s.tls_handshake_step(state_);
  return dojio::k_invalid_operation_id;
}

dojio::OperationId HttpClient::request(Request request, dojio::BoxPtr<detail::ResponseCallback> callback) const {
  auto& s = *state_;
  // requests may be queued while the connect is still in flight (pipelining);
  // they are written once on_connect() fires
  if (s.closed() || (!s.connected() && !s.connecting())) {
    if (callback) {
      (*callback)(s.reactor_, tl::unexpected(dojio::IoError{-ENOTCONN}));
    }
    return dojio::k_invalid_operation_id;
  }
  // fill the defaults the client owns
  if (!request.headers.contains("host")) {
    std::string host = s.options_.server_name.empty() ? ipv4_to_string(s.endpoint_.address) : s.options_.server_name;
    const std::uint16_t default_port = s.options_.tls() ? 443 : 80;
    if (s.endpoint_.port != default_port) {
      host += ':';
      append_uint(host, s.endpoint_.port);
    }
    request.headers.set("host", std::move(host));
  }
  if (!request.headers.contains("user-agent")) {
    request.headers.set("user-agent", s.user_agent());
  }
  if (s.options_.compression() && !request.headers.contains("accept-encoding")) {
    request.headers.set("accept-encoding", "gzip, deflate");
  }
  if (!request.headers.contains("connection")) {
    request.headers.set("connection", "keep-alive");
  }
  request.version = Version::Http11;
  s.pending_.push_back({std::move(callback), request.method == Method::Head});
  s.write_queue_.push_back(serialize_request(request));
  s.arm_timer(state_);
  if (s.connected() && !s.connecting()) {
    s.kick_writer(state_);
  }
  return dojio::k_invalid_operation_id;
}

bool HttpClient::is_open() const { return state_->connected() && !state_->closed(); }

ClientConnection HttpClient::share() const { return ClientConnection{state_}; }

void HttpClient::close() const {
  auto& s = *state_;
  if (s.closed()) {
    return;
  }
  s.fail_all(dojio::Cancelled{}); // pending requests fail with Cancelled
  s.shutdown();
}

TcpStreamOp prepare_tcp_stream(dojio::Ipv4Endpoint endpoint, ClientOptions options,
                               std::pmr::memory_resource* resource) {
  return TcpStreamOp{endpoint, std::move(options), resource};
}

TlsStreamOp prepare_tls_stream(ClientConnection stream, dojio::SharedValue<tls::Context> context, ClientOptions options,
                               std::pmr::memory_resource* resource) {
  return TlsStreamOp{std::move(stream), std::move(context), std::move(options), resource};
}

RequestOp prepare_request(Request request, std::pmr::memory_resource* resource) {
  return RequestOp{std::move(request), resource};
}

Request make_request(Method method, const Url& url, std::string_view body, std::string_view content_type,
                     std::pmr::memory_resource* resource) {
  Request req{resource};
  req.method = method;
  req.target.assign(url.target.data(), url.target.size());
  const std::uint16_t default_port = url.is_tls() ? 443 : 80;
  if (url.port == default_port) {
    req.headers.set("host", url.host);
  } else {
    std::string host{url.host};
    host += ':';
    append_uint(host, url.port);
    req.headers.set("host", host);
  }
  if (!body.empty()) {
    req.headers.set("content-type", content_type);
  }
  req.body.assign(body.data(), body.size());
  return req;
}

} // namespace kiwaii::http
