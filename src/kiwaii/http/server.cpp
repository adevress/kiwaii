#include <kiwaii/http/server.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <deque>
#include <exception>
#include <iterator>
#include <memory>
#include <memory_resource>
#include <string_view>
#include <utility>

#include <fmt/format.h>

#include <kiwaii/http/compression.hpp>
#include <kiwaii/http/parser.hpp>
#include <kiwaii/http/url.hpp>
#include <kiwaii/version.hpp>

namespace kiwaii::http {

namespace {

/// Appends "accept-encoding" to a Vary header (creating it when absent), without duplicating it.
void add_vary_accept_encoding(Headers& headers) {
  const auto vary = headers.get("vary");
  if (!vary.has_value()) {
    headers.set("vary", "accept-encoding");
    return;
  }
  std::string merged{*vary};
  bool found = false;
  std::uint64_t start = 0;
  const std::uint64_t n = static_cast<std::uint64_t>(merged.size());
  while (start <= n) {
    const auto comma = merged.find(',', static_cast<std::size_t>(start));
    const std::uint64_t end = comma == std::string::npos ? n : static_cast<std::uint64_t>(comma);
    std::string_view token =
        std::string_view{merged}.substr(static_cast<std::size_t>(start), static_cast<std::size_t>(end - start));
    while (!token.empty() && (token.front() == ' ' || token.front() == '\t')) {
      token.remove_prefix(1);
    }
    while (!token.empty() && (token.back() == ' ' || token.back() == '\t')) {
      token.remove_suffix(1);
    }
    if (header_name_equals(token, "accept-encoding")) {
      found = true;
      break;
    }
    if (comma == std::string::npos) {
      break;
    }
    start = static_cast<std::uint64_t>(comma) + 1;
  }
  if (!found) {
    merged += ", accept-encoding";
    headers.set("vary", std::move(merged));
  }
}

/// Byte view of a registered read buffer (const char so it can feed the parser).
std::string_view buffer_view(const dojio::RegisteredBuffer& buffer) {
  return std::string_view{reinterpret_cast<const char*>(buffer.data()), static_cast<std::size_t>(buffer.size())};
}

} // namespace

namespace detail {

/// Constructs a ResponseSlot from the server internals (friend of ResponseSlot).
struct ServerAccess {
  static ResponseSlot make(dojio::SharedValue<ServerConnState> state, std::uint64_t sequence) {
    return ResponseSlot{std::move(state), sequence};
  }
};

} // namespace detail

/// Server internals: the accept loop, the registered memory pool and the live
/// connections. Held through a dojio::SharedValue so that every reactor callback
/// captures the server by value (dojio rules #1 and #2) instead of a bare
/// `this` / std::shared_ptr.
struct HttpServer::Core {
  /// Shared owner of a Core, captured by the accept callback.
  using Ptr = dojio::SharedValue<Core>;

  Core(dojio::RingEngine& reactor, dojio::Ipv4Endpoint endpoint, dojio::BoxPtr<detail::RequestHandlerBase> handler,
       ServerOptions options)
      : reactor_(reactor), endpoint_(endpoint), handler_(std::move(handler)), options_(std::move(options)) {}

  /// Server response header value: the configured one, or the built-in version
  /// one, built on demand with the state's memory resource.
  [[nodiscard]] std::pmr::string server_name() const {
    if (!options_.server_name.empty()) {
      return std::pmr::string{options_.server_name, options_.resource};
    }
    std::pmr::string name{options_.resource};
    const auto [major, minor, patch] = version();
    fmt::format_to(std::back_inserter(name), "Kiwaii-server/{}.{}.{}", major, minor, patch);
    return name;
  }

  /// Tears the server down: cancels the accept, shuts every connection down and
  /// drains the engine so no borrowed pool buffer is still held. Defined after
  /// ServerConnState (it needs the complete type).
  ~Core();

  /// Creates the listening socket and asynchronously binds + listens + creates
  /// the registered memory pool. callback fires once with the outcome.
  dojio::OperationId start_async(const Ptr& self, dojio::BoxPtr<detail::ServerCallback> callback) {
    auto sock = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp,
                                     dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
    if (!sock.has_value()) {
      if (callback) {
        (*callback)(reactor_, tl::unexpected(sock.error()));
      }
      return dojio::k_invalid_operation_id;
    }
    listen_fd_ = *sock;
    const std::int32_t lfd = listen_fd_.value();
    const std::int32_t one = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
    if (options_.reuse_port) {
      ::setsockopt(lfd, SOL_SOCKET, SO_REUSEPORT, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
    }
    start_completion_ = std::move(callback);
    return reactor_.submit(
        dojio::bind(listen_fd_, endpoint_),
        [self](dojio::RingEngine&, dojio::Result<dojio::BindResult> r) { self->on_bind(self, std::move(r)); });
  }

  void on_bind(const Ptr& self, dojio::Result<dojio::BindResult> r) {
    if (!r.has_value()) {
      fmt::print(stderr, "kiwaii server: bind {}:{} failed\n", ipv4_to_string(endpoint_.address), endpoint_.port);
      fail_start(r.error());
      return;
    }
    sockaddr_in bound_addr{};
    socklen_t bound_len = static_cast<socklen_t>(sizeof(bound_addr));
    if (::getsockname(listen_fd_.value(), reinterpret_cast<sockaddr*>(&bound_addr), &bound_len) == 0) {
      port_ = static_cast<std::uint16_t>(ntohs(bound_addr.sin_port)); // C API boundary
    }
    reactor_.submit(
        dojio::listen(listen_fd_, options_.backlog),
        [self](dojio::RingEngine&, dojio::Result<dojio::ListenResult> lr) { self->on_listen(self, std::move(lr)); });
  }

  void on_listen(const Ptr& self, dojio::Result<dojio::ListenResult> r) {
    (void)self;
    if (!r.has_value()) {
      fmt::print(stderr, "kiwaii server: listen on port {}: failed\n", port_);
      fail_start(r.error());
      return;
    }
    // one registered chunk per concurrent connection, borrowed for the lifetime of
    // the connection and used as the request parsing buffer
    auto pool =
        dojio::RegisteredMemoryPool::create(reactor_.ring(), options_.read_buffer_size, options_.max_connections);
    if (!pool.has_value()) {
      fmt::print(stderr, "kiwaii server: memory pool: {}\n", pool.error().message);
      fail_start(dojio::ErrorCode{dojio::IoError{-ENOMEM}});
      return;
    }
    pool_.emplace(std::move(*pool));
    auto cb = std::move(start_completion_);
    if (cb) {
      (*cb)(reactor_, dojio::Result<void>{});
    }
  }

  void fail_start(dojio::ErrorCode error) {
    if (listen_fd_) {
      ::close(listen_fd_.value()); // C API boundary
      listen_fd_ = dojio::FileDescriptor{-1};
    }
    auto cb = std::move(start_completion_);
    if (cb) {
      (*cb)(reactor_, tl::unexpected(error));
    }
  }

  /// Installs handler and arms the accept loop. completion fires when the loop
  /// stops (on shutdown) or fails.
  dojio::OperationId accept(const Ptr& self, dojio::BoxPtr<detail::RequestHandlerBase> handler,
                            dojio::BoxPtr<detail::ServerCallback> completion) {
    handler_ = std::move(handler);
    accept_completion_ = std::move(completion);
    if (!pool_.has_value() || !listen_fd_) {
      if (accept_completion_) {
        auto cb = std::move(accept_completion_);
        (*cb)(reactor_, tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}}));
      }
      return dojio::k_invalid_operation_id;
    }
    return arm_accept(self);
  }

  void stop() {
    stopping_ = true;
    reactor_.request_stop();
  }

  dojio::OperationId arm_accept(const Ptr& self) {
    if (stopping_) {
      return dojio::k_invalid_operation_id;
    }
    accept_op_id_ = reactor_.submit(
        dojio::accept(listen_fd_, static_cast<std::int32_t>(SOCK_NONBLOCK | SOCK_CLOEXEC)),
        [self](dojio::RingEngine&, dojio::Result<dojio::AcceptResult> r) { self->on_accept(self, std::move(r)); });
    return accept_op_id_;
  }

  void on_accept(const Ptr& self, dojio::Result<dojio::AcceptResult> r);
  void remove_conn(const dojio::SharedValue<detail::ServerConnState>& conn);
  void shutdown();

  /// Serializes res as a wire-format response to req (compression, automatic
  /// Date/Server/Content-Length/Connection headers, HEAD handling).
  void serialize_response(const Request& req, Response& res, std::string& out) {
    const bool head_only = req.method == Method::Head;
    const bool send_body = !head_only && !body_forbidden(res.status);
    // response compression, negotiated through Accept-Encoding (RFC 9110 section 12.5.3)
    if (options_.compression && send_body && res.body.size() >= options_.compression_min_size &&
        !res.headers.contains("content-encoding")) {
      const auto accept = req.header("accept-encoding").value_or("");
      if (const auto enc = select_encoding(accept); enc.has_value() && *enc != Encoding::Identity) {
        auto compressed = compress(*enc, res.body, options_.compression_level, 0);
        if (compressed.has_value()) {
          res.body = std::move(*compressed);
          res.headers.set("content-encoding", std::string{to_string(*enc)});
          add_vary_accept_encoding(res.headers);
        }
      }
    }
    if (!res.headers.contains("date")) {
      res.headers.set("date", http_date_now());
    }
    if (!res.headers.contains("server")) {
      res.headers.set("server", server_name());
    }
    if (!content_length_forbidden(res.status)) {
      // for HEAD the Content-Length is the one a GET would have returned (RFC 9110 section 9.3.2)
      res.headers.set("content-length", fmt::format("{}", res.body.size()));
    }
    if (!req.keep_alive()) {
      res.headers.set("connection", "close");
    } else if (req.version == Version::Http10) {
      res.headers.set("connection", "keep-alive");
    }
    out.clear();
    out += fmt::format("{} {} {}\r\n", to_string(req.version), value(res.status), reason_phrase(res.status));
    for (const auto& [name, header_value, hash] : res.headers) {
      (void)hash;
      // never serialize an invalid field: a handler reflecting attacker data
      // into a header value could otherwise split the response
      if (!is_valid_header_name(name) || !is_valid_header_value(header_value)) {
        continue;
      }
      out += name;
      out += ": ";
      out += header_value;
      out += "\r\n";
    }
    out += "\r\n";
    if (send_body) {
      out += res.body;
    }
  }

  dojio::RingEngine& reactor_;
  dojio::FileDescriptor listen_fd_{-1};
  dojio::Ipv4Endpoint endpoint_;
  dojio::BoxPtr<detail::RequestHandlerBase> handler_;
  ServerOptions options_;
  std::uint16_t port_ = 0;
  bool stopping_ = false;
  std::optional<dojio::RegisteredMemoryPool> pool_;
  dojio::OperationId accept_op_id_{dojio::k_invalid_operation_id};
  dojio::BoxPtr<detail::ServerCallback> start_completion_;
  dojio::BoxPtr<detail::ServerCallback> accept_completion_;
  std::vector<dojio::SharedValue<detail::ServerConnState>> conns_;
};

namespace detail {

/// One request whose response is not serialized yet. Stored by value in the
/// connection's pending queue (no shared_ptr) and identified by sequence.
struct PendingResponse {
  PendingResponse(Request req, std::pmr::memory_resource* resource, std::uint64_t seq)
      : request(std::move(req)), response(resource), sequence(seq) {}

  Request request;
  Response response;
  bool ready = false;
  std::uint64_t sequence = 0;
};

/// Per-connection state machine. One Recv and one Send are in flight at most;
/// pipelined requests are parsed from the read stream and their responses are
/// queued and sent in order. Every reactor callback captures a dojio::SharedValue
/// to the connection by value.
struct ServerConnState {
  /// Shared owner of a connection, captured by every connection callback.
  using Ptr = dojio::SharedValue<ServerConnState>;

  ServerConnState(HttpServer::Core* server, dojio::FileDescriptor fd, dojio::RegisteredBuffer read_buf)
      : server_(server), fd_(fd),
        parser_(server->options_.max_header_size, server->options_.max_body_size, server->options_.resource),
        read_buf_(std::move(read_buf)) {}

  void start(const Ptr& self) { do_read(self); }

  // ---- timers -------------------------------------------------------------

  /// What the single per-connection timer currently enforces. Only one applies
  /// at a time: the connection is either idle (keep-alive), receiving a request
  /// head (header_read_timeout) or receiving a body (body_read_timeout).
  enum class TimeoutReason : std::uint8_t { None, KeepAlive, Head, Body };

  [[nodiscard]] std::chrono::milliseconds timeout_for(TimeoutReason reason) const {
    switch (reason) {
    case TimeoutReason::KeepAlive:
      return server_->options_.keep_alive_timeout;
    case TimeoutReason::Head:
      return server_->options_.header_read_timeout;
    case TimeoutReason::Body:
      return server_->options_.body_read_timeout;
    case TimeoutReason::None:
    default:
      return std::chrono::milliseconds{0};
    }
  }

  /// Deadline the current parsing phase needs, or None when it needs none.
  [[nodiscard]] TimeoutReason phase_timeout() const {
    if (parser_.head_pending()) {
      // a head that already started is on the header deadline, which partial
      // reads never extend; the idle timer only covers a connection that has
      // not received anything of the next request yet
      return parser_.head_bytes() > 0 ? TimeoutReason::Head : TimeoutReason::KeepAlive;
    }
    if (parser_.framing() != RequestParser::Framing::None) {
      return TimeoutReason::Body;
    }
    return TimeoutReason::KeepAlive;
  }

  void arm_timer(const Ptr& self, TimeoutReason reason) {
    const std::chrono::milliseconds delay = timeout_for(reason);
    if (delay.count() <= 0) {
      return;
    }
    timer_reason_ = reason;
    timer_generation_ += 1;
    const std::uint64_t generation = timer_generation_;
    timer_id_ = server_->reactor_.submit(
        dojio::Timer{delay}, [self, generation, reason](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> r) {
          // a stale cancellation must not clear the id of a freshly armed timer
          if (self->timer_generation_ != generation) {
            return;
          }
          self->timer_id_ = dojio::k_invalid_operation_id;
          self->timer_reason_ = TimeoutReason::None;
          if (!r.has_value() || self->closed_) {
            return; // cancelled, or already closing
          }
          self->on_timeout(self, reason);
        });
  }

  /// Arms the deadline of the current phase. A timer already armed for that
  /// phase is kept as is: partial reads must not push the deadline back.
  void refresh_timer(const Ptr& self) {
    if (closed_) {
      cancel_timer();
      return;
    }
    // while reading is paused the connection is waiting for its outbound queue
    // to drain, which is bounded instead by the idle (keep-alive) deadline
    const TimeoutReason wanted = reading_paused() ? TimeoutReason::KeepAlive : phase_timeout();
    if (wanted == timer_reason_ && timer_id_.value != 0) {
      return;
    }
    cancel_timer();
    if (wanted == TimeoutReason::Body) {
      body_check_bytes_ = parser_.body_bytes(); // the rate window starts with the body
    }
    arm_timer(self, wanted);
  }

  void on_timeout(const Ptr& self, TimeoutReason reason) {
    switch (reason) {
    case TimeoutReason::KeepAlive:
      // idle for the whole timeout: close (after pending writes, if any)
      close_after_write_ = true;
      maybe_shutdown(self);
      return;
    case TimeoutReason::Head:
      // the request head did not complete inside header_read_timeout: drop the
      // slow client instead of holding one of the max_connections slots
      shutdown(self);
      return;
    case TimeoutReason::Body: {
      // the body must keep up with the minimum read rate over each window, so a
      // body trickling one byte at a time cannot hold the connection forever
      const std::uint64_t received = parser_.body_bytes();
      const bool progressed = received > body_check_bytes_;
      const std::uint64_t delta = progressed ? received - body_check_bytes_ : 0;
      const std::uint64_t window_ms = static_cast<std::uint64_t>(server_->options_.body_read_timeout.count());
      if (!progressed || delta * 1000 < server_->options_.min_body_read_rate * window_ms) {
        shutdown(self);
        return;
      }
      body_check_bytes_ = received;
      arm_timer(self, TimeoutReason::Body);
      return;
    }
    case TimeoutReason::None:
    default:
      return;
    }
  }

  void cancel_timer() {
    if (timer_id_.value != 0) {
      server_->reactor_.cancel(timer_id_);
      timer_id_ = dojio::k_invalid_operation_id;
    }
    timer_reason_ = TimeoutReason::None;
  }

  // ---- reading ------------------------------------------------------------

  void do_read(const Ptr& self) {
    if (closed_ || peer_eof_ || recv_in_flight_) {
      return;
    }
    recv_in_flight_ = true;
    refresh_timer(self);
    recv_op_id_ = server_->reactor_.submit(
        dojio::recv(fd_, std::move(read_buf_)),
        [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<dojio::RegisteredBuffer>> r) {
          self->on_recv(self, std::move(r));
        });
  }

  void on_recv(const Ptr& self, dojio::Result<dojio::RecvResult<dojio::RegisteredBuffer>> r) {
    recv_in_flight_ = false;
    recv_op_id_ = dojio::k_invalid_operation_id;
    if (closed_) {
      maybe_do_close(self); // the recv was cancelled for shutdown: close now that it completed
      return;
    }
    if (!r.has_value()) {
      shutdown(self);
      return;
    }
    if (r->size == 0) {
      peer_eof_ = true;
      close_after_write_ = true;
      maybe_shutdown(self);
      return;
    }
    read_buf_ = std::move(r->buffer);
    feed(self, buffer_view(read_buf_)); // the parser copies what it keeps
    read_buf_.clear();                  // reset the chunk for the next recv
    pump(self);
  }

  /// True while the connection must not read: the pipelining depth or the
  /// outbound queue reached its watermark, so a slow reader cannot make the
  /// server buffer without bound.
  [[nodiscard]] bool reading_paused() const {
    const std::uint64_t max_requests = server_->options_.max_pending_requests;
    const std::uint64_t max_bytes = server_->options_.max_pending_write_bytes;
    return (max_requests != 0 && pending_responses_.size() >= max_requests) ||
           (max_bytes != 0 && pending_write_bytes_ >= max_bytes);
  }

  /// Resumes reading once the response/write queue drained below its
  /// watermark, replaying the pipelined bytes that were already received.
  void pump(const Ptr& self) {
    if (pumping_ || closed_ || peer_eof_ || close_after_write_) {
      return;
    }
    if (reading_paused()) {
      refresh_timer(self); // keep the paused deadline armed
      return;
    }
    pumping_ = true;
    if (!deferred_input_.empty()) {
      std::string data;
      data.swap(deferred_input_);
      feed(self, data);
    }
    pumping_ = false;
    if (closed_ || peer_eof_ || close_after_write_) {
      maybe_shutdown(self);
      return;
    }
    if (!deferred_input_.empty() || reading_paused()) {
      refresh_timer(self); // feed() paused again
      return;
    }
    do_read(self);
  }

  void feed(const Ptr& self, std::string_view data) {
    // stop at the first request that asks to close: no further pipelined
    // request is processed after a Connection: close or an error response
    bool drive_body = false; // after a Head step, complete the body even with no more bytes (Content-Length: 0)
    while ((!data.empty() || drive_body) && !closed_ && !close_after_write_) {
      drive_body = false;

      if (reading_paused()) {
        // the rest belongs to a pipelined request whose predecessor is not sent
        // yet: keep it for pump() instead of dropping it
        deferred_input_.assign(data);
        return;
      }
      auto fr = parser_.feed(data);
      data = fr.rest;
      switch (fr.step) {
      case RequestParser::Step::NeedMore:
        return;
      case RequestParser::Step::Error:
        parser_.reset();
        send_error(self, fr.error);
        return;
      case RequestParser::Step::Head: {
        // the per-route body limit applies before any body byte is buffered, so
        // an oversized message is refused instead of being read into memory
        if (server_->options_.body_limit) {
          const std::uint64_t route_limit =
              server_->options_.body_limit(to_string(parser_.request().method), parser_.request().target);
          const std::uint64_t global_limit = server_->options_.max_body_size;
          const std::uint64_t limit =
              route_limit == 0 || (global_limit != 0 && route_limit > global_limit) ? global_limit : route_limit;
          parser_.set_max_body_size(limit);
          if (limit != 0 && parser_.framing() == RequestParser::Framing::ContentLength &&
              parser_.content_length() > limit) {
            send_error(self, ParseError::BodyTooLarge);
            return;
          }
        }
        // the body is still pending: honor Expect: 100-continue (RFC 9112 section 10.1.1)
        if (parser_.framing() != RequestParser::Framing::None && parser_.request().expect_continue()) {
          queue_write(fmt::format("{} 100 Continue\r\n\r\n", to_string(parser_.request().version)));
          kick_writer(self);
        }
        if (data.empty()) {
          drive_body = true; // re-drive the parser so a zero-length body completes
        }
        break;
      }
      case RequestParser::Step::Message: {
        Request req = parser_.take_request();
        parser_.reset();
        handle_request(self, std::move(req));
        break;
      }
      }
    }
  }

  /// Marks the pending response with the given sequence ready, if it exists.
  bool complete(std::uint64_t sequence, Response response) {
    for (auto& pending : pending_responses_) {
      if (pending.sequence == sequence) {
        if (pending.ready) {
          return false;
        }
        pending.response = std::move(response);
        pending.ready = true;
        return true;
      }
    }
    return false;
  }

  /// Sends every response ready at the head of the queue, in order. Called
  /// outside a handler (or after the handler returned) so a request reference
  /// handed to a handler is never invalidated while it runs.
  void flush_responses(const Ptr& self) {
    if (closed_ || in_handler_) {
      return;
    }
    while (!pending_responses_.empty() && pending_responses_.front().ready) {
      PendingResponse pending = std::move(pending_responses_.front());
      pending_responses_.pop_front();
      std::string out;
      server_->serialize_response(pending.request, pending.response, out);
      queue_write(std::move(out));
      if (!pending.request.keep_alive()) {
        close_after_write_ = true;
      }
    }
    kick_writer(self);
    if (close_after_write_) {
      maybe_shutdown(self);
      return;
    }
    pump(self);
  }

  void handle_request(const Ptr& self, Request req) {
    // Request decompression is opt-in (Content-Encoding, RFC 9110 section 8.4):
    // inflating on the engine thread is a denial of service vector, and a server
    // that does not need encoded requests must not decode them at all.
    if (server_->options_.decompress_requests) {
      if (const auto ce = req.header("content-encoding"); ce.has_value() && !ce->empty()) {
        const auto enc = parse_encoding(*ce);
        if (!enc.has_value()) {
          send_error(self, ParseError::UnsupportedContentEncoding); // 415
          return;
        }
        if (*enc != Encoding::Identity) {
          const std::uint64_t cap = server_->options_.max_decompressed_request_body_size;
          auto dec = decompress(*enc, req.body, cap);
          if (!dec.has_value()) {
            send_error(self, ParseError::BadRequestLine); // 400: corrupt or oversized decoded body
            return;
          }
          req.body = std::move(*dec);
          req.headers.erase("content-encoding");
          req.headers.set("content-length", fmt::format("{}", req.body.size()));
        }
      }
    }
    const std::uint64_t sequence = next_sequence_;
    next_sequence_ += 1;
    pending_responses_.emplace_back(std::move(req), server_->options_.resource, sequence);
    // The handler completes the request now or later through its slot; responses
    // are serialized and sent strictly in request order.
    in_handler_ = true;
    try {
      if (server_->handler_) {
        server_->handler_->call(server_->reactor_, ServerAccess::make(self, sequence),
                                pending_responses_.back().request);
      } else {
        complete(sequence, Response::make(Status::ServiceUnavailable, "no handler", {}, server_->options_.resource));
      }
    } catch (const std::exception& e) {
      complete(sequence, Response::make(Status::InternalServerError, fmt::format("internal server error: {}", e.what()),
                                        {}, server_->options_.resource));
    } catch (...) {
      complete(sequence,
               Response::make(Status::InternalServerError, "internal server error", {}, server_->options_.resource));
    }
    in_handler_ = false;
    flush_responses(self);
  }

  void send_error(const Ptr& self, ParseError error) {
    close_after_write_ = true;
    const Status status = status_for_error(error);
    const std::string reason{reason_phrase(status)};
    const std::string text{text_for_error(error)};
    const std::string body = fmt::format(
        "<html><head><title>{0} {1}</title></head><body><h1>{1}</h1><p>{2}</p><hr><address>{3}</address></body></html>",
        value(status), reason, text, server_->server_name());
    std::string out = fmt::format(
        "HTTP/1.1 {} {}\r\nserver: {}\r\ndate: {}\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: "
        "{}\r\nconnection: close\r\n\r\n{}",
        value(status), reason, server_->server_name(), http_date_now(), body.size(), body);
    queue_write(std::move(out));
    kick_writer(self);
  }

  // ---- writing ------------------------------------------------------------

  void queue_write(std::string s) {
    pending_write_bytes_ += static_cast<std::uint64_t>(s.size());
    pending_writes_.push_back(std::move(s));
  }

  void kick_writer(const Ptr& self) {
    if (!closed_ && !send_in_flight_ && !pending_writes_.empty()) {
      do_write(self);
    }
  }

  void do_write(const Ptr& self) {
    send_buf_ = std::move(pending_writes_.front());
    pending_writes_.pop_front();
    send_offset_ = 0;
    send_in_flight_ = true;
    submit_send(self);
  }

  void submit_send(const Ptr& self) {
    // a write in flight suspends the connection deadline: a large response to a
    // slow-but-steady reader must not be cut off mid-body. The outbound queue is
    // bounded instead (max_pending_write_bytes), and the phase deadline is
    // re-armed once the write completes.
    cancel_timer();
    // zero-copy view of the remaining bytes; send_buf_ outlives the operation
    const std::string_view view{send_buf_.data() + static_cast<std::size_t>(send_offset_),
                                send_buf_.size() - static_cast<std::size_t>(send_offset_)};
    send_op_id_ = server_->reactor_.submit(
        dojio::send(fd_, view), [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::string_view>> r) {
          self->on_send(self, std::move(r));
        });
  }

  void on_send(const Ptr& self, dojio::Result<dojio::SendResult<std::string_view>> r) {
    send_in_flight_ = false;
    send_op_id_ = dojio::k_invalid_operation_id;
    if (closed_) {
      maybe_do_close(self); // the send was cancelled for shutdown: close now that it completed
      return;
    }
    if (!r.has_value() || r->size == 0) {
      shutdown(self);
      return;
    }
    send_offset_ += r->size;
    if (send_offset_ < static_cast<std::uint64_t>(send_buf_.size())) {
      submit_send(self); // partial write: send the rest
      return;
    }
    pending_write_bytes_ -= static_cast<std::uint64_t>(send_buf_.size());
    send_buf_.clear();
    send_offset_ = 0;
    if (!pending_writes_.empty()) {
      do_write(self);
      return;
    }
    if (close_after_write_ || peer_eof_) {
      shutdown(self);
      return;
    }
    pump(self); // the outbound queue drained: resume a paused read
  }

  // ---- shutdown -----------------------------------------------------------

  void maybe_shutdown(const Ptr& self) {
    if (!send_in_flight_ && pending_writes_.empty() && pending_responses_.empty()) {
      shutdown(self);
    }
  }

  /// Marks the connection closed and closes the fd once no I/O is in flight.
  ///
  /// A pending io_uring operation holds a reference on the file, so closing
  /// the fd does not cancel it: in-flight ops are cancelled explicitly first
  /// (their cancellation completions then trigger do_close()).
  void shutdown(const Ptr& self) {
    if (closed_) {
      return;
    }
    closed_ = true;
    cancel_timer();
    pending_responses_.clear();
    deferred_input_.clear();
    pending_write_bytes_ = 0;
    if (recv_op_id_.value != 0) {
      server_->reactor_.cancel(recv_op_id_);
      recv_op_id_ = dojio::k_invalid_operation_id;
    }
    if (send_op_id_.value != 0) {
      server_->reactor_.cancel(send_op_id_);
      send_op_id_ = dojio::k_invalid_operation_id;
    }
    maybe_do_close(self);
  }

  void maybe_do_close(const Ptr& self) {
    if (!recv_in_flight_ && !send_in_flight_) {
      do_close(self);
    }
  }

  void do_close(const Ptr& self) {
    if (fd_) {
      server_->reactor_.submit(dojio::close(fd_), [self](dojio::RingEngine&, dojio::Result<dojio::CloseResult>) {
        self->server_->remove_conn(self);
      });
      fd_ = dojio::FileDescriptor{-1}; // closed by the operation
    }
  }

  HttpServer::Core* server_;
  dojio::FileDescriptor fd_;
  RequestParser parser_;
  dojio::RegisteredBuffer read_buf_;
  std::deque<std::string> pending_writes_;
  std::deque<PendingResponse> pending_responses_;
  /// Pipelined bytes already received from the socket while reading was paused.
  std::string deferred_input_;
  std::uint64_t pending_write_bytes_ = 0;
  std::uint64_t body_check_bytes_ = 0;
  std::uint64_t next_sequence_ = 0;
  std::string send_buf_;
  std::uint64_t send_offset_ = 0;
  bool send_in_flight_ = false;
  bool recv_in_flight_ = false;
  bool peer_eof_ = false;
  bool close_after_write_ = false;
  bool closed_ = false;
  bool pumping_ = false;
  bool in_handler_ = false;
  TimeoutReason timer_reason_ = TimeoutReason::None;
  dojio::OperationId timer_id_{dojio::k_invalid_operation_id};
  std::uint64_t timer_generation_ = 0;
  dojio::OperationId recv_op_id_{dojio::k_invalid_operation_id};
  dojio::OperationId send_op_id_{dojio::k_invalid_operation_id};
};

} // namespace detail

void HttpServer::Core::on_accept(const Ptr& self, dojio::Result<dojio::AcceptResult> r) {
  accept_op_id_ = dojio::k_invalid_operation_id;
  if (!r.has_value()) {
    if (!stopping_) {
      arm_accept(self); // transient accept error: keep accepting
    }
    return;
  }
  if (stopping_ || !pool_.has_value()) {
    // shutting down: close the freshly accepted descriptor
    reactor_.submit(dojio::close(r->fd), [](dojio::RingEngine&, dojio::Result<dojio::CloseResult>) {});
    return;
  }
  auto buf = pool_->borrow();
  if (!buf.has_value()) {
    // pool exhausted (too many concurrent connections): close immediately
    reactor_.submit(dojio::close(r->fd), [](dojio::RingEngine&, dojio::Result<dojio::CloseResult>) {});
  } else {
    auto conn = dojio::SharedValue<detail::ServerConnState>::make_with_allocator(std::pmr::new_delete_resource(), this,
                                                                                 r->fd, std::move(*buf));
    conns_.push_back(conn);
    conn->start(conn);
  }
  arm_accept(self); // one accept in flight at a time, connections handled concurrently
}

void HttpServer::Core::remove_conn(const dojio::SharedValue<detail::ServerConnState>& conn) {
  auto& v = conns_;
  const detail::ServerConnState* target = conn.get();
  const auto it =
      std::remove_if(v.begin(), v.end(), [target](const dojio::SharedValue<detail::ServerConnState>& candidate) {
        return candidate.get() == target;
      });
  v.erase(it, v.end());
}

void HttpServer::Core::shutdown() {
  stopping_ = true;
  // cancel the in-flight accept, then every connection's in-flight operations,
  // and drain the engine so no buffer borrowed from the pool is still held by a
  // pending operation when the pool is destroyed.
  if (accept_op_id_.value != 0) {
    reactor_.cancel(accept_op_id_);
    accept_op_id_ = dojio::k_invalid_operation_id;
  }
  for (auto& conn : conns_) {
    conn->shutdown(conn);
  }
  reactor_.process(dojio::RingEngine::ProcessMode::Batch);
  conns_.clear();
  if (listen_fd_) {
    ::close(listen_fd_.value()); // C API boundary
    listen_fd_ = dojio::FileDescriptor{-1};
  }
  if (accept_completion_) {
    auto cb = std::move(accept_completion_);
    (*cb)(reactor_, dojio::Result<void>{});
  }
}

HttpServer::Core::~Core() { shutdown(); }

// ---------------------------------------------------------------- ResponseSlot

ResponseSlot::~ResponseSlot() = default;
ResponseSlot::ResponseSlot(ResponseSlot&& other) noexcept = default;
ResponseSlot& ResponseSlot::operator=(ResponseSlot&& other) noexcept = default;
ResponseSlot::ResponseSlot(const ResponseSlot& other) noexcept = default;
ResponseSlot& ResponseSlot::operator=(const ResponseSlot& other) noexcept = default;
ResponseSlot::ResponseSlot(dojio::SharedValue<detail::ServerConnState> state, std::uint64_t sequence)
    : state_(std::move(state)), sequence_(sequence) {}

bool ResponseSlot::valid() const noexcept { return static_cast<bool>(state_); }

dojio::OperationId ResponseSlot::reply(Response response, dojio::BoxPtr<detail::ReplyCallback> callback) {
  if (!state_) {
    if (callback) {
      // no live connection to invoke the callback with; drop it (the callback
      // would need a ring reference this detached slot no longer has)
    }
    return dojio::k_invalid_operation_id;
  }
  auto self = state_;
  const bool accepted = self->complete(sequence_, std::move(response));
  if (callback) {
    (*callback)(self->server_->reactor_,
                accepted ? dojio::Result<void>{} : dojio::Result<void>{tl::unexpected(dojio::Cancelled{})});
  }
  self->flush_responses(self);
  return dojio::k_invalid_operation_id;
}

// ---------------------------------------------------------------- HttpServer

namespace {

/// Adapts the legacy synchronous handler (Request&, Response&) to the
/// operation handler signature.
struct SyncHandlerModel final : detail::RequestHandlerBase {
  SyncHandlerModel(RequestHandler handler, std::pmr::memory_resource* resource)
      : handler_(std::move(handler)), resource_(resource) {}

  void call(dojio::RingEngine&, ResponseSlot slot, const Request& request) override {
    Response response{resource_};
    response.version = request.version;
    try {
      handler_(request, response);
    } catch (const std::exception& e) {
      response = Response::make(Status::InternalServerError, fmt::format("internal server error: {}", e.what()), {},
                                resource_);
    } catch (...) {
      response = Response::make(Status::InternalServerError, "internal server error", {}, resource_);
    }
    slot.reply(std::move(response), dojio::BoxPtr<detail::ReplyCallback>{});
  }

  RequestHandler handler_;
  std::pmr::memory_resource* resource_;
};

/// Adapts the legacy deferred handler (Request&, RequestResponder) to the
/// operation handler signature.
struct AsyncHandlerModel final : detail::RequestHandlerBase {
  AsyncHandlerModel(AsyncRequestHandler handler, std::pmr::memory_resource* resource)
      : handler_(std::move(handler)), resource_(resource) {}

  void call(dojio::RingEngine&, ResponseSlot slot, const Request& request) override {
    try {
      handler_(request, [slot](Response&& response) mutable {
        slot.reply(std::move(response), dojio::BoxPtr<detail::ReplyCallback>{});
      });
    } catch (const std::exception& e) {
      slot.reply(Response::make(Status::InternalServerError, fmt::format("internal server error: {}", e.what()), {},
                                resource_),
                 dojio::BoxPtr<detail::ReplyCallback>{});
    } catch (...) {
      slot.reply(Response::make(Status::InternalServerError, "internal server error", {}, resource_),
                 dojio::BoxPtr<detail::ReplyCallback>{});
    }
  }

  AsyncRequestHandler handler_;
  std::pmr::memory_resource* resource_;
};

/// BoxPtr-allocated model of the legacy synchronous handler.
dojio::BoxPtr<detail::RequestHandlerBase> make_sync_handler(RequestHandler handler,
                                                            std::pmr::memory_resource* resource) {
  std::pmr::polymorphic_allocator<SyncHandlerModel> allocator{resource};
  return dojio::BoxPtr<SyncHandlerModel>::make_with_allocator(allocator, std::move(handler), resource);
}

/// BoxPtr-allocated model of the legacy deferred handler.
dojio::BoxPtr<detail::RequestHandlerBase> make_async_handler(AsyncRequestHandler handler,
                                                             std::pmr::memory_resource* resource) {
  std::pmr::polymorphic_allocator<AsyncHandlerModel> allocator{resource};
  return dojio::BoxPtr<AsyncHandlerModel>::make_with_allocator(allocator, std::move(handler), resource);
}

} // namespace

HttpServer::HttpServer(dojio::RingEngine& reactor, dojio::Ipv4Endpoint endpoint, ServerOptions options)
    : core_(dojio::SharedValue<Core>::make_with_allocator(std::pmr::new_delete_resource(), reactor, endpoint,
                                                          dojio::BoxPtr<detail::RequestHandlerBase>{},
                                                          std::move(options))) {
  owner_ = true;
}

HttpServer::HttpServer(dojio::RingEngine& reactor, dojio::Ipv4Endpoint endpoint, RequestHandler handler,
                       ServerOptions options)
    : core_(dojio::SharedValue<Core>::make_with_allocator(std::pmr::new_delete_resource(), reactor, endpoint,
                                                          make_sync_handler(std::move(handler), options.resource),
                                                          std::move(options))) {
  owner_ = true;
}

HttpServer::HttpServer(dojio::RingEngine& reactor, dojio::Ipv4Endpoint endpoint, AsyncRequestHandler handler,
                       ServerOptions options)
    : core_(dojio::SharedValue<Core>::make_with_allocator(std::pmr::new_delete_resource(), reactor, endpoint,
                                                          make_async_handler(std::move(handler), options.resource),
                                                          std::move(options))) {
  owner_ = true;
}

HttpServer::HttpServer(dojio::SharedValue<Core> core) : core_(std::move(core)) {}

HttpServer::~HttpServer() {
  if (owner_ && core_) {
    core_->shutdown();
  }
}

HttpServer::HttpServer(HttpServer&& other) noexcept = default;
HttpServer& HttpServer::operator=(HttpServer&& other) noexcept = default;

HttpServer HttpServer::share() const { return HttpServer{core_}; }

dojio::OperationId HttpServer::start_async(dojio::BoxPtr<detail::ServerCallback> callback) const {
  return core_->start_async(core_, std::move(callback));
}

dojio::OperationId HttpServer::accept(dojio::BoxPtr<detail::RequestHandlerBase> handler,
                                      dojio::BoxPtr<detail::ServerCallback> completion) const {
  return core_->accept(core_, std::move(handler), std::move(completion));
}

bool HttpServer::start() {
  auto ok = dojio::SharedValue<bool>::make_with_allocator(std::pmr::new_delete_resource(), false);
  core_->start_async(core_, kiwaii::detail::make_callback<dojio::Result<void>>(
                                std::pmr::new_delete_resource(),
                                [ok](dojio::RingEngine&, dojio::Result<void> r) { *ok = r.has_value(); }));
  core_->reactor_.process(dojio::RingEngine::ProcessMode::Batch);
  const bool success = *ok;
  if (success) {
    core_->arm_accept(core_);
  }
  return success;
}

std::uint16_t HttpServer::port() const { return core_->port_; }

void HttpServer::stop() const { core_->stop(); }

ListenOp prepare_listen(dojio::Ipv4Endpoint endpoint, ServerOptions options, std::pmr::memory_resource* resource) {
  return ListenOp{endpoint, std::move(options), resource};
}

ReplyOp prepare_reply(Response response, std::pmr::memory_resource* resource) {
  return ReplyOp{std::move(response), resource};
}

} // namespace kiwaii::http
