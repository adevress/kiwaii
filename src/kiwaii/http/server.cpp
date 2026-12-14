#include <kiwaii/http/server.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <bitset>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <exception>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <fmt/format.h>

#include <kiwaii/http/compression.hpp>
#include <kiwaii/http/parser.hpp>
#include <kiwaii/http/url.hpp>

#include "socket_internal.hpp"

namespace kiwaii::http {

namespace {

/// Appends "accept-encoding" to a Vary header (creating it when absent), without duplicating it.
void add_vary_accept_encoding(HeadersWriter& headers) {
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

/// Appends the decimal representation of value to out (hot path: no fmt, no
/// format-string parsing, no allocation).
void append_uint(std::string& out, std::uint64_t value) {
  char buf[20];
  const auto [end, ec] = std::to_chars(buf, buf + sizeof(buf), value);
  (void)ec;
  out.append(buf, static_cast<std::size_t>(end - buf));
}

/// Formats value into buf and returns the view (for a header value).
std::string_view format_uint(char* buf, std::size_t size, std::uint64_t value) {
  const auto [end, ec] = std::to_chars(buf, buf + size, value);
  (void)ec;
  return std::string_view{buf, static_cast<std::size_t>(end - buf)};
}

} // namespace

namespace detail {

/// Constructs a ResponseWriter / BodyStream from the server internals (friends).
struct ServerAccess {
  static ResponseWriter make(dojio::SharedValue<ServerConnState> state, std::uint64_t generation) {
    return ResponseWriter{std::move(state), generation};
  }
  static BodyStream make_body(dojio::SharedValue<ServerConnState> state, std::uint64_t generation) {
    return BodyStream{std::move(state), generation};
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
    if (options_.reuse_port()) {
      ::setsockopt(lfd, SOL_SOCKET, SO_REUSEPORT, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
    }
    detail::set_tcp_nodelay(lfd, options_.tcp_nodelay()); // inherited by accepted sockets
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
  void serialize_response(const Request& req, ServerResponse& res, std::string& out) {
    const bool head_only = req.method == Method::Head;
    const bool send_body = !head_only && !body_forbidden(res.status);
    // response compression, negotiated through Accept-Encoding (RFC 9110 section 12.5.3)
    if (options_.compression() && send_body && res.body.size() >= options_.compression_min_size &&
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
      res.headers.set("server", options_.server_name);
    }
    if (!content_length_forbidden(res.status)) {
      // for HEAD the Content-Length is the one a GET would have returned (RFC 9110 section 9.3.2)
      char len_buf[20];
      res.headers.set("content-length", format_uint(len_buf, sizeof(len_buf), res.body.size()));
    }
    if (!req.keep_alive()) {
      res.headers.set("connection", "close");
    } else if (req.version == Version::Http10) {
      res.headers.set("connection", "keep-alive");
    }
    append_head(req, res, out);
    if (send_body) {
      out += res.body;
    }
  }

  /// Serializes the head of a produced-body response (the body is written after
  /// it): chunked when there is no Content-Length, fixed-length otherwise. The
  /// framing headers are never emitted together (no CL+TE, RFC 9112 section 6.1).
  void serialize_response_head(const Request& req, ServerResponse& res, std::string& out, bool chunked) {
    if (!res.headers.contains("date")) {
      res.headers.set("date", http_date_now());
    }
    if (!res.headers.contains("server")) {
      res.headers.set("server", options_.server_name);
    }
    if (chunked) {
      res.headers.set("transfer-encoding", "chunked");
    }
    if (!req.keep_alive()) {
      res.headers.set("connection", "close");
    } else if (req.version == Version::Http10) {
      res.headers.set("connection", "keep-alive");
    }
    append_head(req, res, out, chunked);
  }

  /// Appends the status line and header fields of res to out (headers already
  /// set). emit_transfer_encoding selects chunked framing: when true the
  /// server's Transfer-Encoding is emitted and any Content-Length is dropped;
  /// when false any handler-supplied Transfer-Encoding is dropped instead.
  static void append_head(const Request& req, const ServerResponse& res, std::string& out,
                          bool emit_transfer_encoding = false) {
    out.clear();
    out += to_string(req.version);
    out += ' ';
    append_uint(out, value(res.status));
    out += ' ';
    out += reason_phrase(res.status);
    out += "\r\n";
    for (const auto& [name, header_value] : res.headers) {
      // never serialize an invalid field: a handler reflecting attacker data
      // into a header value could otherwise split the response
      if (!is_valid_header_name(name) || !is_valid_header_value(header_value)) {
        continue;
      }
      // never emit both framing headers: CL+TE is smuggling-prone
      if (header_name_equals(name, "transfer-encoding") && !emit_transfer_encoding) {
        continue;
      }
      if (header_name_equals(name, "content-length") && emit_transfer_encoding) {
        continue;
      }
      out += name;
      out += ": ";
      out += header_value;
      out += "\r\n";
    }
    out += "\r\n";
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

/// The single in-flight request of a connection: the parsed request, the
/// response being produced and, for a streamed body, its source descriptor.
/// One request is handled at a time, so responses are written in order by
/// construction (no response queue, no sequence matching).
struct PendingResponse {
  PendingResponse(Request req, std::pmr::memory_resource* resource) : request(std::move(req)), response(resource) {}

  /// How the response is (being) produced.
  enum class Kind : std::uint8_t { Awaiting, Reply, Produce };

  Request request;
  ServerResponse response;
  Kind kind = Kind::Awaiting;

  // produced-body state (Kind::Produce)
  dojio::BoxPtr<detail::BodyProducerBase> producer;
  /// True when a Content-Length header fixes the body size (else chunked).
  bool has_content_length = false;
  std::uint64_t body_remaining = 0;

  /// Handler completion, fired once the response is fully sent (or on failure).
  dojio::BoxPtr<detail::ReplyCallback> callback;
};

/// One body operation submitted against a BodyStream. Only one is in flight at a
/// time; a completion may submit the next one.
struct BodyOp {
  enum class Kind : std::uint8_t { None, Write, File };
  Kind kind = Kind::None;
  /// Kind::Write: borrowed buffer, valid until the completion callback fires.
  std::string_view data;
  /// Kind::File: the descriptor range being streamed.
  dojio::FileDescriptor source{-1};
  std::uint64_t offset = 0;
  std::uint64_t remaining = 0;
  dojio::OperationId read_id{dojio::k_invalid_operation_id};
  dojio::BoxPtr<detail::ReplyCallback> callback;
};

/// What the connection is currently writing to the socket. At most one send is
/// in flight, so a single send buffer and a single purpose replace the previous
/// outbound queue.
enum class SendKind : std::uint8_t { None, Control, Response, BodyHead, BodyWrite, BodyChunk, BodyEnd };

/// Per-connection state machine. At most one recv, one send and one request are
/// in flight: a pipelined request is only parsed once the previous response has
/// been provided, so responses are written in request order. Every reactor
/// callback captures a dojio::SharedValue to the connection by value.
struct ServerConnState {
  /// Shared owner of a connection, captured by every connection callback.
  using Ptr = dojio::SharedValue<ServerConnState>;

  ServerConnState(HttpServer::Core& server, dojio::FileDescriptor fd, dojio::RegisteredBuffer read_buf)
      : server_(server), fd_(fd),
        parser_(server.options_.max_header_size, server.options_.max_body_size, server.options_.resource),
        read_buf_(std::move(read_buf)), stream_chunk_(server.options_.resource) {}

  void start(const Ptr& self) { do_read(self); }

  // ---- timers -------------------------------------------------------------

  /// What the single per-connection timer currently enforces. Only one applies
  /// at a time: the connection is either idle (keep-alive), receiving a request
  /// head (header_read_timeout), receiving a body (body_read_timeout) or
  /// producing a response (keep-alive).
  enum class TimeoutReason : std::uint8_t { None, KeepAlive, Head, Body };

  [[nodiscard]] std::chrono::milliseconds timeout_for(TimeoutReason reason) const {
    switch (reason) {
    case TimeoutReason::KeepAlive:
      return server_.options_.keep_alive_timeout;
    case TimeoutReason::Head:
      return server_.options_.header_read_timeout;
    case TimeoutReason::Body:
      return server_.options_.body_read_timeout;
    case TimeoutReason::None:
    default:
      return std::chrono::milliseconds{0};
    }
  }

  /// Deadline the current phase needs, or None when it needs none.
  [[nodiscard]] TimeoutReason phase_timeout() const {
    if (current_) {
      // a request is in flight: the handler/response phase runs on the idle deadline
      return TimeoutReason::KeepAlive;
    }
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
    timer_id_ = server_.reactor_.submit(
        dojio::Timer{delay}, [self, generation, reason](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> r) {
          // a stale cancellation must not clear the id of a freshly armed timer
          if (self->timer_generation_ != generation) {
            return;
          }
          self->timer_id_ = dojio::k_invalid_operation_id;
          self->timer_reason_ = TimeoutReason::None;
          if (!r.has_value() || self->closed()) {
            return; // cancelled, or already closing
          }
          self->on_timeout(self, reason);
        });
  }

  /// Arms the deadline of the current phase. A timer already armed for that
  /// phase is kept as is: partial reads must not push the deadline back.
  void refresh_timer(const Ptr& self) {
    if (closed()) {
      cancel_timer();
      return;
    }
    const TimeoutReason wanted = phase_timeout();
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
      // idle (or the handler/response phase stalled) for the whole timeout
      set_close_after_write(true);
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
      const std::uint64_t window_ms = static_cast<std::uint64_t>(server_.options_.body_read_timeout.count());
      if (!progressed || delta * 1000 < server_.options_.min_body_read_rate * window_ms) {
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
      server_.reactor_.cancel(timer_id_);
      timer_id_ = dojio::k_invalid_operation_id;
    }
    timer_reason_ = TimeoutReason::None;
  }

  // ---- reading ------------------------------------------------------------

  /// True while the connection cannot parse the next request: a request is in
  /// flight (handler running or response being written) or a control write is
  /// still going out. Reading is paused then, so a slow client cannot make the
  /// server buffer pipelined bytes without bound.
  [[nodiscard]] bool busy() const noexcept { return current_.has_value() || send_kind_ != SendKind::None; }

  void do_read(const Ptr& self) {
    if (closed() || peer_eof() || recv_in_flight() || busy()) {
      return;
    }
    set_recv_in_flight(true);
    refresh_timer(self);
    recv_op_id_ = server_.reactor_.submit(
        dojio::recv(fd_, std::move(read_buf_)),
        [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<dojio::RegisteredBuffer>> r) {
          self->on_recv(self, std::move(r));
        });
  }

  void on_recv(const Ptr& self, dojio::Result<dojio::RecvResult<dojio::RegisteredBuffer>> r) {
    set_recv_in_flight(false);
    recv_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close(self); // the recv was cancelled for shutdown: close now that it completed
      return;
    }
    if (!r.has_value()) {
      shutdown(self);
      return;
    }
    if (r->size == 0) {
      set_peer_eof(true);
      set_close_after_write(true);
      maybe_shutdown(self);
      return;
    }
    read_buf_ = std::move(r->buffer);
    feed(self, buffer_view(read_buf_)); // the parser copies what it keeps
    read_buf_.clear();                  // reset the chunk for the next recv
    pump(self);
  }

  /// Parses deferred input or arms the next recv, unless the connection is busy
  /// (one request/send at a time) or closing.
  void pump(const Ptr& self) {
    if (pumping() || closed()) {
      return;
    }
    if (peer_eof() || close_after_write()) {
      maybe_shutdown(self); // the connection is closing: no more parsing, just close
      return;
    }
    if (busy()) {
      return;
    }
    set_pumping(true);
    if (!deferred_input_.empty()) {
      std::string data;
      data.swap(deferred_input_);
      feed(self, data);
    }
    set_pumping(false);
    if (closed()) {
      return;
    }
    if (peer_eof() || close_after_write()) {
      maybe_shutdown(self);
      return;
    }
    if (!deferred_input_.empty() || busy()) {
      return; // feed() paused again
    }
    do_read(self);
  }

  void feed(const Ptr& self, std::string_view data) {
    bool drive_body = false; // after a Head step, complete the body even with no more bytes (Content-Length: 0)
    while ((!data.empty() || drive_body) && !closed() && !close_after_write()) {
      drive_body = false;

      if (busy()) {
        // a request is in flight: keep the pipelined bytes for pump()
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
        if (server_.options_.body_limit) {
          const std::uint64_t route_limit =
              server_.options_.body_limit->call(to_string(parser_.request().method), parser_.request().target);
          const std::uint64_t global_limit = server_.options_.max_body_size;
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
          std::string cont;
          cont.reserve(32);
          cont += to_string(parser_.request().version);
          cont += " 100 Continue\r\n\r\n";
          send_control(self, std::move(cont));
          if (!data.empty()) {
            deferred_input_.assign(data); // a control write is in flight: keep the body bytes
          }
          return;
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
    if (!data.empty() && busy()) {
      deferred_input_.assign(data);
    }
  }

  // ---- response production (called by ResponseWriter) ---------------------

  /// Answers the current request with a full response. Rejects a stale or
  /// duplicate answer (the callback then fires with Cancelled).
  bool provide_reply(const Ptr& self, std::uint64_t generation, ServerResponse response,
                     dojio::BoxPtr<detail::ReplyCallback> callback) {
    if (generation != generation_ || !current_ || current_->kind != PendingResponse::Kind::Awaiting) {
      if (callback) {
        (*callback)(server_.reactor_, dojio::Result<void>{tl::unexpected(dojio::Cancelled{})});
      }
      return false;
    }
    current_->response = std::move(response);
    current_->kind = PendingResponse::Kind::Reply;
    current_->callback = std::move(callback);
    if (!in_handler()) {
      emit_current(self);
    }
    return true;
  }

  /// Answers the current request with a response whose body is streamed from
  /// source. Only valid for a GET response.
  /// Answers the current request with a response whose body is produced by
  /// producer after the head is sent. Rejects a stale or duplicate answer.
  bool provide_produce(const Ptr& self, std::uint64_t generation, ServerResponse response,
                       dojio::BoxPtr<detail::BodyProducerBase> producer,
                       dojio::BoxPtr<detail::ReplyCallback> callback) {
    if (generation != generation_ || !current_ || current_->kind != PendingResponse::Kind::Awaiting) {
      if (callback) {
        (*callback)(server_.reactor_, dojio::Result<void>{tl::unexpected(dojio::Cancelled{})});
      }
      return false;
    }
    current_->response = std::move(response);
    // the body is produced, never taken from the response: a handler that reused
    // a response object must not have its stale body appended after the head
    current_->response.body.clear();
    current_->kind = PendingResponse::Kind::Produce;
    current_->producer = std::move(producer);
    current_->callback = std::move(callback);
    // a Content-Length header fixes the body length; otherwise it is chunked
    if (const auto cl = current_->response.headers.get("content-length"); cl.has_value()) {
      std::uint64_t value = 0;
      const auto [end, ec] = std::from_chars(cl->data(), cl->data() + cl->size(), value);
      if (ec == std::errc{} && end == cl->data() + cl->size()) {
        current_->has_content_length = true;
        current_->body_remaining = value;
      }
    }
    if (!in_handler()) {
      emit_current(self);
    }
    return true;
  }

  /// Serializes the provided response (or produced head) and starts writing it.
  void emit_current(const Ptr& self) {
    if (!current_ || current_->kind == PendingResponse::Kind::Awaiting || send_kind_ != SendKind::None) {
      return;
    }
    send_buf_.clear();
    if (current_->kind == PendingResponse::Kind::Reply) {
      server_.serialize_response(current_->request, current_->response, send_buf_);
      start_send(self, send_buf_, SendKind::Response);
      return;
    }
    // Produce: a HEAD / bodyless response sends the head only (the producer is
    // ignored); otherwise the head is chunked (no Content-Length) or fixed.
    if (current_->request.method == Method::Head || body_forbidden(current_->response.status)) {
      server_.serialize_response_head(current_->request, current_->response, send_buf_, false);
      start_send(self, send_buf_, SendKind::Response);
      return;
    }
    server_.serialize_response_head(current_->request, current_->response, send_buf_, !current_->has_content_length);
    start_send(self, send_buf_, SendKind::BodyHead);
  }

  // ---- writing ------------------------------------------------------------

  void start_send(const Ptr& self, std::string_view view, SendKind kind) {
    send_kind_ = kind;
    send_view_ = view;
    send_offset_ = 0;
    set_send_in_flight(true);
    submit_send(self);
  }

  void submit_send(const Ptr& self) {
    // a write in flight suspends the connection deadline: a large response to a
    // slow-but-steady reader must not be cut off mid-body. One request is in
    // flight at a time, so the outbound buffer is bounded by the response.
    cancel_timer();
    // zero-copy view of the remaining bytes; send_view_ points into send_buf_,
    // stream_chunk_ or a borrowed body buffer, all of which outlive the op
    const std::string_view view{send_view_.data() + static_cast<std::uint64_t>(send_offset_),
                                send_view_.size() - static_cast<std::uint64_t>(send_offset_)};
    send_op_id_ = server_.reactor_.submit(
        dojio::send(fd_, view), [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::string_view>> r) {
          self->on_send(self, std::move(r));
        });
  }

  void on_send(const Ptr& self, dojio::Result<dojio::SendResult<std::string_view>> r) {
    set_send_in_flight(false);
    send_op_id_ = dojio::k_invalid_operation_id;
    if (closed()) {
      maybe_do_close(self); // the send was cancelled for shutdown: close now that it completed
      return;
    }
    if (!r.has_value() || r->size == 0) {
      shutdown(self);
      return;
    }
    send_offset_ += r->size;
    if (send_offset_ < static_cast<std::uint64_t>(send_view_.size())) {
      set_send_in_flight(true);
      submit_send(self); // partial write: send the rest
      return;
    }
    const SendKind kind = send_kind_;
    send_kind_ = SendKind::None;
    send_view_ = {};
    send_offset_ = 0;
    switch (kind) {
    case SendKind::Control:
      pump(self);
      return;
    case SendKind::Response:
      finish_current(self);
      return;
    case SendKind::BodyHead:
      invoke_producer(self);
      return;
    case SendKind::BodyWrite:
      complete_body_op(self);
      return;
    case SendKind::BodyChunk:
      on_body_chunk_sent(self);
      return;
    case SendKind::BodyEnd:
      finish_current(self);
      return;
    case SendKind::None:
    default:
      pump(self);
      return;
    }
  }

  /// Completes the current response: fires its completion, then resumes.
  void finish_current(const Ptr& self) {
    bool keep_alive = true;
    dojio::BoxPtr<detail::ReplyCallback> callback;
    if (current_) {
      keep_alive = current_->request.keep_alive();
      callback = std::move(current_->callback);
      current_.reset();
    }
    if (!keep_alive) {
      set_close_after_write(true);
    }
    if (callback) {
      (*callback)(server_.reactor_, dojio::Result<void>{});
    }
    if (close_after_write() || peer_eof()) {
      maybe_shutdown(self);
      return;
    }
    pump(self);
  }

  // ---- produced body ------------------------------------------------------

  /// Invokes the response body producer once, after the head has been sent.
  void invoke_producer(const Ptr& self) {
    if (!current_ || current_->kind != PendingResponse::Kind::Produce) {
      return;
    }
    set_in_producer(true);
    if (current_->producer) {
      current_->producer->call(server_.reactor_, ServerAccess::make_body(self, generation_));
    }
    set_in_producer(false);
    run_body_op(self);
  }

  /// Registers a body operation. Only one may be outstanding: the next one is
  /// submitted from the previous completion callback.
  void submit_body_op(const Ptr& self, std::uint64_t generation, BodyOp op,
                      dojio::BoxPtr<detail::ReplyCallback> callback) {
    if (generation != generation_ || !current_ || current_->kind != PendingResponse::Kind::Produce) {
      if (callback) {
        (*callback)(server_.reactor_, dojio::Result<void>{tl::unexpected(dojio::Cancelled{})});
      }
      return;
    }
    if (active_body_op_.kind != BodyOp::Kind::None || pending_body_op_.kind != BodyOp::Kind::None) {
      if (callback) {
        (*callback)(server_.reactor_, dojio::Result<void>{tl::unexpected(dojio::Cancelled{})});
      }
      return;
    }
    pending_body_op_ = std::move(op);
    pending_body_op_.callback = std::move(callback);
    if (!in_producer() && !in_completion()) {
      run_body_op(self);
    }
  }

  /// Runs the pending body operation, or finalizes the body when none is left.
  void run_body_op(const Ptr& self) {
    if (active_body_op_.kind != BodyOp::Kind::None) {
      return;
    }
    if (pending_body_op_.kind == BodyOp::Kind::None) {
      finalize_body(self);
      return;
    }
    active_body_op_ = std::move(pending_body_op_);
    pending_body_op_ = {};
    switch (active_body_op_.kind) {
    case BodyOp::Kind::Write:
      send_body_write(self);
      return;
    case BodyOp::Kind::File:
      read_body_file(self);
      return;
    case BodyOp::Kind::None:
    default:
      finalize_body(self);
      return;
    }
  }

  /// Writes one borrowed buffer (raw when fixed-length, framed when chunked).
  void send_body_write(const Ptr& self) {
    const std::string_view data = active_body_op_.data;
    if (data.empty()) {
      complete_body_op(self);
      return;
    }
    if (current_->has_content_length) {
      if (static_cast<std::uint64_t>(data.size()) > current_->body_remaining) {
        body_fail(self, dojio::ErrorCode{dojio::IoError{-EIO}}); // overrun
        return;
      }
      current_->body_remaining -= static_cast<std::uint64_t>(data.size());
      start_send(self, data, SendKind::BodyWrite); // zero-copy: the caller keeps it alive
    } else {
      frame_chunk(data);
      start_send(self, send_buf_, SendKind::BodyWrite);
    }
  }

  /// Reads the next chunk of a file body operation.
  void read_body_file(const Ptr& self) {
    if (active_body_op_.remaining == 0) {
      complete_body_op(self);
      return;
    }
    const std::uint64_t configured = server_.options_.stream_chunk_size;
    const std::uint64_t effective = configured != 0 ? configured : 256 * 1024;
    std::uint64_t chunk_size = active_body_op_.remaining;
    if (chunk_size > effective) {
      chunk_size = effective;
    }
    // one persistent buffer per connection, reused for every chunk
    if (static_cast<std::uint64_t>(stream_chunk_.size()) < effective) {
      stream_chunk_.resize(static_cast<std::uint64_t>(effective));
    }
    const dojio::FileDescriptor source = active_body_op_.source;
    const std::uint64_t offset = active_body_op_.offset;
    refresh_timer(self);
    try {
      const std::span<std::byte> view{stream_chunk_.data(), static_cast<std::uint64_t>(chunk_size)};
      active_body_op_.read_id = server_.reactor_.submit(
          dojio::pread(source, offset, view),
          [self](dojio::RingEngine&, dojio::Result<dojio::PreadResult<std::span<std::byte>>> r) {
            self->on_body_file_read(self, std::move(r));
          });
    } catch (...) {
      // an allocation failure must not escape into the engine's process loop
      body_fail(self, dojio::ErrorCode{dojio::IoError{-ENOMEM}});
    }
  }

  void on_body_file_read(const Ptr& self, dojio::Result<dojio::PreadResult<std::span<std::byte>>> r) {
    if (closed() || active_body_op_.kind != BodyOp::Kind::File) {
      return; // the connection was shut down while the read was in flight
    }
    active_body_op_.read_id = dojio::k_invalid_operation_id;
    if (!r.has_value() || r->size == 0) {
      body_fail(self, r.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : r.error());
      return;
    }
    if (current_->has_content_length) {
      if (r->size > current_->body_remaining) {
        body_fail(self, dojio::ErrorCode{dojio::IoError{-EIO}}); // overrun
        return;
      }
      current_->body_remaining -= r->size;
    }
    active_body_op_.offset += r->size;
    active_body_op_.remaining -= r->size;
    const std::string_view chunk{reinterpret_cast<const char*>(stream_chunk_.data()), r->size};
    if (current_->has_content_length) {
      start_send(self, chunk, SendKind::BodyChunk); // zero-copy
    } else {
      frame_chunk(chunk);
      start_send(self, send_buf_, SendKind::BodyChunk);
    }
  }

  void on_body_chunk_sent(const Ptr& self) {
    if (active_body_op_.kind == BodyOp::Kind::File && active_body_op_.remaining > 0) {
      read_body_file(self);
      return;
    }
    complete_body_op(self);
  }

  /// Completes one body operation and runs the next (or finalizes the body).
  void complete_body_op(const Ptr& self) {
    auto callback = std::move(active_body_op_.callback);
    active_body_op_ = {};
    set_in_completion(true);
    if (callback) {
      (*callback)(server_.reactor_, dojio::Result<void>{});
    }
    set_in_completion(false);
    run_body_op(self);
  }

  /// Finalizes the body: verifies a fixed length, or writes the chunked
  /// terminator; then completes the response.
  void finalize_body(const Ptr& self) {
    if (!current_ || current_->kind != PendingResponse::Kind::Produce) {
      return;
    }
    if (current_->has_content_length) {
      if (current_->body_remaining != 0) {
        body_fail(self, dojio::ErrorCode{dojio::IoError{-EIO}}); // underrun
        return;
      }
      finish_current(self);
      return;
    }
    send_buf_ = "0\r\n\r\n";
    start_send(self, send_buf_, SendKind::BodyEnd);
  }

  /// Abandons a body that cannot be completed: closes the connection and fires
  /// the outstanding completions with the error.
  void body_fail(const Ptr& self, dojio::ErrorCode error) {
    set_close_after_write(true);
    auto active_callback = std::move(active_body_op_.callback);
    active_body_op_ = {};
    auto pending_callback = std::move(pending_body_op_.callback);
    pending_body_op_ = {};
    dojio::BoxPtr<detail::ReplyCallback> callback;
    if (current_) {
      callback = std::move(current_->callback);
      current_.reset();
    }
    if (active_callback) {
      (*active_callback)(server_.reactor_, dojio::Result<void>{tl::unexpected(error)});
    }
    if (pending_callback) {
      (*pending_callback)(server_.reactor_, dojio::Result<void>{tl::unexpected(error)});
    }
    if (callback) {
      (*callback)(server_.reactor_, dojio::Result<void>{tl::unexpected(error)});
    }
    maybe_shutdown(self);
  }

  /// Frames data as one HTTP chunk into send_buf_.
  void frame_chunk(std::string_view data) {
    char header[20];
    const auto [end, ec] = std::to_chars(header, header + sizeof(header), data.size(), 16);
    (void)ec;
    send_buf_.clear();
    send_buf_.append(header, static_cast<std::uint64_t>(end - header));
    send_buf_ += "\r\n";
    send_buf_.append(data.data(), data.size());
    send_buf_ += "\r\n";
  }

  // ---- request handling ---------------------------------------------------

  void handle_request(const Ptr& self, Request req) {
    // Request decompression is opt-in (Content-Encoding, RFC 9110 section 8.4):
    // inflating on the engine thread is a denial of service vector, and a server
    // that does not need encoded requests must not decode them at all.
    if (server_.options_.decompress_requests()) {
      if (const auto ce = req.header("content-encoding"); ce.has_value() && !ce->empty()) {
        const auto enc = parse_encoding(*ce);
        if (!enc.has_value()) {
          send_error(self, ParseError::UnsupportedContentEncoding); // 415
          return;
        }
        if (*enc != Encoding::Identity) {
          const std::uint64_t cap = server_.options_.max_decompressed_request_body_size;
          auto dec = decompress(*enc, req.body, cap);
          if (!dec.has_value()) {
            send_error(self, ParseError::BadRequestLine); // 400: corrupt or oversized decoded body
            return;
          }
          req.body = std::move(*dec);
          // the request header section is an immutable reader: rebuild it so the
          // handler sees the decoded entity (no Content-Encoding, new length)
          HeadersWriter rewritten{server_.options_.resource};
          for (const auto& [name, header_value] : req.headers) {
            if (!header_name_equals(name, "content-encoding")) {
              rewritten.append(name, header_value);
            }
          }
          char len_buf[20];
          rewritten.set("content-length", format_uint(len_buf, sizeof(len_buf), req.body.size()));
          auto rewritten_blob = rewritten.finalize();
          if (rewritten_blob.has_value()) {
            auto rewritten_reader = HeadersReader::create(std::move(*rewritten_blob));
            if (rewritten_reader.has_value()) {
              req.headers = std::move(*rewritten_reader);
            }
          }
        }
      }
    }
    generation_ += 1;
    const std::uint64_t generation = generation_;
    current_.emplace(std::move(req), server_.options_.resource);
    // the handler answers now or later through its writer; until it does, the
    // next pipelined request is not parsed (one request in flight)
    set_in_handler(true);
    try {
      if (server_.handler_) {
        server_.handler_->call(server_.reactor_, ServerAccess::make(self, generation), current_->request);
      } else {
        static_cast<void>(
            provide_reply(self, generation,
                          ServerResponse::make(Status::ServiceUnavailable, "no handler", {}, server_.options_.resource),
                          dojio::BoxPtr<detail::ReplyCallback>{}));
      }
    } catch (const std::exception& e) {
      static_cast<void>(provide_reply(self, generation,
                                      ServerResponse::make(Status::InternalServerError,
                                                           fmt::format("internal server error: {}", e.what()), {},
                                                           server_.options_.resource),
                                      dojio::BoxPtr<detail::ReplyCallback>{}));
    } catch (...) {
      static_cast<void>(provide_reply(
          self, generation,
          ServerResponse::make(Status::InternalServerError, "internal server error", {}, server_.options_.resource),
          dojio::BoxPtr<detail::ReplyCallback>{}));
    }
    set_in_handler(false);
    refresh_timer(self); // the request phase is over: move to the response deadline
    emit_current(self);
  }

  // ---- control writes -----------------------------------------------------

  void send_error(const Ptr& self, ParseError error) {
    set_close_after_write(true);
    const Status status = status_for_error(error);
    const std::string reason{reason_phrase(status)};
    const std::string text{text_for_error(error)};
    const std::string body = fmt::format(
        "<html><head><title>{0} {1}</title></head><body><h1>{1}</h1><p>{2}</p><hr><address>{3}</address></body></html>",
        value(status), reason, text, server_.options_.server_name);
    send_buf_ = fmt::format(
        "HTTP/1.1 {} {}\r\nserver: {}\r\ndate: {}\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: "
        "{}\r\nconnection: close\r\n\r\n{}",
        value(status), reason, server_.options_.server_name, http_date_now(), body.size(), body);
    start_send(self, send_buf_, SendKind::Control);
  }

  void send_control(const Ptr& self, std::string bytes) {
    send_buf_ = std::move(bytes);
    start_send(self, send_buf_, SendKind::Control);
  }

  // ---- shutdown -----------------------------------------------------------

  /// Abandons the in-flight request: cancels a streamed read and fires the
  /// handler completion with Cancelled so a producer can release its source fd.
  void discard_current() {
    const dojio::OperationId read_id = active_body_op_.read_id;
    active_body_op_.read_id = dojio::k_invalid_operation_id;
    auto active_callback = std::move(active_body_op_.callback);
    active_body_op_ = {};
    auto pending_callback = std::move(pending_body_op_.callback);
    pending_body_op_ = {};
    dojio::BoxPtr<detail::ReplyCallback> callback;
    if (current_) {
      callback = std::move(current_->callback);
      current_.reset();
    }
    if (read_id.value != 0) {
      server_.reactor_.cancel(read_id); // a synchronous completion finds no active op and returns
    }
    if (active_callback) {
      (*active_callback)(server_.reactor_, dojio::Result<void>{tl::unexpected(dojio::Cancelled{})});
    }
    if (pending_callback) {
      (*pending_callback)(server_.reactor_, dojio::Result<void>{tl::unexpected(dojio::Cancelled{})});
    }
    if (callback) {
      (*callback)(server_.reactor_, dojio::Result<void>{tl::unexpected(dojio::Cancelled{})});
    }
  }

  void maybe_shutdown(const Ptr& self) {
    if (!send_in_flight() && !recv_in_flight()) {
      shutdown(self);
    }
  }

  /// Marks the connection closed and closes the fd once no I/O is in flight.
  ///
  /// A pending io_uring operation holds a reference on the file, so closing
  /// the fd does not cancel it: in-flight ops are cancelled explicitly first
  /// (their cancellation completions then trigger do_close()).
  void shutdown(const Ptr& self) {
    if (closed()) {
      return;
    }
    set_closed(true);
    cancel_timer();
    discard_current();
    deferred_input_.clear();
    if (recv_op_id_.value != 0) {
      server_.reactor_.cancel(recv_op_id_);
      recv_op_id_ = dojio::k_invalid_operation_id;
    }
    if (send_op_id_.value != 0) {
      server_.reactor_.cancel(send_op_id_);
      send_op_id_ = dojio::k_invalid_operation_id;
    }
    maybe_do_close(self);
  }

  void maybe_do_close(const Ptr& self) {
    if (!recv_in_flight() && !send_in_flight()) {
      do_close(self);
    }
  }

  void do_close(const Ptr& self) {
    if (fd_) {
      server_.reactor_.submit(dojio::close(fd_), [self](dojio::RingEngine&, dojio::Result<dojio::CloseResult>) {
        self->server_.remove_conn(self);
      });
      fd_ = dojio::FileDescriptor{-1}; // closed by the operation
    }
  }

  HttpServer::Core& server_;
  dojio::FileDescriptor fd_;
  RequestParser parser_;
  dojio::RegisteredBuffer read_buf_;
  /// The one in-flight request (parsed request + response being produced).
  std::optional<PendingResponse> current_;
  /// Identity of current_ (a stale ResponseWriter must not answer a later request).
  std::uint64_t generation_ = 0;
  /// Pipelined bytes already received while the connection was busy.
  std::string deferred_input_;
  std::uint64_t body_check_bytes_ = 0;
  /// The serialized response/control bytes currently being written.
  std::string send_buf_;
  std::string_view send_view_{};
  std::uint64_t send_offset_ = 0;
  SendKind send_kind_ = SendKind::None;
  /// One persistent buffer, reused for every streamed chunk (no per-chunk alloc).
  std::pmr::vector<std::byte> stream_chunk_;
  /// The body operation being run and the next one submitted by a completion.
  BodyOp active_body_op_;
  BodyOp pending_body_op_;

  /// Flag bit positions packed in a std::bitset (no multiple bool members).
  static constexpr std::size_t k_send_in_flight = 0;
  static constexpr std::size_t k_recv_in_flight = 1;
  static constexpr std::size_t k_peer_eof = 2;
  static constexpr std::size_t k_close_after_write = 3;
  static constexpr std::size_t k_closed = 4;
  static constexpr std::size_t k_pumping = 5;
  static constexpr std::size_t k_in_handler = 6;
  static constexpr std::size_t k_in_producer = 7;
  static constexpr std::size_t k_in_completion = 8;
  using Flags = std::bitset<9>;
  Flags flags_{};

  [[nodiscard]] bool send_in_flight() const noexcept { return flags_.test(k_send_in_flight); }
  void set_send_in_flight(bool value) noexcept { flags_.set(k_send_in_flight, value); }
  [[nodiscard]] bool recv_in_flight() const noexcept { return flags_.test(k_recv_in_flight); }
  void set_recv_in_flight(bool value) noexcept { flags_.set(k_recv_in_flight, value); }
  [[nodiscard]] bool peer_eof() const noexcept { return flags_.test(k_peer_eof); }
  void set_peer_eof(bool value) noexcept { flags_.set(k_peer_eof, value); }
  [[nodiscard]] bool close_after_write() const noexcept { return flags_.test(k_close_after_write); }
  void set_close_after_write(bool value) noexcept { flags_.set(k_close_after_write, value); }
  [[nodiscard]] bool closed() const noexcept { return flags_.test(k_closed); }
  void set_closed(bool value) noexcept { flags_.set(k_closed, value); }
  [[nodiscard]] bool pumping() const noexcept { return flags_.test(k_pumping); }
  void set_pumping(bool value) noexcept { flags_.set(k_pumping, value); }
  [[nodiscard]] bool in_handler() const noexcept { return flags_.test(k_in_handler); }
  void set_in_handler(bool value) noexcept { flags_.set(k_in_handler, value); }
  [[nodiscard]] bool in_producer() const noexcept { return flags_.test(k_in_producer); }
  void set_in_producer(bool value) noexcept { flags_.set(k_in_producer, value); }
  [[nodiscard]] bool in_completion() const noexcept { return flags_.test(k_in_completion); }
  void set_in_completion(bool value) noexcept { flags_.set(k_in_completion, value); }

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
  detail::set_tcp_nodelay(r->fd.value(), options_.tcp_nodelay()); // explicit, not only inherited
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
    auto conn = dojio::SharedValue<detail::ServerConnState>::make_with_allocator(std::pmr::new_delete_resource(), *this,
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

// ---------------------------------------------------------------- ResponseWriter

ResponseWriter::~ResponseWriter() = default;
ResponseWriter::ResponseWriter(ResponseWriter&& other) noexcept = default;
ResponseWriter& ResponseWriter::operator=(ResponseWriter&& other) noexcept = default;
ResponseWriter::ResponseWriter(const ResponseWriter& other) noexcept = default;
ResponseWriter& ResponseWriter::operator=(const ResponseWriter& other) noexcept = default;
ResponseWriter::ResponseWriter(dojio::SharedValue<detail::ServerConnState> state, std::uint64_t generation)
    : state_(std::move(state)), generation_(generation) {}

bool ResponseWriter::valid() const noexcept { return static_cast<bool>(state_); }

void ResponseWriter::send(ServerResponse response, dojio::BoxPtr<detail::ReplyCallback> callback) {
  if (!state_) {
    return; // detached writer: nothing to answer (the callback cannot be fired without a ring)
  }
  auto self = state_;
  static_cast<void>(self->provide_reply(self, generation_, std::move(response), std::move(callback)));
}

void ResponseWriter::send(ServerResponse response, dojio::BoxPtr<detail::BodyProducerBase> producer,
                          dojio::BoxPtr<detail::ReplyCallback> callback) {
  if (!state_) {
    return;
  }
  auto self = state_;
  static_cast<void>(
      self->provide_produce(self, generation_, std::move(response), std::move(producer), std::move(callback)));
}

// ---------------------------------------------------------------- BodyStream

BodyStream::~BodyStream() = default;
BodyStream::BodyStream(BodyStream&& other) noexcept = default;
BodyStream& BodyStream::operator=(BodyStream&& other) noexcept = default;
BodyStream::BodyStream(const BodyStream& other) noexcept = default;
BodyStream& BodyStream::operator=(const BodyStream& other) noexcept = default;
BodyStream::BodyStream(dojio::SharedValue<detail::ServerConnState> state, std::uint64_t generation)
    : state_(std::move(state)), generation_(generation) {}

bool BodyStream::valid() const noexcept { return static_cast<bool>(state_); }

void BodyStream::write(std::string_view data, dojio::BoxPtr<detail::ReplyCallback> callback) {
  if (!state_) {
    return;
  }
  auto self = state_;
  detail::BodyOp op;
  op.kind = detail::BodyOp::Kind::Write;
  op.data = data;
  self->submit_body_op(self, generation_, std::move(op), std::move(callback));
}

void BodyStream::file(dojio::FileDescriptor source, std::uint64_t size, std::uint64_t source_offset,
                      dojio::BoxPtr<detail::ReplyCallback> callback) {
  if (!state_) {
    return;
  }
  auto self = state_;
  detail::BodyOp op;
  op.kind = detail::BodyOp::Kind::File;
  op.source = source;
  op.offset = source_offset;
  op.remaining = size;
  self->submit_body_op(self, generation_, std::move(op), std::move(callback));
}

// ---------------------------------------------------------------- HttpServer

HttpServer::HttpServer(dojio::RingEngine& reactor, dojio::Ipv4Endpoint endpoint, ServerOptions options)
    : core_(dojio::SharedValue<Core>::make_with_allocator(std::pmr::new_delete_resource(), reactor, endpoint,
                                                          dojio::BoxPtr<detail::RequestHandlerBase>{},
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
  return *ok;
}

std::uint16_t HttpServer::port() const { return core_->port_; }

void HttpServer::stop() const { core_->stop(); }

ListenOp prepare_listen(dojio::Ipv4Endpoint endpoint, ServerOptions options, std::pmr::memory_resource* resource) {
  return ListenOp{endpoint, std::move(options), resource};
}

ResponseOp prepare_response(ServerResponse response, std::pmr::memory_resource* resource) {
  return ResponseOp{std::move(response), dojio::BoxPtr<detail::BodyProducerBase>{}, resource};
}

BodyWriteOp prepare_body_write(std::string_view data, std::pmr::memory_resource* resource) {
  return BodyWriteOp{data, resource};
}

BodyFileOp prepare_body_file(dojio::FileDescriptor source, std::uint64_t size, std::uint64_t source_offset,
                             std::pmr::memory_resource* resource) {
  return BodyFileOp{source, size, source_offset, resource};
}

} // namespace kiwaii::http
