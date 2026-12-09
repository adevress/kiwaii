#pragma once

/// Asynchronous HTTP/1.1 server built entirely on dojio (io_uring): one
/// dojio::RingEngine drives the listening socket and every accepted connection
/// with non-blocking operations only.
///
/// The server speaks HTTP/1.1 faithfully (RFC 9112 / RFC 9110): keep-alive,
/// pipelined requests answered in order, Content-Length and chunked bodies,
/// Expect: 100-continue, request Content-Encoding (gzip/deflate) decoding,
/// response compression negotiation, multipart bodies, and strict rejection of
/// smuggling-prone messages (Transfer-Encoding + Content-Length, obs-fold,
/// conflicting Content-Length, missing Host).
///
/// Every connection parses its requests out of a dojio::RegisteredBuffer
/// borrowed from a dojio::RegisteredMemoryPool owned by the server: the whole
/// request head is read into one pre-registered, cache-line aligned chunk, so
/// the I/O path performs no per-request allocation for request parsing.
///
/// The primary API follows the dojio operation model:
///  - prepare_listen() / prepare_accept() / prepare_reply() build value
///    operations;
///  - submit(engine, operation, callback) drives them; the callback is invoked
///    as callback(dojio::RingEngine&, dojio::Result<...>).
/// A request handler receives a ResponseSlot identifying the request to answer;
/// submit(engine, slot, prepare_reply(response), callback) sends the reply.
///
/// NOT THREAD SAFE (the engine is not): one HttpServer per engine thread.

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory_resource>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <tl/expected.hpp>

#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/memory_pool.hpp>
#include <dojio/operation_id.hpp>
#include <dojio/result.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/detail/callback.hpp>
#include <kiwaii/http/message.hpp>

namespace kiwaii::http {

/// Tunables of an HttpServer.
struct ServerOptions {
  /// Maximum accepted size of one request head (request-line + header fields
  /// + terminating empty line), per request. Default 64 KiB. Over the limit
  /// the server answers 431 and closes the connection.
  std::uint64_t max_header_size = 64 * 1024;
  /// Maximum accepted decoded body size in bytes (0 = unlimited). Over the
  /// limit the server answers 413 and closes the connection. Default 16 MiB:
  /// an unbounded default would let one connection buffer an arbitrary body.
  std::uint64_t max_body_size = 16 * 1024 * 1024;
  /// Per-request body limit chosen from the request-line, called on the engine
  /// thread as soon as a request head is parsed, before any body byte is
  /// buffered. It returns the maximum body size for that request (0 = no
  /// route-specific limit, i.e. max_body_size applies). The limit is bounded by
  /// max_body_size: the parser rejects a message over either limit.
  std::function<std::uint64_t(std::string_view method, std::string_view target)> body_limit;
  /// Decode request bodies carrying Content-Encoding: gzip/deflate/x-gzip.
  /// Off by default: inflating a request body on the engine thread is a denial
  /// of service vector (decompression bombs, event-loop stalls), so only a
  /// server that really needs it should opt in.
  bool decompress_requests = false;
  /// Maximum accepted size of a decoded (decompressed) request body in bytes
  /// (0 = unlimited). Also applies to a body decoded with decompress_requests:
  /// a bomb is rejected with 400 before it can be buffered. Ignored when
  /// decompress_requests is false.
  std::uint64_t max_decompressed_request_body_size = 1 * 1024 * 1024;
  /// listen(2) backlog.
  std::int32_t backlog = 128;
  /// Size of the per-connection read buffer, i.e. the size of every chunk of
  /// the registered memory pool. Default 16 KiB.
  std::uint32_t read_buffer_size = 16 * 1024;
  /// Number of chunks of the registered memory pool, i.e. the maximum number
  /// of connections served concurrently. Default 1024 (16 MiB of registered
  /// memory with the default read_buffer_size).
  std::uint32_t max_connections = 1024;
  /// Negotiate gzip/deflate compression of responses via Accept-Encoding.
  bool compression = true;
  /// Bodies smaller than this are sent uncompressed even when accepted.
  std::uint64_t compression_min_size = 1024;
  /// zlib compression level (1-9).
  std::int32_t compression_level = 6;
  /// Idle keep-alive timeout; 0 disables it.
  std::chrono::milliseconds keep_alive_timeout{75000};
  /// Total time a client is given to deliver one request head (request-line +
  /// header section). The deadline is armed when the first byte of the head
  /// arrives and is never extended by partial reads, so a slow-trickle client
  /// cannot hold a connection slot. 0 disables it.
  std::chrono::milliseconds header_read_timeout{10000};
  /// Window over which a body being received must make progress (see
  /// min_body_read_rate). A body that does not advance inside the window is
  /// dropped. 0 disables both the window and the rate check.
  std::chrono::milliseconds body_read_timeout{20000};
  /// Minimum body read rate in bytes per second, enforced over each
  /// body_read_timeout window; 0 disables the rate check.
  std::uint64_t min_body_read_rate = 4096;
  /// Maximum number of requests of one connection whose response is still
  /// being built (pipelining) before reading pauses. Default 8 (0 = unbounded).
  std::uint64_t max_pending_requests = 8;
  /// High-water mark of the outbound queue of one connection, in bytes: over
  /// it reading pauses until the writes drain (a slow reader cannot grow the
  /// write queue without bound). Default 4 MiB (0 = unbounded).
  std::uint64_t max_pending_write_bytes = 4 * 1024 * 1024;
  /// Value of the automatic Server response header. Empty selects the library
  /// default, "Kiwaii-server/MAJOR.MINOR.PATCH".
  std::string server_name;
  /// Set SO_REUSEPORT on the listening socket (multi-engine, share-nothing setups).
  bool reuse_port = false;
  /// Memory resource backing the parsed request fields and the response handed
  /// to the handler (headers, body). Defaults to the process default resource.
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
};

namespace detail {

/// Internal server-connection state machine (defined in server.cpp).
struct ServerConnState;
/// Internal factory of ResponseSlot (defined in server.cpp).
struct ServerAccess;

/// Type-erased completion of a server lifecycle step (bind/listen/accept).
using ServerCallback = kiwaii::detail::Callback<dojio::Result<void>>;
/// Type-erased completion of a reply.
using ReplyCallback = kiwaii::detail::Callback<dojio::Result<void>>;

} // namespace detail

/// Identifies one request awaiting its response on a server connection.
///
/// The handler receives a ResponseSlot by value and answers it with
/// submit(engine, slot, prepare_reply(response), callback). A handler that
/// completes a request later moves the slot into its continuation. The slot
/// keeps the connection alive (a dojio::SharedValue reference) and replies in
/// request order even when completions happen out of order.
class ResponseSlot {
public:
  ResponseSlot() = default;
  ~ResponseSlot();

  ResponseSlot(ResponseSlot&& other) noexcept;
  ResponseSlot& operator=(ResponseSlot&& other) noexcept;
  ResponseSlot(const ResponseSlot& other) noexcept;
  ResponseSlot& operator=(const ResponseSlot& other) noexcept;

  /// True when the slot identifies a live pending request.
  [[nodiscard]] bool valid() const noexcept;

  /// Sends response for the request this slot identifies. Returns the dojio
  /// operation id of the underlying send when one was started.
  dojio::OperationId reply(Response response, dojio::BoxPtr<detail::ReplyCallback> callback);

private:
  friend struct detail::ServerAccess;
  ResponseSlot(dojio::SharedValue<detail::ServerConnState> state, std::uint64_t sequence);

  dojio::SharedValue<detail::ServerConnState> state_;
  std::uint64_t sequence_ = 0;
};

namespace detail {

/// Type-erased per-request server handler: invoked once per complete request
/// with the slot identifying it. Concrete handlers are wrapped in a model so
/// the server never uses std::function.
struct RequestHandlerBase {
  RequestHandlerBase() = default;
  RequestHandlerBase(const RequestHandlerBase&) = delete;
  RequestHandlerBase& operator=(const RequestHandlerBase&) = delete;
  virtual ~RequestHandlerBase() = default;

  virtual void call(dojio::RingEngine& ring, ResponseSlot slot, const Request& request) = 0;
};

template <class Function> struct RequestHandlerModel final : RequestHandlerBase {
  explicit RequestHandlerModel(Function function) : function_(std::move(function)) {}

  void call(dojio::RingEngine& ring, ResponseSlot slot, const Request& request) override {
    function_(ring, std::move(slot), request);
  }

  Function function_;
};

/// Wraps function into a BoxPtr-allocated RequestHandlerBase allocated from resource.
template <class Function>
[[nodiscard]] dojio::BoxPtr<RequestHandlerBase> make_request_handler(std::pmr::memory_resource* resource,
                                                                     Function function) {
  std::pmr::polymorphic_allocator<RequestHandlerModel<Function>> allocator{resource};
  return dojio::BoxPtr<RequestHandlerModel<Function>>::make_with_allocator(allocator, std::move(function));
}

} // namespace detail

/// Called synchronously (on the engine thread) for each complete request;
/// fills the response. Exceptions are caught and answered with 500. The
/// type-erased handler is a legacy API convenience: the operation API wraps
/// concrete lambdas instead (dojio rule #4).
using RequestHandler = std::function<void(const Request& request, Response& response)>;

/// Completes a request handled asynchronously: pass the response once it is
/// ready, possibly from a later turn of the engine loop (never from another
/// thread). Responses are sent in request order even when completions happen
/// out of order.
using RequestResponder = std::function<void(Response&& response)>;

/// Called synchronously for each complete request; the handler owns the
/// completion through the responder it must invoke exactly once.
using AsyncRequestHandler = std::function<void(const Request& request, RequestResponder respond)>;

/// Feature marker: this revision supports deferred request completion.
#define KIWAII_HAS_ASYNC_REQUEST_HANDLER 1

/// Asynchronous HTTP/1.1 server on top of a dojio::RingEngine.
///
/// The operation API creates a listener with prepare_listen() + submit(), then
/// installs a handler and arms the accept loop with prepare_accept() + submit().
/// The legacy constructors take a handler directly and start() binds, listens
/// and arms the accept loop synchronously.
class HttpServer {
public:
  /// Operation API: creates the listener state without binding yet. Use
  /// submit(engine, prepare_listen(...), callback).
  HttpServer(dojio::RingEngine& reactor, dojio::Ipv4Endpoint endpoint, ServerOptions options = {});
  /// Legacy API: a server whose handler completes each request synchronously.
  HttpServer(dojio::RingEngine& reactor, dojio::Ipv4Endpoint endpoint, RequestHandler handler,
             ServerOptions options = {});
  /// Legacy API: a server whose handler may complete each request later.
  HttpServer(dojio::RingEngine& reactor, dojio::Ipv4Endpoint endpoint, AsyncRequestHandler handler,
             ServerOptions options = {});
  ~HttpServer();

  HttpServer(HttpServer&& other) noexcept;
  HttpServer& operator=(HttpServer&& other) noexcept;
  HttpServer(const HttpServer&) = delete;
  HttpServer& operator=(const HttpServer&) = delete;

  /// Returns another handle sharing this server's state.
  [[nodiscard]] HttpServer share() const;

  /// Binds, listens and creates the registered memory pool asynchronously; the
  /// callback fires once with the outcome (on failure the server is unusable).
  dojio::OperationId start_async(dojio::BoxPtr<detail::ServerCallback> callback) const;

  /// Installs handler and arms the accept loop (the listener must be started).
  /// completion fires when the accept loop stops or fails.
  dojio::OperationId accept(dojio::BoxPtr<detail::RequestHandlerBase> handler,
                            dojio::BoxPtr<detail::ServerCallback> completion) const;

  /// Legacy API: creates the listening socket, binds, listens, creates the
  /// registered memory pool and arms the accept loop synchronously. Returns
  /// false on failure (the error is reported through fmt on stderr).
  [[nodiscard]] bool start();
  /// Actual bound port (useful when constructed with port 0).
  [[nodiscard]] std::uint16_t port() const;
  /// Stops the accept loop and interrupts the engine; call from the engine
  /// thread (e.g. from inside a handler).
  void stop() const;

private:
  struct Core;
  friend struct detail::ServerConnState;
  explicit HttpServer(dojio::SharedValue<Core> core);
  dojio::SharedValue<Core> core_;
  /// True only for the handle that owns the server lifecycle: its destruction
  /// shuts the server down. share()-created handles do not.
  bool owner_ = false;
};

/// Operation creating a listener (bind + listen + registered pool).
struct ListenOp {
  dojio::Ipv4Endpoint endpoint{};
  ServerOptions options{};
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  using result_value = HttpServer;
  using result = dojio::Result<result_value>;
};

/// Builds a ListenOp for endpoint.
[[nodiscard]] ListenOp prepare_listen(dojio::Ipv4Endpoint endpoint, ServerOptions options = {},
                                      std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Operation installing a handler and arming the accept loop.
struct AcceptOp {
  dojio::BoxPtr<detail::RequestHandlerBase> handler;
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  using result_value = void;
  using result = dojio::Result<result_value>;
};

/// Builds an AcceptOp from a per-request handler invoked as
/// handler(RingEngine&, ResponseSlot, const Request&).
template <class Handler>
[[nodiscard]] AcceptOp prepare_accept(Handler handler,
                                      std::pmr::memory_resource* resource = std::pmr::get_default_resource()) {
  return AcceptOp{detail::make_request_handler(resource, std::move(handler)), resource};
}

/// Operation sending one response on a server connection.
struct ReplyOp {
  Response response;
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  using result_value = void;
  using result = dojio::Result<result_value>;
};

/// Builds a ReplyOp carrying response.
[[nodiscard]] ReplyOp prepare_reply(Response response,
                                    std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Submits a listener creation. The callback is invoked as
/// callback(RingEngine&, dojio::Result<HttpServer>).
template <class Callback> dojio::OperationId submit(dojio::RingEngine& engine, ListenOp op, Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, ListenOp::result>,
                "callback must be invocable as callback(RingEngine&, Result<HttpServer>)");
  HttpServer server{engine, op.endpoint, op.options};
  HttpServer caller = server.share();
  auto adapted = kiwaii::detail::make_callback<dojio::Result<void>>(
      op.resource, [server = std::move(server), callback = std::move(callback)](dojio::RingEngine& ring,
                                                                                dojio::Result<void> outcome) mutable {
        if (outcome.has_value()) {
          callback(ring, ListenOp::result{std::move(server)});
        } else {
          callback(ring, ListenOp::result{tl::unexpected(outcome.error())});
        }
      });
  return caller.start_async(std::move(adapted));
}

/// Submits an accept-loop installation. The callback is invoked as
/// callback(RingEngine&, dojio::Result<void>) when the loop stops.
template <class Callback>
dojio::OperationId submit(dojio::RingEngine& engine, const HttpServer& server, AcceptOp op, Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, AcceptOp::result>,
                "callback must be invocable as callback(RingEngine&, Result<void>)");
  (void)engine;
  return server.accept(std::move(op.handler),
                       kiwaii::detail::make_callback<dojio::Result<void>>(op.resource, std::move(callback)));
}

/// Submits a reply on a response slot. The callback is invoked as
/// callback(RingEngine&, dojio::Result<void>).
template <class Callback>
dojio::OperationId submit(dojio::RingEngine& engine, ResponseSlot slot, ReplyOp op, Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, ReplyOp::result>,
                "callback must be invocable as callback(RingEngine&, Result<void>)");
  (void)engine;
  return slot.reply(std::move(op.response),
                    kiwaii::detail::make_callback<dojio::Result<void>>(op.resource, std::move(callback)));
}

} // namespace kiwaii::http
