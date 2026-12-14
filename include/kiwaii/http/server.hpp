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
/// One request is handled at a time per connection (HTTP/1.1 responses must be
/// written in request order, so the next pipelined request is not parsed until
/// the current response is provided). A request handler receives a
/// ResponseWriter identifying the current request; submit(engine, writer,
/// prepare_response(response), callback) sends the reply and
/// submit(engine, writer, prepare_stream_to_body(response, size, offset, fd),
/// callback) streams a file-backed body.
///
/// The primary API follows the dojio operation model:
///  - prepare_listen() / prepare_accept() / prepare_response() build value
///    operations;
///  - submit(engine, operation, callback) drives them; the callback is invoked
///    as callback(dojio::RingEngine&, dojio::Result<...>).
///
/// NOT THREAD SAFE (the engine is not): one HttpServer per engine thread.

#include <bitset>
#include <chrono>
#include <cstdint>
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

namespace detail {

/// Type-erased per-request body-limit policy (dojio rule #4: no std::function
/// on the request path). Built with make_body_limit().
struct BodyLimitBase;

} // namespace detail

/// Tunables of an HttpServer.
struct ServerOptions {
  /// Flag bit positions packed in a std::bitset (no multiple bool members).
  static constexpr std::size_t k_decompress_requests = 0;
  static constexpr std::size_t k_compression = 1;
  static constexpr std::size_t k_reuse_port = 2;
  static constexpr std::size_t k_tcp_nodelay = 3;
  using Flags = std::bitset<4>;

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
  /// max_body_size: the parser rejects a message over either limit. Build it
  /// with make_body_limit(resource, lambda).
  dojio::BoxPtr<detail::BodyLimitBase> body_limit;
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
  /// Size of one chunk of a streamed response body (prepare_stream_to_body):
  /// the server reads and sends at most this many bytes at a time, so a streamed
  /// body never needs more than one chunk in memory. Default 256 KiB.
  std::uint64_t stream_chunk_size = 256 * 1024;
  /// Number of chunks of the registered memory pool, i.e. the maximum number
  /// of connections served concurrently. Default 1024 (16 MiB of registered
  /// memory with the default read_buffer_size).
  std::uint32_t max_connections = 1024;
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
  /// Value of the automatic Server response header.
  std::string server_name = "kiwaii/0.1";
  /// Memory resource backing the parsed request fields and the response handed
  /// to the handler (headers, body). Defaults to the process default resource.
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  /// Packed option flags; compression and TCP_NODELAY are on by default.
  Flags flags{(1ULL << k_compression) | (1ULL << k_tcp_nodelay)};

  /// Decode request bodies carrying Content-Encoding: gzip/deflate/x-gzip.
  /// Off by default: inflating a request body on the engine thread is a denial
  /// of service vector (decompression bombs, event-loop stalls), so only a
  /// server that really needs it should opt in.
  [[nodiscard]] bool decompress_requests() const noexcept { return flags.test(k_decompress_requests); }
  void set_decompress_requests(bool value) noexcept { flags.set(k_decompress_requests, value); }
  /// Negotiate gzip/deflate compression of responses via Accept-Encoding.
  [[nodiscard]] bool compression() const noexcept { return flags.test(k_compression); }
  void set_compression(bool value) noexcept { flags.set(k_compression, value); }
  /// Set SO_REUSEPORT on the listening socket (multi-engine, share-nothing setups).
  [[nodiscard]] bool reuse_port() const noexcept { return flags.test(k_reuse_port); }
  void set_reuse_port(bool value) noexcept { flags.set(k_reuse_port, value); }
  /// Disable Nagle's algorithm (TCP_NODELAY) on the accepted connections. On by
  /// default: Nagle + delayed ACK adds ~40 ms stalls to small HTTP responses.
  [[nodiscard]] bool tcp_nodelay() const noexcept { return flags.test(k_tcp_nodelay); }
  void set_tcp_nodelay(bool value) noexcept { flags.set(k_tcp_nodelay, value); }
};

namespace detail {

/// Internal server-connection state machine (defined in server.cpp).
struct ServerConnState;
/// Internal factory of ResponseWriter / BodyStream (defined in server.cpp).
struct ServerAccess;
/// Type-erased response body producer (defined below).
struct BodyProducerBase;

/// Type-erased completion of a server lifecycle step (bind/listen/accept).
using ServerCallback = kiwaii::detail::Callback<dojio::Result<void>>;
/// Type-erased completion of a response.
using ReplyCallback = kiwaii::detail::Callback<dojio::Result<void>>;

} // namespace detail

/// Answers the single in-flight request of a server connection.
///
/// The handler receives a ResponseWriter by value and answers it with
/// submit(engine, writer, prepare_response(response), callback). A handler that
/// answers later moves the writer into its continuation; the writer keeps the
/// connection alive (a dojio::SharedValue reference) and only ever addresses the
/// request it was created for (a stale or duplicate answer is rejected).
///
/// A response whose body is a file (or any readable descriptor) is sent with
/// submit(engine, writer, prepare_stream_to_body(response, size, offset, source),
/// callback): the head is the normal response serialization (Content-Length =
/// size) and the server streams the body from the descriptor itself, so the
/// handler never holds the whole body in memory. Only use it for a GET.
class ResponseWriter {
public:
  ResponseWriter() = default;
  ~ResponseWriter();

  ResponseWriter(ResponseWriter&& other) noexcept;
  ResponseWriter& operator=(ResponseWriter&& other) noexcept;
  ResponseWriter(const ResponseWriter& other) noexcept;
  ResponseWriter& operator=(const ResponseWriter& other) noexcept;

  /// True when the writer still addresses a live in-flight request.
  [[nodiscard]] bool valid() const noexcept;

  /// Sends response (its in-memory body) as the answer to the current request.
  void send(ServerResponse response, dojio::BoxPtr<detail::ReplyCallback> callback);

  /// Sends response, then produces its body with producer(engine, BodyStream).
  /// The head (status + headers) is written first; if it carries a
  /// Content-Length the body is that exact number of bytes, otherwise it is
  /// sent chunked (any size). The producer is invoked once, after the head; it
  /// submits body operations (prepare_body_write / prepare_body_file) and the
  /// body ends when a completion submits nothing further. For a HEAD request
  /// the producer is ignored (head only). callback fires once the body is done,
  /// or on a failure (the connection is then closed).
  void send(ServerResponse response, dojio::BoxPtr<detail::BodyProducerBase> producer,
            dojio::BoxPtr<detail::ReplyCallback> callback);

private:
  friend struct detail::ServerAccess;
  ResponseWriter(dojio::SharedValue<detail::ServerConnState> state, std::uint64_t generation);

  dojio::SharedValue<detail::ServerConnState> state_;
  std::uint64_t generation_ = 0;
};

/// Writes the body of a response whose head has already been sent.
///
/// A BodyStream is handed to a response body producer and is the target of the
/// body operations: prepare_body_write() (a borrowed buffer) and
/// prepare_body_file() (a range of a file descriptor). Only one operation is in
/// flight at a time; a completion may submit the next one. The body ends when a
/// completion submits nothing further (or when the announced Content-Length has
/// been written).
class BodyStream {
public:
  BodyStream() = default;
  ~BodyStream();

  BodyStream(BodyStream&& other) noexcept;
  BodyStream& operator=(BodyStream&& other) noexcept;
  BodyStream(const BodyStream& other) noexcept;
  BodyStream& operator=(const BodyStream& other) noexcept;

  /// True when the stream still writes the current response body.
  [[nodiscard]] bool valid() const noexcept;

  /// Writes a borrowed buffer (valid until the completion callback fires).
  void write(std::string_view data, dojio::BoxPtr<detail::ReplyCallback> callback);

  /// Streams size bytes from source starting at source_offset.
  void file(dojio::FileDescriptor source, std::uint64_t size, std::uint64_t source_offset,
            dojio::BoxPtr<detail::ReplyCallback> callback);

private:
  friend struct detail::ServerAccess;
  BodyStream(dojio::SharedValue<detail::ServerConnState> state, std::uint64_t generation);

  dojio::SharedValue<detail::ServerConnState> state_;
  std::uint64_t generation_ = 0;
};

namespace detail {

/// Type-erased response body producer: invoked once, after the head is sent,
/// with the BodyStream to write the body through.
struct BodyProducerBase {
  BodyProducerBase() = default;
  BodyProducerBase(const BodyProducerBase&) = delete;
  BodyProducerBase& operator=(const BodyProducerBase&) = delete;
  virtual ~BodyProducerBase() = default;

  virtual void call(dojio::RingEngine& ring, BodyStream body) = 0;
};

template <class Function> struct BodyProducerModel final : BodyProducerBase {
  explicit BodyProducerModel(Function function) : function_(std::move(function)) {}

  void call(dojio::RingEngine& ring, BodyStream body) override { function_(ring, std::move(body)); }

  Function function_;
};

/// Wraps function into a BoxPtr-allocated BodyProducerBase allocated from resource.
template <class Function>
[[nodiscard]] dojio::BoxPtr<BodyProducerBase> make_body_producer(std::pmr::memory_resource* resource,
                                                                 Function function) {
  std::pmr::polymorphic_allocator<BodyProducerModel<Function>> allocator{resource};
  return dojio::BoxPtr<BodyProducerModel<Function>>::make_with_allocator(allocator, std::move(function));
}

/// Type-erased per-request server handler: invoked once per complete request
/// with the writer answering it. Concrete handlers are wrapped in a model so
/// the server never uses std::function.
struct RequestHandlerBase {
  RequestHandlerBase() = default;
  RequestHandlerBase(const RequestHandlerBase&) = delete;
  RequestHandlerBase& operator=(const RequestHandlerBase&) = delete;
  virtual ~RequestHandlerBase() = default;

  virtual void call(dojio::RingEngine& ring, ResponseWriter writer, const Request& request) = 0;
};

template <class Function> struct RequestHandlerModel final : RequestHandlerBase {
  explicit RequestHandlerModel(Function function) : function_(std::move(function)) {}

  void call(dojio::RingEngine& ring, ResponseWriter writer, const Request& request) override {
    function_(ring, std::move(writer), request);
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

/// Type-erased per-request body-limit policy: returns the maximum body size of
/// one request from its method and target (0 = no route-specific limit).
struct BodyLimitBase {
  BodyLimitBase() = default;
  BodyLimitBase(const BodyLimitBase&) = delete;
  BodyLimitBase& operator=(const BodyLimitBase&) = delete;
  virtual ~BodyLimitBase() = default;

  [[nodiscard]] virtual std::uint64_t call(std::string_view method, std::string_view target) const = 0;
};

template <class Function> struct BodyLimitModel final : BodyLimitBase {
  explicit BodyLimitModel(Function function) : function_(std::move(function)) {}

  [[nodiscard]] std::uint64_t call(std::string_view method, std::string_view target) const override {
    return function_(method, target);
  }

  Function function_;
};

/// Wraps function into a BoxPtr-allocated BodyLimitBase allocated from resource.
template <class Function>
[[nodiscard]] dojio::BoxPtr<BodyLimitBase> make_body_limit(std::pmr::memory_resource* resource, Function function) {
  std::pmr::polymorphic_allocator<BodyLimitModel<Function>> allocator{resource};
  return dojio::BoxPtr<BodyLimitModel<Function>>::make_with_allocator(allocator, std::move(function));
}

} // namespace detail

/// Builds a type-erased body-limit policy for ServerOptions::body_limit
/// (dojio rule #4: no std::function). The lambda is invoked as
/// function(std::string_view method, std::string_view target) and returns the
/// maximum body size for that request (0 = no route-specific limit).
template <class Function>
[[nodiscard]] dojio::BoxPtr<detail::BodyLimitBase> make_body_limit(std::pmr::memory_resource* resource,
                                                                   Function function) {
  return detail::make_body_limit(resource, std::move(function));
}

/// Asynchronous HTTP/1.1 server on top of a dojio::RingEngine.
///
/// The operation API creates a listener with prepare_listen() + submit(), then
/// installs a handler and arms the accept loop with prepare_accept() + submit().
/// The listener state can also be created directly and bound synchronously with
/// start(), after which accept() installs the handler and arms the loop.
class HttpServer {
public:
  /// Creates the listener state without binding yet. Use
  /// submit(engine, prepare_listen(...), callback) for the asynchronous path.
  HttpServer(dojio::RingEngine& reactor, dojio::Ipv4Endpoint endpoint, ServerOptions options = {});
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

  /// Binds, listens and creates the registered memory pool synchronously.
  /// Returns false on failure (the error is reported through fmt on stderr).
  /// The handler is installed and the accept loop armed by accept().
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
/// handler(RingEngine&, ResponseWriter, const Request&).
template <class Handler>
[[nodiscard]] AcceptOp prepare_accept(Handler handler,
                                      std::pmr::memory_resource* resource = std::pmr::get_default_resource()) {
  return AcceptOp{detail::make_request_handler(resource, std::move(handler)), resource};
}

/// Operation sending one response on a server connection.
struct ResponseOp {
  ServerResponse response;
  /// Optional body producer (invoked once, after the head, to stream the body).
  dojio::BoxPtr<detail::BodyProducerBase> producer;
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  using result_value = void;
  using result = dojio::Result<result_value>;
};

/// Builds a ResponseOp sending response with its in-memory body.
[[nodiscard]] ResponseOp prepare_response(ServerResponse response,
                                          std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Builds a ResponseOp sending response's head, then producing the body with
/// producer(engine, BodyStream). The body is fixed-length when response carries
/// a Content-Length header, chunked otherwise; for a HEAD request the producer
/// is ignored (head only).
template <class Producer> [[nodiscard]] ResponseOp prepare_response(ServerResponse response, Producer producer) {
  auto* resource = std::pmr::get_default_resource();
  return ResponseOp{std::move(response), detail::make_body_producer(resource, std::move(producer)), resource};
}

/// Submits a listener creation. The callback is invoked as
/// callback(RingEngine&, dojio::Result<HttpServer>).
template <class Callback> dojio::OperationId submit(dojio::RingEngine& engine, ListenOp op, Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, ListenOp::result>,
                "callback must be invocable as callback(RingEngine&, Result<HttpServer>)");
  HttpServer server{engine, op.endpoint, std::move(op.options)};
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

/// Submits a response on a response writer. The callback is invoked as
/// callback(RingEngine&, dojio::Result<void>).
template <class Callback>
dojio::OperationId submit(dojio::RingEngine& engine, ResponseWriter writer, ResponseOp op, Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, ResponseOp::result>,
                "callback must be invocable as callback(RingEngine&, Result<void>)");
  (void)engine;
  if (op.producer) {
    writer.send(std::move(op.response), std::move(op.producer),
                kiwaii::detail::make_callback<dojio::Result<void>>(op.resource, std::move(callback)));
  } else {
    writer.send(std::move(op.response),
                kiwaii::detail::make_callback<dojio::Result<void>>(op.resource, std::move(callback)));
  }
  return dojio::k_invalid_operation_id;
}

/// Operation writing a borrowed buffer as body bytes.
struct BodyWriteOp {
  /// Borrowed: the caller keeps it alive until the completion callback fires.
  std::string_view data;
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  using result_value = void;
  using result = dojio::Result<result_value>;
};

/// Builds a BodyWriteOp from a borrowed buffer.
[[nodiscard]] BodyWriteOp prepare_body_write(std::string_view data,
                                             std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Submits a body write. The callback is invoked as
/// callback(RingEngine&, dojio::Result<void>) once the bytes have been written.
template <class Callback>
dojio::OperationId submit(dojio::RingEngine& engine, BodyStream body, BodyWriteOp op, Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, BodyWriteOp::result>,
                "callback must be invocable as callback(RingEngine&, Result<void>)");
  (void)engine;
  body.write(op.data, kiwaii::detail::make_callback<dojio::Result<void>>(op.resource, std::move(callback)));
  return dojio::k_invalid_operation_id;
}

/// Operation streaming a range of a file descriptor as body bytes.
struct BodyFileOp {
  /// Descriptor the body is read from (borrowed, not closed by the server).
  dojio::FileDescriptor source;
  /// Number of bytes to stream.
  std::uint64_t size = 0;
  /// Offset in source at which the range starts.
  std::uint64_t source_offset = 0;
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  using result_value = void;
  using result = dojio::Result<result_value>;
};

/// Builds a BodyFileOp streaming size bytes from source starting at source_offset.
[[nodiscard]] BodyFileOp prepare_body_file(dojio::FileDescriptor source, std::uint64_t size,
                                           std::uint64_t source_offset,
                                           std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Submits a file body stream. The callback is invoked as
/// callback(RingEngine&, dojio::Result<void>) once the range has been sent, or
/// on a read/write failure.
template <class Callback>
dojio::OperationId submit(dojio::RingEngine& engine, BodyStream body, BodyFileOp op, Callback callback) {
  static_assert(std::is_invocable_v<Callback&, dojio::RingEngine&, BodyFileOp::result>,
                "callback must be invocable as callback(RingEngine&, Result<void>)");
  (void)engine;
  body.file(op.source, op.size, op.source_offset,
            kiwaii::detail::make_callback<dojio::Result<void>>(op.resource, std::move(callback)));
  return dojio::k_invalid_operation_id;
}

} // namespace kiwaii::http
