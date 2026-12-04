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
/// NOT THREAD SAFE (the engine is not): one HttpServer per engine thread.

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <memory_resource>
#include <optional>
#include <string>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/memory_pool.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/http/message.hpp>

namespace kiwaii::http {

/// Tunables of an HttpServer.
struct ServerOptions {
  /// Maximum accepted size of one request head (request-line + header fields
  /// + terminating empty line), per request. Default 64 KiB. Over the limit
  /// the server answers 431 and closes the connection.
  std::uint64_t max_header_size = 64 * 1024;
  /// Maximum accepted decoded body size in bytes (0 = unlimited). Over the
  /// limit the server answers 413 and closes the connection.
  std::uint64_t max_body_size = 0;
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

/// Called synchronously (on the engine thread) for each complete request;
/// fills the response. Exceptions are caught and answered with 500. The
/// type-erased handler is an API convenience: every callback handed to dojio is
/// a concrete lambda (dojio rule #4).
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
/// Usage: construct with an engine, an endpoint and a handler; call start()
/// (binds, listens and arms the accept loop), then run the engine with
/// process(ProcessMode::Forever). stop() interrupts the engine from a handler.
class HttpServer {
public:
  HttpServer(dojio::RingEngine& reactor, dojio::Ipv4Endpoint endpoint, RequestHandler handler,
             ServerOptions options = {});
  /// Constructs a server whose handler may complete each request later, on the
  /// engine thread (e.g. from a dojio completion callback).
  HttpServer(dojio::RingEngine& reactor, dojio::Ipv4Endpoint endpoint, AsyncRequestHandler handler,
             ServerOptions options = {});
  ~HttpServer();

  HttpServer(const HttpServer&) = delete;
  HttpServer& operator=(const HttpServer&) = delete;

  /// Creates the listening socket, binds, listens, creates the registered
  /// memory pool and arms the accept loop. Returns false on failure (the error
  /// is reported through fmt on stderr).
  [[nodiscard]] bool start();
  /// Actual bound port (useful when constructed with port 0).
  [[nodiscard]] std::uint16_t port() const;
  /// Stops the accept loop and interrupts the engine; call from the engine
  /// thread (e.g. from inside a handler).
  void stop();

private:
  /// Server internals (accept loop, registered pool, live connections). It is
  /// held through a dojio::SharedValue so the accept callback can capture the
  /// server by value (dojio rule #1/#2) instead of a bare `this`.
  struct Core;

  dojio::SharedValue<Core> core_;
};

} // namespace kiwaii::http
