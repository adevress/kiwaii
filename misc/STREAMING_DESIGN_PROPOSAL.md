# Streaming request/response bodies for kiwaii

## Status and inherited decisions

This proposal preserves the existing direct-style API and adds an explicitly streaming path beside it:

- Existing `HttpServer::serve`, `Client::send`, `Connection::send/receive/exchange/pipeline`, `Request::body`, `Response::body`, `ClientRequest::body`, and `ServerResponse` remain unchanged.
- All new I/O is direct-style `dojio::effio`: no completion callbacks, `std::function`, blocking syscall, or exception-based control flow.
- Streaming bodies are bounded-memory. Size limits still apply to the cumulative number of bytes, not to the amount of memory retained.
- The existing `BodySource` response API remains supported.
- The important architectural change is that a streaming server handler must run after `RequestParser::Step::Head`, rather than after the complete request has been buffered.

The central design choice is to expose `BodyReader` and `BodyWriter` through scoped exchange objects. Adding a reader to the existing `Request`, or making the current handler run before its body is complete, would make the buffered and streaming contracts ambiguous and would complicate `Router` and connection reuse.

---

## 1. Public API

Add `include/kiwaii/http/body.hpp` for the common stream interfaces.

```cpp
#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

#include <dojio/result.hpp>

#include <kiwaii/http/headers.hpp>

namespace kiwaii::http {

/// Pull-based, direct-style reader for an HTTP message body.
///
/// A reader is borrowed from a ServerExchange or ClientExchange and must not
/// outlive that exchange. read() suspends the calling fiber through effio when
/// more input is required.
///
/// Returned bytes are transfer-decoded. They are also content-decoded when the
/// corresponding client/server decompression option is enabled.
class BodyReader {
public:
  BodyReader() = default;
  BodyReader(const BodyReader&) = delete;
  BodyReader& operator=(const BodyReader&) = delete;
  virtual ~BodyReader() = default;

  /// Returns the next non-empty decoded body chunk, std::nullopt at clean EOF,
  /// or an error. The returned view remains valid until the next operation on
  /// this reader or on its owning exchange.
  [[nodiscard]] virtual dojio::Result<std::optional<std::string_view>> read() = 0;

  /// Reads and discards the remainder of the body. All normal framing,
  /// decompression, size and timeout checks remain active.
  [[nodiscard]] virtual dojio::Result<void> drain();

  /// Abandons the body. The connection becomes non-reusable. No I/O is started.
  virtual void abort() noexcept = 0;

  /// True after clean EOF. False after abort or a read error.
  [[nodiscard]] virtual bool finished() const noexcept = 0;

  /// Number of decoded bytes delivered to the application.
  [[nodiscard]] virtual std::uint64_t decoded_bytes_read() const noexcept = 0;

  /// Chunked trailer fields. Valid once finished() is true; empty otherwise
  /// and for non-chunked bodies.
  [[nodiscard]] virtual const HeadersReader& trailers() const noexcept = 0;
};

/// Push-based, direct-style writer for an HTTP message body.
///
/// A writer is borrowed from a ServerExchange or ClientExchange and must not
/// outlive that exchange. Input views are consumed before write() returns and
/// are never retained asynchronously.
class BodyWriter {
public:
  BodyWriter() = default;
  BodyWriter(const BodyWriter&) = delete;
  BodyWriter& operator=(const BodyWriter&) = delete;
  virtual ~BodyWriter() = default;

  /// Writes the complete view, suspending when the socket or bounded output
  /// buffer applies backpressure. An empty view is a no-op.
  [[nodiscard]] virtual dojio::Result<void> write(std::string_view data) = 0;

  /// Adds one trailer field for a chunked body. The name and value are copied.
  /// Invalid or forbidden fields, non-chunked framing, and calls after the
  /// first finish() are rejected.
  [[nodiscard]] virtual dojio::Result<void> write_trailer(std::string_view name,
                                                          std::string_view value) = 0;

  /// Completes the body. For chunked framing this emits the terminal chunk and
  /// trailers. For Content-Length framing it verifies the exact byte count.
  [[nodiscard]] virtual dojio::Result<void> finish() = 0;

  /// Abandons the body without writing a valid terminator. The connection
  /// becomes non-reusable. No I/O is started.
  virtual void abort() noexcept = 0;

  [[nodiscard]] virtual bool finished() const noexcept = 0;

  /// Number of application bytes accepted before transfer/content encoding.
  [[nodiscard]] virtual std::uint64_t bytes_written() const noexcept = 0;
};

/// Framing of an outgoing streaming body.
struct BodyWriterOptions {
  /// A value selects Content-Length framing, including zero. std::nullopt
  /// selects chunked framing for HTTP/1.1 and close-delimited framing for an
  /// HTTP/1.0 server response.
  std::optional<std::uint64_t> content_length{};
};

} // namespace kiwaii::http
```

These are interfaces rather than owning handles. Their concrete implementations live inside the exchange, avoiding an allocation and making the borrowing relationship explicit. Virtual dispatch occurs once per body chunk, as with the existing `BodySource`.

### Common semantics

- `read()` never returns an engaged empty chunk; empty input fragments are skipped internally.
- Clean EOF is different from malformed truncation:
  - Content-Length ending early is an error.
  - A malformed chunk or trailer is an error.
  - EOF for a close-delimited response is clean completion.
- After any stream error or `abort()`, the exchange cannot return a reusable connection.
- `finish()` is not implicitly called by a destructor. Destruction of an unfinished exchange aborts and closes it.
- A second `finish()` returns `dojio::IoError{-EINVAL}`.
- Calls on a reader/writer belonging to the wrong exchange state return `{-EINVAL}`.
- Trailer names such as `content-length`, `transfer-encoding`, and `host` are forbidden. Trailer storage is bounded by `max_header_size`.

---

## 2. Server API

Add `ServerExchange` and `HttpServer::serve_streaming` in `server.hpp`.

```cpp
namespace kiwaii::http {

/// One streaming HTTP request/response exchange.
///
/// Non-copyable and non-movable. It exists only for the duration of the
/// streaming handler invocation.
class ServerExchange {
public:
  ServerExchange() = delete;
  ServerExchange(const ServerExchange&) = delete;
  ServerExchange& operator=(const ServerExchange&) = delete;

  /// Parsed request head. request().body is always empty. Chunked trailers
  /// become available here after request_body() reaches EOF.
  [[nodiscard]] const Request& request() const noexcept;

  [[nodiscard]] BodyReader& request_body() noexcept;

  /// Serializes and sends the final response head, then enables response_body().
  /// Exactly one final response may be started. Interim 100 Continue responses
  /// are managed by the exchange.
  [[nodiscard]] dojio::Result<void> start_response(Status status, HeadersWriter headers = {},
                                                   BodyWriterOptions options = {});

  [[nodiscard]] BodyWriter& response_body() noexcept;

  /// Marks the connection for closure after any already-started response has
  /// been flushed. Does not perform blocking I/O.
  void abort() noexcept;

private:
  struct Impl;
  explicit ServerExchange(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

namespace detail {

struct StreamingRequestHandlerBase {
  StreamingRequestHandlerBase() = default;
  StreamingRequestHandlerBase(const StreamingRequestHandlerBase&) = delete;
  StreamingRequestHandlerBase& operator=(const StreamingRequestHandlerBase&) = delete;
  virtual ~StreamingRequestHandlerBase() = default;

  virtual dojio::Result<void> call(ServerExchange& exchange) = 0;
};

// StreamingRequestHandlerModel<Function> follows the existing
// RequestHandlerModel pattern and accepts void or Result<void>.

} // namespace detail

class HttpServer {
public:
  // Existing API remains unchanged.

  /// Runs a handler as soon as each request head is available. The handler
  /// controls both request-body consumption and response-body production.
  template <class Handler> dojio::Result<void> serve_streaming(Handler&& handler);

private:
  dojio::Result<void> serve_streaming_impl(dojio::BoxPtr<detail::StreamingRequestHandlerBase> handler);
};

} // namespace kiwaii::http
```

### Server exchange lifecycle

1. The parser validates the complete request head and framing.
2. The streaming handler is invoked immediately:
   - at `Step::Head` for a request with a body;
   - at the equivalent of `Step::Message` for a body-less request.
3. The handler may read the request, start the response, and interleave those operations when appropriate.
4. On handler return:
   - a successful handler must have started and finished its response;
   - if no response was started and the handler failed, the server sends an error response when the connection state still permits it;
   - if the response head has already been sent, a later failure closes the connection;
   - if the request body has not reached EOF, the server closes after the response unless the handler explicitly drained it.
5. The parser and per-request arena are reset only after the exchange and all views into it have expired.

An unfinished request body is **not silently drained**. Silently draining an arbitrarily large upload would defeat backpressure and could hold the connection indefinitely.

---

## 3. Client API

Streaming uses an explicit `Connection`, like the existing pipelining API. `ClientExchange` owns the connection implementation until `finish()`, so the socket cannot be destroyed or returned to a pool while body streams are active.

Add to `client.hpp`:

```cpp
namespace kiwaii::http {

class ClientExchange;

class Connection {
public:
  // Existing API remains unchanged.

  /// Sends an ordinary ClientRequest, including its in-memory body, but reads
  /// the response as a stream. The request side is already complete.
  ///
  /// This is the natural streaming-download entry point for GET/HEAD and for
  /// small buffered request bodies.
  [[nodiscard]] dojio::Result<ClientExchange> start_streaming(ClientRequest request) &&;

  /// Sends only the request head and exposes a streaming request-body writer.
  /// request.body must be empty. Framing fields in request.headers must not
  /// conflict with body_options.
  [[nodiscard]] dojio::Result<ClientExchange> start_streaming(ClientRequest request,
                                                              BodyWriterOptions body_options) &&;
};

/// Owns one dedicated connection during a streaming request/response exchange.
class ClientExchange {
public:
  ClientExchange(ClientExchange&& other) noexcept;
  ClientExchange& operator=(ClientExchange&& other) noexcept;
  ClientExchange(const ClientExchange&) = delete;
  ClientExchange& operator=(const ClientExchange&) = delete;
  ~ClientExchange(); // aborts and safely closes an unfinished exchange

  /// Valid for the streaming-upload overload. For the buffered-request
  /// overload this writer is already finished.
  [[nodiscard]] BodyWriter& request_body() noexcept;

  /// Reads interim responses and the final response head, but does not buffer
  /// the final response body.
  ///
  /// Normally called after request_body().finish(). It may also be called to
  /// obtain an early final response after a failed upload.
  [[nodiscard]] dojio::Result<void> receive_response();

  /// Final response head. response().body is always empty. Chunked trailers
  /// become available here after response_body() reaches EOF.
  ///
  /// Precondition: receive_response() has succeeded.
  [[nodiscard]] const Response& response() const noexcept;

  [[nodiscard]] BodyReader& response_body() noexcept;

  /// Requires a complete request body and a fully consumed response body.
  /// Returns a reusable Connection, std::nullopt when normal HTTP semantics
  /// require closure, or an error for an incomplete exchange.
  [[nodiscard]] dojio::Result<std::optional<Connection>> finish();

  /// Marks the connection broken. The destructor or finish() performs the
  /// actual safe close; no blocking I/O is started here.
  void abort() noexcept;

private:
  struct Impl;
  explicit ClientExchange(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

} // namespace kiwaii::http
```

`Connection::start_streaming` is rvalue-qualified to make the ownership transfer visible. The original `Connection` is empty afterwards.

The first implementation need not add automatic idle-pool integration. `finish()` returns the connection to the caller, who may start another explicit exchange. Existing pooled `Client::send/get/post` operations remain buffered. A pooled streaming convenience API can later be built without changing the exchange semantics.

Streaming exchanges are not pipelined. Existing `Connection::pipeline` remains the buffered pipelining API.

---

## 4. Usage examples

### 4.1 Server: stream a request body to a file

The request can be Content-Length or chunked and is never accumulated in `Request::body`.

```cpp
auto served = server->serve_streaming([](kiwaii::http::ServerExchange& exchange) -> dojio::Result<void> {
  using dojio::effio::open;
  using dojio::effio::pwrite;

  auto opened = open("/tmp/upload.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (!opened.has_value()) {
    static_cast<void>(exchange.request_body().abort());
    auto started = exchange.start_response(kiwaii::http::Status::InternalServerError, {},
                                           {.content_length = 0});
    if (!started.has_value()) {
      return started;
    }
    return exchange.response_body().finish();
  }

  std::uint64_t offset = 0;
  for (;;) {
    auto chunk = exchange.request_body().read();
    if (!chunk.has_value()) {
      static_cast<void>(dojio::effio::close(opened->fd));
      return tl::unexpected(chunk.error());
    }
    if (!chunk->has_value()) {
      break;
    }

    const std::string_view data = **chunk;
    auto written = pwrite(opened->fd, offset, data);
    if (!written.has_value() || written->size != data.size()) {
      static_cast<void>(dojio::effio::close(opened->fd));
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
    }
    offset += written->size;
  }

  auto closed = dojio::effio::close(opened->fd);
  if (!closed.has_value()) {
    return tl::unexpected(closed.error());
  }

  auto started = exchange.start_response(kiwaii::http::Status::Ok, {}, {.content_length = 2});
  if (!started.has_value()) {
    return started;
  }
  auto written = exchange.response_body().write("ok");
  if (!written.has_value()) {
    return written;
  }
  return exchange.response_body().finish();
});
```

### 4.2 Server: write a chunked response from repeated file reads

```cpp
auto served = server->serve_streaming([](kiwaii::http::ServerExchange& exchange) -> dojio::Result<void> {
  auto opened = dojio::effio::open("/var/tmp/large.bin", O_RDONLY);
  if (!opened.has_value()) {
    return tl::unexpected(opened.error());
  }

  // No Content-Length: chunked for an HTTP/1.1 request.
  auto started = exchange.start_response(kiwaii::http::Status::Ok);
  if (!started.has_value()) {
    static_cast<void>(dojio::effio::close(opened->fd));
    return started;
  }

  std::array<std::byte, 64 * 1024> buffer{};
  std::uint64_t offset = 0;
  for (;;) {
    auto read = dojio::effio::pread(opened->fd, offset, std::span<std::byte>{buffer});
    if (!read.has_value()) {
      exchange.response_body().abort();
      static_cast<void>(dojio::effio::close(opened->fd));
      return tl::unexpected(read.error());
    }
    if (read->size == 0) {
      break;
    }

    const std::string_view data{reinterpret_cast<const char*>(buffer.data()),
                                static_cast<std::size_t>(read->size)};
    auto written = exchange.response_body().write(data);
    if (!written.has_value()) {
      static_cast<void>(dojio::effio::close(opened->fd));
      return written;
    }
    offset += read->size;
  }

  auto closed = dojio::effio::close(opened->fd);
  if (!closed.has_value()) {
    return tl::unexpected(closed.error());
  }
  return exchange.response_body().finish();
});
```

### 4.3 Client: chunked request upload

```cpp
kiwaii::http::ClientRequest head;
head.method = kiwaii::http::Method::Post;
head.target = "/upload";
head.headers.set("content-type", "application/octet-stream");

auto exchange = std::move(connection).start_streaming(std::move(head), kiwaii::http::BodyWriterOptions{});
if (!exchange.has_value()) {
  return tl::unexpected(exchange.error());
}

for (const std::string_view piece : producer_chunks) {
  auto written = exchange->request_body().write(piece);
  if (!written.has_value()) {
    // The peer may have sent an early final response.
    exchange->abort();
    return tl::unexpected(written.error());
  }
}

auto finished_upload = exchange->request_body().finish(); // terminal zero chunk
if (!finished_upload.has_value()) {
  return tl::unexpected(finished_upload.error());
}

auto received = exchange->receive_response();
if (!received.has_value()) {
  return tl::unexpected(received.error());
}

auto drained = exchange->response_body().drain();
if (!drained.has_value()) {
  return tl::unexpected(drained.error());
}

auto reusable = exchange->finish();
```

No request-body-sized allocation is made. Unknown length defaults to chunked on HTTP/1.1; `{.content_length = known_size}` selects fixed framing instead.

### 4.4 Client: chunked response download

```cpp
kiwaii::http::ClientRequest request;
request.method = kiwaii::http::Method::Get;
request.target = "/large";

auto exchange = std::move(connection).start_streaming(std::move(request));
if (!exchange.has_value()) {
  return tl::unexpected(exchange.error());
}

auto received = exchange->receive_response();
if (!received.has_value()) {
  return tl::unexpected(received.error());
}

for (;;) {
  auto chunk = exchange->response_body().read();
  if (!chunk.has_value()) {
    return tl::unexpected(chunk.error());
  }
  if (!chunk->has_value()) {
    break;
  }

  // Consume **chunk before the next read: write it to a file, forward it to
  // another BodyWriter, or process it incrementally.
  consume_chunk(**chunk);
}

// Valid after EOF for a chunked response.
const kiwaii::http::HeadersReader& trailers = exchange->response_body().trailers();
static_cast<void>(trailers);

auto reusable = exchange->finish();
```

The same code handles Content-Length, chunked, and close-delimited responses. A close-delimited response completes at EOF and `finish()` returns `std::nullopt`.

---

## 5. Framing and connection semantics

| Direction / framing | Streaming behavior | Reuse after completion |
|---|---|---|
| Server request, no body | First `read()` returns `std::nullopt` | Yes |
| Server request, Content-Length | Exactly the declared bytes are delivered; early EOF is an error | Yes after EOF |
| Server request, chunked | Chunk framing is removed; syntax and trailers are validated | Yes after terminal chunk/trailers |
| Client response to HEAD, 1xx, 204, 304 | No body; immediate EOF | According to normal response keep-alive rules |
| Client response, Content-Length | Exactly the declared bytes are delivered | Yes after EOF |
| Client response, chunked | Dechunked incrementally; trailers exposed after EOF | Yes after EOF |
| Client response, close-delimited | Bytes delivered until socket EOF | No |
| Client request, known length | `Content-Length` is emitted; `finish()` verifies the exact count | Yes |
| Client request, unknown length, HTTP/1.1 | `Transfer-Encoding: chunked`; `finish()` emits terminal chunk | Yes |
| Client request, unknown length, HTTP/1.0 | Rejected with `EINVAL` | Not applicable |
| Server response, known length | `Content-Length` is emitted and enforced | Yes |
| Server response, unknown length, HTTP/1.1 | Chunked | Yes |
| Server response, unknown length, HTTP/1.0 | Close-delimited | No |
| Body-forbidden response | Body writer is already finished; non-empty `write()` returns `EINVAL` | Normal keep-alive rules |

### Keep-alive and abort rules

- Both bodies must be at a valid message boundary before a connection is reusable.
- `BodyReader::drain()` permits reuse without retaining the body.
- Any malformed body, decompression failure, timeout, short fixed-length body, excessive fixed-length write, stream error, or explicit `abort()` prevents reuse.
- Closing after an early response with an unread request body is legal and deliberate.
- A client that receives a final response before finishing its upload must not reuse that connection, even if the response advertises keep-alive.
- Bytes belonging to an already-received pipelined request remain in the server input buffer, but the next request is not dispatched until the current exchange is complete.

### `Expect: 100-continue`

**Server:**

- Streaming mode does not automatically emit `100 Continue` at `Step::Head`.
- The first request-body `read()` emits it before waiting for body bytes.
- A handler may instead send a final error response without reading the body. It should call `request_body().abort()` so the response is sent with close semantics.
- No `100 Continue` is emitted after a final response has started.

**Client:**

- With `Expect: 100-continue`, the first non-empty request-body `write()` waits for either `100 Continue` or a final response.
- Other informational responses are consumed according to the existing parser rules.
- On `100 Continue`, the write proceeds.
- On an early final response, the write returns `EPIPE`; `receive_response()` then exposes the already-received final head.
- The wait uses `request_timeout`; it does not block the scheduler thread.

This avoids the common upload deadlock without requiring an extra fiber or a background writer.

---

## 6. Limits, compression, TLS, and backpressure

### Size and timeout enforcement

- `max_header_size` continues to bound heads and cumulative chunked trailers.
- `max_body_size` bounds cumulative transfer-decoded bytes even though they are no longer retained.
- `max_decompressed_request_body_size` and `max_decompressed_body_size` bound cumulative decoded output.
- A declared Content-Length above `max_body_size` is still rejected at the head. Applications streaming arbitrarily large bodies must configure the limit appropriately, including zero for unlimited.
- Server body-read progress windows count bytes consumed from the wire. Time spent by the handler processing an already-returned chunk must not be mistaken for a stalled peer; the deadline is active while the reader is waiting for input.
- `write_timeout` retains its per-socket-operation meaning. `request_timeout` bounds each socket operation and the whole response reception; `total_request_timeout` bounds a complete public client operation (including redirects when the caller uses one deadline).
- `read_buffer_size`, `stream_chunk_size`, and `max_output_buffer_size` bound transient buffering.

### Content coding

Add an incremental internal `ContentDecoder` around zlib for gzip, x-gzip, and deflate:

```cpp
class ContentDecoder {
public:
  [[nodiscard]] dojio::Result<void> start(Encoding encoding);
  [[nodiscard]] dojio::Result<std::string_view> feed(std::string_view encoded);
  [[nodiscard]] dojio::Result<std::string_view> finish();
  [[nodiscard]] std::uint64_t decoded_bytes() const noexcept;
};
```

Its output storage is bounded and reused. It verifies the end of the compressed stream and enforces the configured decompressed-size cap.

- Request decompression occurs only when `decompress_requests()` is enabled.
- Client response decompression occurs when `ClientOptions::compression` is enabled.
- Both the encoded and decoded cumulative limits are enforced.
- Streaming response/request heads retain their received wire headers. Therefore `Content-Encoding` and `Content-Length` continue to describe the wire representation; `BodyReader::decoded_bytes_read()` describes what the application received. A decoded body has no reliable decoded Content-Length in advance.
- Unsupported content codings produce the existing server 415 behavior; the current buffered client leaves an unrecognized `Content-Encoding` undecoded, while this streaming design proposes returning `EBADMSG` for unsupported client codings.

Automatic **outgoing** response compression remains limited to buffered memory responses. This matches the current file/`BodySource` behavior and avoids silently buffering a stream. A streaming handler that sets `Content-Encoding` is responsible for supplying encoded bytes. Incremental outgoing compression can be added later as an explicit `BodyWriterOptions` feature.

### TLS

All client stream reads and writes go through the existing `Connection::Impl` TLS pump:

- reads consume decrypted plaintext from `tls::Session`;
- writes pass through TLS and `flush_tls_output()`;
- no stream implementation accesses the raw socket directly;
- TLS close, truncation, and cancellation make the connection non-reusable.

### Backpressure

`BodyWriter` does not own an unbounded queue.

- Small writes may be coalesced into a fixed buffer bounded by `stream_chunk_size` and `max_output_buffer_size`.
- A full buffer is flushed with the existing direct-style `send_all` path.
- Chunk framing is generated per flushed chunk.
- `write()` never retains the caller's view.
- A slow peer therefore suspends the writing fiber instead of increasing memory use.

---

## 7. Error model

The public API continues to return `dojio::Result<T>`.

| Condition | Suggested error |
|---|---|
| Wrong exchange state, second finish, invalid local framing option | `IoError{-EINVAL}` |
| Body or decompressed-body limit exceeded | `IoError{-EMSGSIZE}` |
| Invalid chunk, header, trailer, or compressed stream | `IoError{-EBADMSG}` |
| Fixed-length body ends early | `IoError{-ECONNRESET}` |
| Fixed-length writer finishes with too few bytes | `IoError{-EPIPE}` |
| Write would exceed declared Content-Length | `IoError{-EMSGSIZE}`; no part of that excessive call is sent |
| Socket timeout | Existing `IoError{-ETIMEDOUT}` |
| Early final response rejects an expected upload | `IoError{-EPIPE}` |
| Structured-scope cancellation | Existing `dojio::Cancelled` |

The server exchange additionally retains the underlying `ParseError`, so a request-stream failure can still map to 400, 413, 415, 431, or another existing `status_for_error` result when no final response has started.

Once a response head or partial body has been sent, protocol errors are terminal: do not emit a valid terminal chunk and do not attempt a second final response.

---

## 8. Integration with the existing implementation

### 8.1 `detail::BodyReader` and both parsers

Refactor the current accumulation-based body parser into a single-step decoder:

```cpp
struct StreamReadResult {
  Step step = Step::NeedMore; // NeedMore, Data, Complete, Error
  std::string_view data{};    // set for Data
  ParseError error = ParseError::None;
};

[[nodiscard]] StreamReadResult BodyReader::read_one(std::string_view input, std::uint64_t& pos,
                                                    std::uint64_t max_body_size,
                                                    HeadersWriter* trailer_sink,
                                                    std::uint64_t max_trailer_bytes);
```

`read_one` owns the existing Content-Length/chunked/close-delimited state machine but emits a view instead of appending it.

The existing `feed()` becomes a loop around `read_one()` that appends emitted views to `body_`. Thus:

- the buffered parser keeps its current behavior and public signatures;
- streaming and buffered paths share all framing validation;
- no second HTTP parser is introduced;
- cumulative byte accounting is independent of `body_.size()`, allowing existing body timeout/rate logic to work in streaming mode.

Add streaming parser entry points rather than changing the meaning of existing `feed()` calls:

```cpp
[[nodiscard]] FeedResult feed_streaming(std::string_view data);
```

In streaming mode:

- `RequestParser` returns `Head` before body consumption, then body-data results, then `Message` after trailers are finalized.
- `ResponseParser` gains the equivalent head/body streaming progression while retaining `Interim` handling.
- `Request::body` and `Response::body` remain empty in streaming mode.
- `take_request()` is not needed at `Head`; the server exchange references parser-owned head storage until the handler returns.

The old `feed()` never emits streaming-only steps, preserving existing callers.

### 8.2 Server

`ServerConnection::run()` currently invokes the handler only at `Step::Message`. Introduce a streaming connection loop selected by `serve_streaming_impl`:

- reuse head parsing, validation, `recv_more`, timeout accounting, output serialization, and socket ownership;
- invoke the streaming handler at `Step::Head`;
- move or expose the input buffer/read position to the exchange's reader so it can continue parsing and receiving from inside the handler;
- keep the parser and arena alive until the exchange completes;
- reuse `serialize_head_only` and `frame_chunk` for the response writer;
- reset the parser only after the handler returns and both body states have been checked.

The existing buffered loop and `handle_request()` remain intact. The existing memory/file/`BodySource` response paths do not need to be rewritten initially.

### 8.3 Client

`ClientExchange::Impl` takes ownership of `Connection::Impl` and reuses:

- `recv_more()`;
- `compact_input()`, but only when no returned view aliases the input;
- `send_bytes()` and TLS output flushing;
- `ResponseParser` and its interim-response handling;
- response keep-alive flags and connection validity checks.

Split the current `receive_response()` internally into:

1. read and validate a final response head;
2. either buffer the body through the old path, or expose streaming body reads.

Similarly, split request serialization into head serialization and body transmission. Existing `send()`, `receive()`, and `pipeline()` keep their current behavior.

---

## 9. Backward compatibility

The proposal is additive:

- No existing public method is removed or changed.
- The buffered parser remains the default.
- `Request`, `Response`, and `ClientRequest` remain value types with in-memory bodies.
- `Router` continues to work through `HttpServer::serve(router)`.
- `BodySource`, file responses, response compression of memory bodies, and client connection pooling remain unchanged.
- The buffered hot path gains at most a mode check; streaming virtual calls and decoder state are not instantiated for it.
- No body-sized compatibility buffer is created behind the streaming API.

Streaming router dispatch and automatic return of streaming connections to the `Client` idle pool should be separate additions, not hidden whole-body adapters.

---

## 10. Rejected alternatives

### Add `BodyReader` directly to `Request` / `Response`

Rejected because it gives one type two incompatible ownership and completion contracts. It would also affect `const Request&` handlers, `take_request()`, `Router`, response values returned by the client, and parser reset lifetimes.

### Run the existing server handler at `Step::Head`

Rejected because every existing handler expects `request.body` to be complete. A separate `serve_streaming` entry point makes the semantic change explicit.

### Use a channel and a second fiber for every body

Rejected as the default design. It adds scheduling, queue-capacity, cancellation, and deadlock complexity. Direct borrowing already supplies backpressure: the fiber performing `read()` or `write()` suspends on effio when necessary.

### Replace `BodySource` with the new reader/writer types

Rejected for compatibility. `BodySource` is a useful pull producer and can be forwarded to a `BodyWriter` with a short loop.

### Return a fully buffered compatibility response on errors

Rejected. Once streaming begins, attempting to reconstruct a complete body would violate bounded memory and may be impossible after malformed framing or EOF.

---

## 11. Recommended implementation sequence

1. **Streaming parser core**
   - Extract `detail::BodyReader::read_one`.
   - Preserve all existing parser tests unchanged.
   - Add cumulative byte accounting independent of buffered size.
   - Add split-input tests for every byte boundary, chunk extensions, trailers, and EOF.

2. **Client streaming responses**
   - Add `ClientExchange` and the buffered-request `start_streaming` overload.
   - Support Content-Length, chunked, close-delimited, HEAD/204/304, TLS, and connection return.
   - Add incremental content decoding before advertising streaming as compatible with the default compression option.
   - This is the smallest useful public slice and immediately enables bounded-memory downloads.

3. **Client streaming uploads**
   - Add `BodyWriter`, fixed-length and chunked framing, write backpressure, and `Expect: 100-continue`.
   - Test early final responses and connection non-reuse after an incomplete upload.

4. **Server streaming exchanges**
   - Add `serve_streaming`, request readers, and response writers.
   - Preserve automatic Date/Server/Connection behavior and existing parse-error status mapping.
   - Reuse the response writer's bounded output machinery without changing the old response paths.

5. **Optional follow-ups**
   - Streaming router handler registration.
   - Pool-aware client streaming convenience methods.
   - Explicit incremental outgoing compression.
   - Adapters between `BodySource` and `BodyWriter`.

Validation at each stage should include `ctest -V`, sanitizer runs, large-body tests with small buffers, slow-reader/backpressure tests, cancellation during reads and writes, TLS, decompression-limit tests, and reuse of a connection after complete and drained bodies.

---

## Open questions

These do not block the core design:

1. Should outbound trailer support be in the first release, or should `write_trailer()` initially return `ENOTSUP`?
2. Is a pooled `Client::start_streaming(url, ...)` convenience API worth the additional pool-lifetime machinery, or is explicit `Connection` ownership sufficient?
3. Should streaming routes use a separate `StreamingRouter`, or should `Router` gain a second handler type and dispatch method?
4. Should explicit streaming response compression be added to `BodyWriterOptions`, or remain application-provided as it is for current file/`BodySource` responses?

No implementation handoff is implied by this proposal; the first decision to review is the scoped-exchange API and its connection-reuse rules.