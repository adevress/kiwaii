// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Core HTTP/1.1 message types: Version, Status, the received messages
/// (Request / Response) whose header sections are parsed into a HeadersReader,
/// the messages being sent (ClientRequestBuilder / ServerResponseBuilder) whose header
/// sections are built with a HeadersWriter, and the helpers that derive message
/// semantics (keep-alive, framing, serialization).

#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/result.hpp>

#include <kiwaii/http/headers.hpp>
#include <kiwaii/http/url.hpp>

namespace kiwaii::http {

/// HTTP version of a message.
enum class Version : std::uint8_t { Http10, Http11 };

/// "HTTP/1.1" / "HTTP/1.0" wire representation.
[[nodiscard]] constexpr std::string_view to_string(Version version) {
  return version == Version::Http11 ? std::string_view{"HTTP/1.1"} : std::string_view{"HTTP/1.0"};
}

/// Well-known HTTP status codes (RFC 9110 section 15). Any other 3-digit code
/// can be produced with static_cast<Status>(code).
enum class Status : std::uint16_t {
  Continue = 100,
  SwitchingProtocols = 101,
  Processing = 102,
  Ok = 200,
  Created = 201,
  Accepted = 202,
  NonAuthoritativeInformation = 203,
  NoContent = 204,
  ResetContent = 205,
  PartialContent = 206,
  MultipleChoices = 300,
  MovedPermanently = 301,
  Found = 302,
  SeeOther = 303,
  NotModified = 304,
  TemporaryRedirect = 307,
  PermanentRedirect = 308,
  BadRequest = 400,
  Unauthorized = 401,
  PaymentRequired = 402,
  Forbidden = 403,
  NotFound = 404,
  MethodNotAllowed = 405,
  NotAcceptable = 406,
  ProxyAuthenticationRequired = 407,
  RequestTimeout = 408,
  Conflict = 409,
  Gone = 410,
  LengthRequired = 411,
  PreconditionFailed = 412,
  PayloadTooLarge = 413,
  UriTooLong = 414,
  UnsupportedMediaType = 415,
  RangeNotSatisfiable = 416,
  ExpectationFailed = 417,
  ImATeapot = 418,
  MisdirectedRequest = 421,
  UpgradeRequired = 426,
  TooManyRequests = 429,
  RequestHeaderFieldsTooLarge = 431,
  UnavailableForLegalReasons = 451,
  InternalServerError = 500,
  NotImplemented = 501,
  BadGateway = 502,
  ServiceUnavailable = 503,
  GatewayTimeout = 504,
  HttpVersionNotSupported = 505,
};

/// Numeric status code.
[[nodiscard]] constexpr std::uint16_t value(Status status) noexcept { return static_cast<std::uint16_t>(status); }

/// Standard reason phrase of a status code (empty for unknown codes).
[[nodiscard]] std::string_view reason_phrase(Status status);

/// True for 1xx status codes.
[[nodiscard]] constexpr bool is_informational(Status status) noexcept {
  const std::uint16_t v = value(status);
  return v >= 100 && v < 200;
}
/// True when a response with this status MUST NOT carry a body (1xx, 204, 304; RFC 9110 section 8.4/15).
[[nodiscard]] constexpr bool body_forbidden(Status status) noexcept {
  const std::uint16_t v = value(status);
  return (v >= 100 && v < 200) || v == 204 || v == 304;
}
/// True when a response with this status MUST NOT carry a Content-Length (1xx, 204; RFC 9110 section 8.6).
[[nodiscard]] constexpr bool content_length_forbidden(Status status) noexcept {
  const std::uint16_t v = value(status);
  return (v >= 100 && v < 200) || v == 204;
}

/// HTTP request methods.
///
/// Covers the core HTTP methods (RFC 9110 section 9), PATCH (RFC 5789) and the
/// WebDAV family: WebDAV (RFC 4918), ACL (RFC 3744), CalDAV (RFC 4791) and
/// SEARCH (RFC 5323). The enum is closed: parse_method returns nullopt for any
/// other (extension) method token.
enum class Method : std::uint8_t {
  Get = 0,
  Head,
  Post,
  Put,
  Delete,
  Connect,
  Options,
  Trace,
  Patch,
  // WebDAV (RFC 4918)
  Propfind,
  Proppatch,
  Mkcol,
  Copy,
  Move,
  Lock,
  Unlock,
  // WebDAV ACL (RFC 3744)
  Acl,
  // CalDAV (RFC 4791)
  Mkcalendar,
  // SEARCH (RFC 5323)
  Search,
};

/// Wire token of a method ("GET", "PROPFIND", ...).
[[nodiscard]] std::string_view to_string(Method method);
/// Parses a method token (case-sensitive, RFC 9110 section 9.1); nullopt when unrecognized.
[[nodiscard]] std::optional<Method> parse_method(std::string_view token);

/// True when the comma-separated Connection header value contains the "close" token.
[[nodiscard]] bool connection_has_close(std::string_view connection_header);
/// True when the comma-separated Connection header value contains the "keep-alive" token.
[[nodiscard]] bool connection_has_keep_alive(std::string_view connection_header);
/// Keep-alive semantics of a message (RFC 9112 section 9.3): HTTP/1.1 defaults to
/// keep-alive unless "close" is present, HTTP/1.0 defaults to close unless
/// "keep-alive" is present.
[[nodiscard]] bool keep_alive_for(Version version, std::string_view connection_header);

/// An HTTP request received by a server: its header section is parsed into a
/// HeadersReader, its body is a std::pmr string.
struct Request {
  Method method = Method::Get;
  std::pmr::string target; // request-target, origin-form ("/path?query")
  Version version = Version::Http11;
  HeadersReader headers;
  /// Trailer fields of a chunked body (empty otherwise).
  HeadersReader trailers;
  std::pmr::string body;

  Request() = default;
  /// Constructs an empty request whose fields are allocated with resource.
  explicit Request(std::pmr::memory_resource* resource) : target(resource), body(resource) {}

  /// First header value with the given name, if any.
  [[nodiscard]] std::optional<std::string_view> header(std::string_view name) const { return headers.get(name); }
  /// Path component of the target (everything before '?').
  [[nodiscard]] std::string_view path() const;
  /// Query component of the target (after '?', empty when absent).
  [[nodiscard]] std::string_view query() const;
  /// Parsed Content-Length header, if present and valid.
  [[nodiscard]] std::optional<std::uint64_t> content_length() const;
  /// True when Transfer-Encoding: chunked is present.
  [[nodiscard]] bool chunked() const;
  /// Keep-alive semantics of this request.
  [[nodiscard]] bool keep_alive() const {
    return keep_alive_for(version, header(header_names::connection).value_or(""));
  }
  /// True when the request carries "Expect: 100-continue".
  [[nodiscard]] bool expect_continue() const;
};

/// An HTTP response received by a client: its header section is parsed into a
/// HeadersReader, its body is a std::pmr string.
struct Response {
  Status status = Status::Ok;
  Version version = Version::Http11;
  HeadersReader headers;
  /// Trailer fields of a chunked body (empty otherwise).
  HeadersReader trailers;
  std::pmr::string body;

  Response() = default;
  /// Constructs an empty response whose fields are allocated with resource.
  explicit Response(std::pmr::memory_resource* resource) : body(resource) {}

  /// First header value with the given name, if any.
  [[nodiscard]] std::optional<std::string_view> header(std::string_view name) const { return headers.get(name); }
  /// Keep-alive semantics of this response.
  [[nodiscard]] bool keep_alive() const {
    return keep_alive_for(version, header(header_names::connection).value_or(""));
  }
};

/// Pull-based request or response body source.
///
/// next() is a direct-style call: it may suspend the connection fiber through
/// dojio::effio (file or network I/O). The returned span stays valid until the
/// next call to next() or the destruction of the source. Returning an empty
/// span ends the body. A source whose size() is known is framed with
/// Content-Length; otherwise the message uses chunked transfer encoding.
class BodySource {
public:
  BodySource() = default;
  BodySource(const BodySource&) = delete;
  BodySource& operator=(const BodySource&) = delete;
  virtual ~BodySource() = default;

  /// Produces the next chunk of body bytes, an empty span at end of body, or an
  /// error.
  [[nodiscard]] virtual dojio::Result<std::span<std::byte>> next() = 0;
  /// Total body length when known in advance.
  [[nodiscard]] virtual std::optional<std::uint64_t> size() const noexcept { return std::nullopt; }
};

/// File descriptor range streamed as a message body. Ownership of descriptor is
/// transferred to the message builder; the transport closes it after sending or
/// on failure.
struct MessageFileBody {
  dojio::FileDescriptor descriptor{-1};
  /// Byte offset in the file where the body starts.
  std::uint64_t offset = 0;
  /// Number of bytes to stream.
  std::uint64_t size = 0;
};

/// Body of a message being built for sending: in-memory string or bytes, file
/// range, or pull-based producer (owned).
using MessageBody =
    std::variant<std::pmr::string, std::pmr::vector<std::byte>, MessageFileBody, dojio::BoxPtr<BodySource>>;

/// An HTTP request being sent by a client: its URL, header section and body
/// are built with this type and serialized by serialize_request().
struct ClientRequestBuilder {
  using FileBody = MessageFileBody;
  using Body = MessageBody;

  Url url;
  Method method = Method::Get;
  Version version = Version::Http11;
  HeadersWriter headers;
  Body body;

  ClientRequestBuilder() = default;
  /// Constructs an empty request whose fields are allocated with resource.
  explicit ClientRequestBuilder(std::pmr::memory_resource* resource)
      : url(resource), headers(resource), body(std::in_place_type<std::pmr::string>, resource) {}

  /// First header value with the given name, if any.
  [[nodiscard]] std::optional<std::string_view> header(std::string_view name) const { return headers.get(name); }
  /// True when the request carries "Expect: 100-continue".
  [[nodiscard]] bool expect_continue() const;
};

/// An HTTP response being sent by a server: its header section is built with a
/// HeadersWriter and its body is streamed or buffered according to Body.
struct ServerResponseBuilder {
  using FileBody = MessageFileBody;
  using Body = MessageBody;

  Status status = Status::Ok;
  Version version = Version::Http11;
  HeadersWriter headers;
  Body body;

  ServerResponseBuilder() = default;
  /// Constructs an empty response whose fields are allocated with resource.
  explicit ServerResponseBuilder(std::pmr::memory_resource* resource)
      : headers(resource), body(std::in_place_type<std::pmr::string>, resource) {}

  /// First header value with the given name, if any.
  [[nodiscard]] std::optional<std::string_view> header(std::string_view name) const { return headers.get(name); }

  /// Builds a response with a text body and Content-Type header.
  [[nodiscard]] static ServerResponseBuilder
  text(Status status_code, std::string_view payload, std::string_view content_type = "text/plain; charset=utf-8",
       std::pmr::memory_resource* resource = std::pmr::get_default_resource()) {
    ServerResponseBuilder response{resource};
    response.status = status_code;
    response.headers.set(header_names::content_type, content_type);
    response.body.emplace<std::pmr::string>(resource).assign(payload.data(), payload.size());
    return response;
  }

  /// Builds a response with an application/json body.
  [[nodiscard]] static ServerResponseBuilder
  json(Status status_code, std::string_view payload,
       std::pmr::memory_resource* resource = std::pmr::get_default_resource()) {
    return text(status_code, payload, "application/json; charset=utf-8", resource);
  }

  /// Builds an empty response with the given status code.
  [[nodiscard]] static ServerResponseBuilder
  empty(Status status_code, std::pmr::memory_resource* resource = std::pmr::get_default_resource()) {
    ServerResponseBuilder response{resource};
    response.status = status_code;
    return response;
  }
};

/// Automatic defaults filled by a client engine when the request does not
/// carry the corresponding field.
struct ClientRequestDefaults {
  std::string_view host{};
  std::string_view user_agent{};
  bool accept_encoding = false;
  bool keep_alive = false;
};

namespace detail {

/// Known size of a message body, or nullopt when produced by a streaming source
/// of unknown length.
[[nodiscard]] std::optional<std::uint64_t> message_body_size(const MessageBody& body);

/// Framing selected when serializing a client request head.
struct RequestFraming {
  bool chunked = false;
};

/// Serializes the request line and header fields (without the body) to out,
/// filling missing defaults. body_size is the known body length or nullopt when
/// unknown; unknown lengths select chunked transfer encoding unless the caller
/// already provided a framing field. Returns the body framing selected.
[[nodiscard]] RequestFraming serialize_request_head_into(std::string& out, const ClientRequestBuilder& request,
                                                         const ClientRequestDefaults& defaults,
                                                         std::optional<std::uint64_t> body_size);

} // namespace detail

/// Serializes a client request (request-line, header fields, body) to wire
/// format, filling missing defaults (Host, User-Agent, Accept-Encoding, and
/// Connection: keep-alive). A Content-Length field is added when the body size
/// is known and no framing header is present; otherwise chunked transfer
/// encoding is used.
[[nodiscard]] std::string serialize_request(const ClientRequestBuilder& request, const ClientRequestDefaults& defaults);

/// Appends the wire form of request (with defaults) to out, avoiding a temporary
/// string on the client hot path.
void serialize_request_into(std::string& out, const ClientRequestBuilder& request,
                            const ClientRequestDefaults& defaults);

/// Serializes a client request without default fields.
[[nodiscard]] std::string serialize_request(const ClientRequestBuilder& request);

/// Current time as an IMF-fixdate (RFC 9110 section 5.6.7), e.g. "Sun, 06 Nov 1994 08:49:37 GMT".
[[nodiscard]] std::string http_date_now();

} // namespace kiwaii::http
