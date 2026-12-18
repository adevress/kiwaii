// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Incremental, non-blocking HTTP/1.1 message parsers (RFC 9112).
///
/// Both parsers are fed arbitrary chunks of bytes and report one step per
/// call, so they fit an asynchronous reactor: RequestParser on the server
/// side, ResponseParser on the client side. Pipelining is supported by
/// calling reset() and feed() again on the returned rest.
///
/// The header section of each message is accumulated into a HeadersWriter and,
/// once complete, parsed into the message's HeadersReader.

#include <bitset>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <kiwaii/http/message.hpp>

namespace kiwaii::http {

/// Maximum number of header fields accepted in one header section (a head with
/// more fields fails with HeaderTooLarge). Bounds the per-field scans of the
/// framing logic against CPU amplification with thousands of tiny fields.
inline constexpr std::uint64_t max_header_fields = 512;

/// Maximum number of trailer fields accepted after a chunked body. This is a
/// hard protocol limit shared by request and response parsers.
inline constexpr std::uint64_t max_trailer_fields = 1024;

/// Why parsing failed. status_for_error maps each value to the HTTP status a
/// server must answer with (RFC 9112 sections 2.3, 6, 15).
enum class ParseError : std::uint8_t {
  None = 0,
  BadRequestLine,             // 400: malformed request-line
  UnsupportedMethod,          // 501: method not recognized by the parser
  BadStatusLine,              // client side only: malformed status-line
  BadHeader,                  // 400: malformed header field (incl. obs-fold)
  HeaderTooLarge,             // 431: request-line + header section over the limit
  VersionNotSupported,        // 505: major version other than 1
  ConflictingFraming,         // 400: Transfer-Encoding and Content-Length together, or request TE without final chunked
  UnsupportedTransferCoding,  // 501: transfer coding other than chunked
  BadContentLength,           // 400: invalid or conflicting Content-Length values
  MissingHost,                // 400: HTTP/1.1 request without exactly one Host field
  BadChunk,                   // 400: malformed chunked body
  BodyTooLarge,               // 413: decoded body over max_body_size
  UnsupportedContentEncoding, // 415: request Content-Encoding not understood
  UnexpectedEof,              // client side only: connection closed mid-message
};

/// HTTP status a server must answer with for a given parse error.
[[nodiscard]] Status status_for_error(ParseError error);
/// Short human readable description of a parse error.
[[nodiscard]] std::string_view text_for_error(ParseError error);

namespace detail {

/// RFC 9110 section 5.6.2 token characters.
[[nodiscard]] bool is_token_char(char c);
/// True when s is a non-empty token (e.g. a method or a header field name).
[[nodiscard]] bool is_token(std::string_view s);
/// True for a valid field-value character: VCHAR, SP, HTAB or obs-text.
[[nodiscard]] bool is_field_value_char(char c);

/// Parses one header field line (line terminator already stripped) and appends
/// it to the builder. obs-fold (line starting with SP/HTAB) is rejected, as
/// allowed by RFC 9112 section 5.2. Returns ParseError::None on success.
[[nodiscard]] ParseError parse_header_line(std::string_view line, HeadersWriter& headers);

/// Parses an HTTP version token "HTTP/x.y". Returns nullopt when malformed;
/// major_unsupported is set when the major version is not 1.
[[nodiscard]] std::optional<Version> parse_version_token(std::string_view token, bool& major_unsupported);

/// Shared incremental reader for message bodies (Content-Length, chunked,
/// read-until-close). Used by both parsers.
class BodyReader {
public:
  enum class Framing : std::uint8_t { None, ContentLength, Chunked, UntilClose };
  enum class Step : std::uint8_t { NeedMore, Complete, Error };

  explicit BodyReader(std::pmr::memory_resource* resource = std::pmr::get_default_resource())
      : resource_(resource), body_(resource), line_(resource) {}

  void start(Framing framing, std::uint64_t content_length);

  /// Consumes input starting at pos (advanced on return). On Complete, body()
  /// holds the decoded body; trailer fields of a chunked body are appended to
  /// trailer_sink when it is not null (framing fields are skipped).
  /// max_trailer_bytes bounds the trailer section of a chunked body
  /// cumulatively (0 = unlimited); over it a HeaderTooLarge error is reported.
  Step feed(std::string_view data, std::uint64_t& pos, std::uint64_t max_body_size, ParseError& error,
            HeadersWriter* trailer_sink, std::uint64_t max_trailer_bytes);

  /// Completes a read-until-close body when the peer closed the connection.
  [[nodiscard]] Step feed_eof(ParseError& error);

  [[nodiscard]] const std::pmr::string& body() const { return body_; }
  /// Moves the decoded body out in O(1) and leaves the reader's buffer empty.
  [[nodiscard]] std::pmr::string take_body() {
    std::pmr::string taken{resource_};
    taken.swap(body_);
    return taken;
  }
  [[nodiscard]] Framing framing() const { return framing_; }
  /// Declared Content-Length that remains to be read (0 for other framings).
  [[nodiscard]] std::uint64_t remaining() const { return remaining_; }

private:
  enum class CState : std::uint8_t { Size, Data, DataEnd, DataEndLf, Trailers };

  bool append(std::string_view chunk, std::uint64_t max_body_size, ParseError& error);

  Framing framing_ = Framing::None;
  std::uint64_t remaining_ = 0;
  std::pmr::memory_resource* resource_ = nullptr;
  std::pmr::string body_;
  CState cstate_ = CState::Size;
  std::pmr::string line_;
  std::uint64_t chunk_remaining_ = 0;
  std::uint64_t trailer_bytes_ = 0;
  std::uint64_t trailer_fields_ = 0;
  std::uint64_t chunk_overhead_bytes_ = 0;
};

} // namespace detail

/// Incremental parser for HTTP/1.1 requests (server side).
///
/// feed() consumes as much of the input as possible and reports one step:
/// - Step::Head: the request-line and header section are parsed (request() is
///   valid, framing() tells how the body is framed); the body has not been
///   consumed yet. This is where a server sends "100 Continue".
/// - Step::Message: a whole request, body included, is available in request().
/// - Step::NeedMore / Step::Error: as expected.
///
/// rest always holds the unconsumed input. For pipelined requests, call
/// reset() then feed(rest) again after each Step::Message.
class RequestParser {
public:
  using Framing = detail::BodyReader::Framing;
  enum class Step : std::uint8_t { NeedMore, Head, Message, Error };

  struct FeedResult {
    Step step = Step::NeedMore;
    std::string_view rest{}; // unconsumed input
    ParseError error = ParseError::None;
  };

  /// max_header_size bounds the request-line + header section of each request
  /// (default 64 KiB); max_body_size bounds the decoded body (0 = unlimited).
  /// resource backs the parsed request fields (target, headers, body);
  /// scratch_resource backs the transient header accumulation (defaults to
  /// resource).
  RequestParser(std::uint64_t max_header_size, std::uint64_t max_body_size = 0,
                std::pmr::memory_resource* resource = std::pmr::get_default_resource(),
                std::pmr::memory_resource* scratch_resource = nullptr)
      : max_header_size_(max_header_size), initial_max_body_size_(max_body_size), max_body_size_(max_body_size),
        resource_(resource), scratch_resource_(scratch_resource != nullptr ? scratch_resource : resource),
        request_(resource), body_reader_(resource), line_(resource), head_writer_(scratch_resource_),
        trailers_writer_(scratch_resource_) {}

  [[nodiscard]] FeedResult feed(std::string_view data);
  /// The parsed request; valid from Step::Head on, complete at Step::Message.
  [[nodiscard]] const Request& request() const { return request_; }
  /// Moves the parsed request out of the parser; call reset() before feeding
  /// the next request. Use this instead of copying request().
  [[nodiscard]] Request take_request() { return std::move(request_); }
  /// Framing of the body being read (valid from Step::Head on).
  [[nodiscard]] Framing framing() const { return body_reader_.framing(); }
  /// Declared Content-Length of the body being read (0 when framed otherwise).
  /// Valid from Step::Head on, i.e. before any body byte is consumed.
  [[nodiscard]] std::uint64_t content_length() const { return body_reader_.remaining(); }
  /// Overrides the body limit of the request currently being read (e.g. from a
  /// per-route policy once the head is parsed). reset() restores the limit the
  /// parser was constructed with.
  void set_max_body_size(std::uint64_t max_body_size) { max_body_size_ = max_body_size; }
  /// True while the request head is still being accumulated.
  [[nodiscard]] bool head_pending() const { return state_ == State::Head; }
  /// Bytes of the current request head received so far (0 = nothing yet).
  [[nodiscard]] std::uint64_t head_bytes() const { return head_size_; }
  /// Bytes of the body buffered so far.
  [[nodiscard]] std::uint64_t body_bytes() const { return static_cast<std::uint64_t>(body_reader_.body().size()); }
  /// Prepares the parser for the next request on the same connection.
  void reset();

private:
  enum class State : std::uint8_t { Head, Body, Done, Error };

  [[nodiscard]] ParseError parse_request_line(std::string_view line);
  [[nodiscard]] ParseError validate_head();
  /// Finalizes the accumulated trailer fields into request_.trailers.
  [[nodiscard]] ParseError finish_trailers();

  std::uint64_t max_header_size_;
  std::uint64_t initial_max_body_size_;
  std::uint64_t max_body_size_;
  std::pmr::memory_resource* resource_;
  std::pmr::memory_resource* scratch_resource_;
  State state_ = State::Head;
  ParseError sticky_error_ = ParseError::None;
  Request request_;
  detail::BodyReader body_reader_;
  std::pmr::string line_; // accumulator for a head line split across feeds
  HeadersWriter head_writer_;
  HeadersWriter trailers_writer_;
  std::uint64_t head_size_ = 0;
  std::uint32_t header_count_ = 0;
  bool request_line_parsed_ = false;
};

/// Incremental parser for HTTP/1.1 responses (client side).
///
/// Same contract as RequestParser, plus:
/// - Step::Interim: a 1xx response (other than 101) was parsed; the parser is
///   already reset for the next response, keep feeding rest.
/// - feed_eof() completes a read-until-close body when the peer closes.
class ResponseParser {
public:
  using Framing = detail::BodyReader::Framing;
  enum class Step : std::uint8_t { NeedMore, Message, Interim, Error };

  struct FeedResult {
    Step step = Step::NeedMore;
    std::string_view rest{};
    ParseError error = ParseError::None;
  };

  ResponseParser(std::uint64_t max_header_size, std::uint64_t max_body_size = 0, bool head_request = false,
                 std::pmr::memory_resource* resource = std::pmr::get_default_resource(),
                 std::pmr::memory_resource* scratch_resource = nullptr)
      : max_header_size_(max_header_size), max_body_size_(max_body_size), resource_(resource),
        scratch_resource_(scratch_resource != nullptr ? scratch_resource : resource), response_(resource),
        body_reader_(resource), line_(resource), head_writer_(scratch_resource_, 4),
        trailers_writer_(scratch_resource_, 4) {
    flags_.set(k_head_request, head_request);
  }

  [[nodiscard]] FeedResult feed(std::string_view data);
  /// Signals that the peer closed the connection (end of a read-until-close body).
  [[nodiscard]] FeedResult feed_eof();
  /// The parsed response; valid at Step::Message / Step::Interim.
  [[nodiscard]] const Response& response() const { return response_; }
  /// Moves the parsed response out of the parser; call reset() (or keep feeding
  /// after an interim response) before the next one. Use this instead of
  /// copying response().
  [[nodiscard]] Response take_response() { return std::move(response_); }
  [[nodiscard]] Framing framing() const { return body_reader_.framing(); }
  /// Whether the corresponding request was a HEAD (no response body expected).
  void set_head_request(bool head_request) { flags_.set(k_head_request, head_request); }
  /// Prepares the parser for the next response on the same connection.
  void reset();

private:
  enum class State : std::uint8_t { Head, Body, Done, Error };

  [[nodiscard]] ParseError parse_status_line(std::string_view line);
  [[nodiscard]] ParseError validate_head();
  /// Finalizes the accumulated trailer fields into response_.trailers.
  [[nodiscard]] ParseError finish_trailers();
  void reset_head();

  /// Flag bit positions packed in a std::bitset (no multiple bool members).
  static constexpr std::size_t k_head_request = 0;
  static constexpr std::size_t k_status_line_parsed = 1;
  using Flags = std::bitset<2>;

  std::uint64_t max_header_size_;
  std::uint64_t max_body_size_;
  std::pmr::memory_resource* resource_;
  std::pmr::memory_resource* scratch_resource_;
  State state_ = State::Head;
  ParseError sticky_error_ = ParseError::None;
  Response response_;
  detail::BodyReader body_reader_;
  std::pmr::string line_; // accumulator for a head line split across feeds
  HeadersWriter head_writer_;
  HeadersWriter trailers_writer_;
  std::uint64_t head_size_ = 0;
  std::uint32_t header_count_ = 0;
  std::uint32_t interim_count_ = 0;
  Flags flags_{};
};

} // namespace kiwaii::http
