#include <kiwaii/http/parser.hpp>

#include <array>
#include <charconv>
#include <span>
#include <vector>

namespace kiwaii::http {

Status status_for_error(ParseError error) {
  switch (error) {
  case ParseError::HeaderTooLarge:
    return Status::RequestHeaderFieldsTooLarge;
  case ParseError::VersionNotSupported:
    return Status::HttpVersionNotSupported;
  case ParseError::UnsupportedTransferCoding:
  case ParseError::UnsupportedMethod:
    return Status::NotImplemented;
  case ParseError::BodyTooLarge:
    return Status::PayloadTooLarge;
  case ParseError::UnsupportedContentEncoding:
    return Status::UnsupportedMediaType;
  case ParseError::None:
  case ParseError::BadRequestLine:
  case ParseError::BadStatusLine:
  case ParseError::BadHeader:
  case ParseError::ConflictingFraming:
  case ParseError::BadContentLength:
  case ParseError::MissingHost:
  case ParseError::BadChunk:
  case ParseError::UnexpectedEof:
  default:
    return Status::BadRequest;
  }
}

std::string_view text_for_error(ParseError error) {
  switch (error) {
  case ParseError::BadRequestLine:
    return "malformed request-line";
  case ParseError::UnsupportedMethod:
    return "unsupported request method";
  case ParseError::BadStatusLine:
    return "malformed status-line";
  case ParseError::BadHeader:
    return "malformed header field";
  case ParseError::HeaderTooLarge:
    return "request head exceeds the configured size limit";
  case ParseError::VersionNotSupported:
    return "HTTP major version not supported";
  case ParseError::ConflictingFraming:
    return "conflicting Transfer-Encoding / Content-Length";
  case ParseError::UnsupportedTransferCoding:
    return "unsupported transfer coding";
  case ParseError::BadContentLength:
    return "invalid or conflicting Content-Length";
  case ParseError::MissingHost:
    return "missing or duplicated Host header field";
  case ParseError::BadChunk:
    return "malformed chunked body";
  case ParseError::BodyTooLarge:
    return "message body exceeds the configured size limit";
  case ParseError::UnsupportedContentEncoding:
    return "unsupported content encoding";
  case ParseError::UnexpectedEof:
    return "connection closed before the message was complete";
  case ParseError::None:
  default:
    return "parse error";
  }
}

namespace detail {

/// Replaces a pmr string with a fresh empty one, swapping its buffer out so a
/// monotonic arena can be released safely afterwards (a plain assignment to a
/// small/empty string would keep the old buffer pointer).
void reset_pmr_string(std::pmr::string& value, std::pmr::memory_resource* resource) {
  std::pmr::string fresh{resource};
  value.swap(fresh);
}

/// Longest accepted chunk-size / trailer line; longer is a BadChunk error.
inline constexpr std::uint64_t k_max_chunk_line = 16 * 1024;

constexpr std::array<bool, 256> make_token_table() noexcept {
  std::array<bool, 256> table{};
  for (std::size_t i = 0; i < table.size(); i += 1) {
    const char c = static_cast<char>(static_cast<unsigned char>(i));
    table[i] = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '!' || c == '#' ||
               c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' ||
               c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
  }
  return table;
}

constexpr std::array<bool, 256> k_token_table = make_token_table();

bool is_token_char(char c) { return k_token_table[static_cast<unsigned char>(c)]; }

bool is_token(std::string_view s) {
  if (s.empty()) {
    return false;
  }
  for (const char c : s) {
    if (!is_token_char(c)) {
      return false;
    }
  }
  return true;
}

bool is_field_value_char(char c) {
  const auto u = static_cast<unsigned char>(c);
  return c == '\t' || c == ' ' || (u >= 0x21 && u <= 0x7E) || u >= 0x80;
}

ParseError parse_header_line(std::string_view line, HeadersWriter& headers) {
  // obs-fold (line starting with SP/HTAB) is rejected, as RFC 9112 section 5.2 allows
  if (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
    return ParseError::BadHeader;
  }
  const auto colon = line.find(':');
  if (colon == std::string_view::npos || colon == 0) {
    return ParseError::BadHeader;
  }
  const std::string_view name = line.substr(0, colon);
  if (!is_token(name)) {
    return ParseError::BadHeader;
  }
  std::string_view value = line.substr(colon + 1);
  while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
    value.remove_prefix(1);
  }
  while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
    value.remove_suffix(1);
  }
  for (const char c : value) {
    if (!is_field_value_char(c)) {
      return ParseError::BadHeader;
    }
  }
  // append: the parser preserves repeated fields so finalize() can reject the
  // ambiguous duplicate (a HeadersReader would otherwise hide one of them)
  headers.append(name, value);
  return ParseError::None;
}

std::optional<Version> parse_version_token(std::string_view token, bool& major_unsupported) {
  major_unsupported = false;
  if (token.size() != 8 || token.substr(0, 5) != "HTTP/") {
    return std::nullopt;
  }
  const char major = token[5];
  const char minor = token[7];
  if (token[6] != '.' || major < '0' || major > '9' || minor < '0' || minor > '9') {
    return std::nullopt;
  }
  if (major != '1') {
    major_unsupported = true;
    return std::nullopt;
  }
  return minor == '0' ? Version::Http10 : Version::Http11;
}

namespace {

[[nodiscard]] std::vector<std::string_view> split_commas(std::string_view value) {
  std::vector<std::string_view> out;
  std::uint64_t start = 0;
  const std::uint64_t n = static_cast<std::uint64_t>(value.size());
  while (start <= n) {
    const auto comma = value.find(',', static_cast<std::size_t>(start));
    const std::uint64_t end = comma == std::string_view::npos ? n : static_cast<std::uint64_t>(comma);
    std::string_view token = value.substr(static_cast<std::size_t>(start), static_cast<std::size_t>(end - start));
    while (!token.empty() && (token.front() == ' ' || token.front() == '\t')) {
      token.remove_prefix(1);
    }
    while (!token.empty() && (token.back() == ' ' || token.back() == '\t')) {
      token.remove_suffix(1);
    }
    out.push_back(token);
    if (comma == std::string_view::npos) {
      break;
    }
    start = static_cast<std::uint64_t>(comma) + 1;
  }
  return out;
}

[[nodiscard]] bool iequals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::uint64_t i = 0; i < static_cast<std::uint64_t>(a.size()); i += 1) {
    auto ca = static_cast<unsigned char>(a[static_cast<std::size_t>(i)]);
    auto cb = static_cast<unsigned char>(b[static_cast<std::size_t>(i)]);
    if (ca >= 'A' && ca <= 'Z') {
      ca = static_cast<unsigned char>(ca + ('a' - 'A'));
    }
    if (cb >= 'A' && cb <= 'Z') {
      cb = static_cast<unsigned char>(cb + ('a' - 'A'));
    }
    if (ca != cb) {
      return false;
    }
  }
  return true;
}

/// Parses one Content-Length field value (which may contain a comma-separated
/// list of identical lengths) without allocating.
[[nodiscard]] ParseError parse_content_length_entry(std::string_view cl, bool& first, std::uint64_t& out) {
  std::uint64_t start = 0;
  const std::uint64_t n = static_cast<std::uint64_t>(cl.size());
  while (start <= n) {
    const auto comma = cl.find(',', static_cast<std::size_t>(start));
    const std::uint64_t end = comma == std::string_view::npos ? n : static_cast<std::uint64_t>(comma);
    std::string_view part = cl.substr(static_cast<std::size_t>(start), static_cast<std::size_t>(end - start));
    while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) {
      part.remove_prefix(1);
    }
    while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) {
      part.remove_suffix(1);
    }
    if (part.empty()) {
      return ParseError::BadContentLength;
    }
    for (const char c : part) {
      if (c < '0' || c > '9') {
        return ParseError::BadContentLength;
      }
    }
    std::uint64_t value = 0;
    const auto* begin = part.data();
    const auto* last = begin + part.size();
    const auto [ptr, ec] = std::from_chars(begin, last, value, 10);
    if (ec != std::errc{} || ptr != last) {
      return ParseError::BadContentLength;
    }
    if (first) {
      out = value;
      first = false;
    } else if (out != value) {
      return ParseError::BadContentLength;
    }
    if (comma == std::string_view::npos) {
      break;
    }
    start = static_cast<std::uint64_t>(comma) + 1;
  }
  return ParseError::None;
}

/// Extracts the next line (LF-terminated, CR stripped) from data starting at
/// pos. When the line is complete, consumed() reports how many bytes of data
/// were used and line holds a private copy of the line content. When the line
/// is incomplete, the partial bytes are appended to pending and false is returned.
[[nodiscard]] bool next_line(std::string_view data, std::uint64_t& pos, std::pmr::string& pending,
                             std::string_view& line, std::uint64_t& consumed) {
  const auto nl = data.find('\n', static_cast<std::size_t>(pos));
  if (nl == std::string_view::npos) {
    pending.append(data.substr(static_cast<std::size_t>(pos)));
    consumed = static_cast<std::uint64_t>(data.size()) - pos;
    pos = static_cast<std::uint64_t>(data.size());
    return false;
  }
  consumed = static_cast<std::uint64_t>(nl) + 1 - pos;
  if (pending.empty()) {
    std::string_view view = data.substr(static_cast<std::size_t>(pos), nl - static_cast<std::size_t>(pos));
    if (!view.empty() && view.back() == '\r') {
      view.remove_suffix(1);
    }
    line = view;
    pos = static_cast<std::uint64_t>(nl) + 1;
    return true;
  }
  pending.append(data.substr(static_cast<std::size_t>(pos), nl - static_cast<std::size_t>(pos)));
  if (!pending.empty() && pending.back() == '\r') {
    pending.pop_back();
  }
  line = pending;
  pos = static_cast<std::uint64_t>(nl) + 1;
  return true;
}

} // namespace

namespace {

/// Serializes the accumulated header fields and parses them back into a reader
/// whose owned blob is allocated from result_resource (so it outlives the
/// transient scratch the builder used).
[[nodiscard]] dojio::Result<HeadersReader> finalize_reader(HeadersWriter& writer,
                                                           std::pmr::memory_resource* result_resource) {
  if (writer.resource() == result_resource) {
    return HeadersReader::create_from_writer(std::move(writer));
  }
  auto blob = writer.finalize();
  if (!blob.has_value()) {
    return tl::unexpected(blob.error());
  }
  std::pmr::string result_blob{*blob, result_resource};
  return HeadersReader::create(std::move(result_blob));
}

} // namespace

void BodyReader::start(Framing framing, std::uint64_t content_length) {
  framing_ = framing;
  remaining_ = content_length;
  reset_pmr_string(body_, resource_);
  cstate_ = CState::Size;
  reset_pmr_string(line_, resource_);
  chunk_remaining_ = 0;
  trailer_bytes_ = 0;
}

bool BodyReader::append(std::string_view chunk, std::uint64_t max_body_size, ParseError& error) {
  if (max_body_size != 0 &&
      static_cast<std::uint64_t>(body_.size()) + static_cast<std::uint64_t>(chunk.size()) > max_body_size) {
    error = ParseError::BodyTooLarge;
    return false;
  }
  body_.append(chunk);
  return true;
}

BodyReader::Step BodyReader::feed(std::string_view data, std::uint64_t& pos, std::uint64_t max_body_size,
                                  ParseError& error, HeadersWriter* trailer_sink, std::uint64_t max_trailer_bytes) {
  const std::uint64_t n = static_cast<std::uint64_t>(data.size());
  // a zero-length Content-Length body is complete without any input
  if (framing_ == Framing::ContentLength && remaining_ == 0) {
    return Step::Complete;
  }
  while (pos < n) {
    if (framing_ == Framing::None) {
      return Step::Complete;
    }
    if (framing_ == Framing::UntilClose) {
      if (!append(data.substr(static_cast<std::size_t>(pos)), max_body_size, error)) {
        return Step::Error;
      }
      pos = n;
      return Step::NeedMore; // completed by feed_eof()
    }
    if (framing_ == Framing::ContentLength) {
      const std::uint64_t avail = n - pos;
      const std::uint64_t take = remaining_ < avail ? remaining_ : avail;
      if (!append(data.substr(static_cast<std::size_t>(pos), static_cast<std::size_t>(take)), max_body_size, error)) {
        return Step::Error;
      }
      pos += take;
      remaining_ -= take;
      if (remaining_ == 0) {
        return Step::Complete;
      }
      return Step::NeedMore;
    }
    // chunked (RFC 9112 section 7.1)
    switch (cstate_) {
    case CState::Size: {
      std::string_view line;
      std::uint64_t consumed = 0;
      if (!next_line(data, pos, line_, line, consumed)) {
        if (static_cast<std::uint64_t>(line_.size()) > k_max_chunk_line) {
          error = ParseError::BadChunk;
          return Step::Error;
        }
        return Step::NeedMore;
      }
      const auto semi = line.find(';'); // chunk extensions are ignored
      const std::string_view size_str = line.substr(0, semi);
      if (size_str.empty()) {
        error = ParseError::BadChunk;
        return Step::Error;
      }
      std::uint64_t size = 0;
      const auto* begin = size_str.data();
      const auto* end = begin + size_str.size();
      const auto [ptr, ec] = std::from_chars(begin, end, size, 16);
      line_.clear();
      if (ec != std::errc{} || ptr != end) {
        error = ParseError::BadChunk;
        return Step::Error;
      }
      chunk_remaining_ = size;
      cstate_ = size == 0 ? CState::Trailers : CState::Data;
      break;
    }
    case CState::Data: {
      const std::uint64_t avail = n - pos;
      const std::uint64_t take = chunk_remaining_ < avail ? chunk_remaining_ : avail;
      if (!append(data.substr(static_cast<std::size_t>(pos), static_cast<std::size_t>(take)), max_body_size, error)) {
        return Step::Error;
      }
      pos += take;
      chunk_remaining_ -= take;
      if (chunk_remaining_ != 0) {
        return Step::NeedMore;
      }
      cstate_ = CState::DataEnd;
      break;
    }
    case CState::DataEnd: {
      // chunk data must be followed by CRLF (a bare LF is tolerated)
      if (n - pos >= 2) {
        if (data[static_cast<std::size_t>(pos)] == '\r' && data[static_cast<std::size_t>(pos) + 1] == '\n') {
          pos += 2;
          cstate_ = CState::Size;
          break;
        }
        if (data[static_cast<std::size_t>(pos)] == '\n') {
          pos += 1;
          cstate_ = CState::Size;
          break;
        }
        error = ParseError::BadChunk;
        return Step::Error;
      }
      if (n - pos == 1) {
        const char c = data[static_cast<std::size_t>(pos)];
        if (c == '\n') {
          pos += 1;
          cstate_ = CState::Size;
          break;
        }
        if (c == '\r') {
          return Step::NeedMore; // the LF may arrive in the next chunk of input
        }
        error = ParseError::BadChunk;
        return Step::Error;
      }
      return Step::NeedMore;
    }
    case CState::Trailers: {
      std::string_view line;
      std::uint64_t consumed = 0;
      if (!next_line(data, pos, line_, line, consumed)) {
        trailer_bytes_ += consumed;
        if (max_trailer_bytes != 0 && trailer_bytes_ > max_trailer_bytes) {
          error = ParseError::HeaderTooLarge; // unbounded trailers bypass max_header_size otherwise
          return Step::Error;
        }
        if (static_cast<std::uint64_t>(line_.size()) > k_max_chunk_line) {
          error = ParseError::BadChunk;
          return Step::Error;
        }
        return Step::NeedMore;
      }
      // the trailer section counts against the header budget cumulatively, so a
      // peer cannot smuggle an unbounded amount of fields past the per-line limit
      trailer_bytes_ += consumed;
      if (max_trailer_bytes != 0 && trailer_bytes_ > max_trailer_bytes) {
        error = ParseError::HeaderTooLarge;
        return Step::Error;
      }
      if (line.empty()) {
        line_.clear();
        return Step::Complete; // end of the trailer section
      }
      if (trailer_sink != nullptr) {
        // framing / routing fields must not be smuggled through trailers (RFC 9110 section 7.1.2)
        const auto colon = line.find(':');
        const std::string_view name = colon == std::string::npos ? line : line.substr(0, colon);
        const bool forbidden = iequals(name, header_names::content_length) ||
                               iequals(name, header_names::transfer_encoding) || iequals(name, header_names::host);
        if (!forbidden) {
          const ParseError e = parse_header_line(line, *trailer_sink);
          if (e != ParseError::None) {
            error = e;
            return Step::Error;
          }
        }
      }
      line_.clear();
      break;
    }
    }
  }
  if (framing_ == Framing::None || (framing_ == Framing::ContentLength && remaining_ == 0)) {
    return Step::Complete;
  }
  return Step::NeedMore;
}

BodyReader::Step BodyReader::feed_eof(ParseError& error) {
  if (framing_ == Framing::UntilClose) {
    return Step::Complete;
  }
  error = ParseError::UnexpectedEof;
  return Step::Error;
}

} // namespace detail

// ---------------------------------------------------------------- RequestParser

ParseError RequestParser::parse_request_line(std::string_view line) {
  const auto sp1 = line.find(' ');
  if (sp1 == std::string_view::npos) {
    return ParseError::BadRequestLine;
  }
  const auto sp2 = line.find(' ', sp1 + 1);
  if (sp2 == std::string_view::npos || line.find(' ', sp2 + 1) != std::string_view::npos) {
    return ParseError::BadRequestLine;
  }
  const std::string_view method = line.substr(0, sp1);
  const std::string_view target = line.substr(sp1 + 1, sp2 - sp1 - 1);
  const std::string_view version_token = line.substr(sp2 + 1);
  if (!detail::is_token(method) || target.empty()) {
    return ParseError::BadRequestLine;
  }
  for (const char c : target) {
    const auto u = static_cast<unsigned char>(c);
    if (u <= 0x20 || u == 0x7F) {
      return ParseError::BadRequestLine;
    }
  }
  bool major_unsupported = false;
  const auto version = detail::parse_version_token(version_token, major_unsupported);
  if (major_unsupported) {
    return ParseError::VersionNotSupported;
  }
  if (!version.has_value()) {
    return ParseError::BadRequestLine;
  }
  const auto parsed_method = parse_method(method);
  if (!parsed_method.has_value()) {
    return ParseError::UnsupportedMethod; // the Method enum is closed
  }
  request_.method = *parsed_method;
  request_.target.assign(target.data(), target.size());
  request_.version = *version;
  return ParseError::None;
}

ParseError RequestParser::validate_head() {
  // RFC 9112 section 3.2: an HTTP/1.1 request must carry exactly one Host field
  std::uint64_t host_count = 0;
  bool has_te = false;
  bool has_cl = false;
  for (const auto& [name, value] : request_.headers) {
    (void)value;
    if (header_name_equals(name, header_names::host)) {
      host_count += 1;
    } else if (header_name_equals(name, header_names::transfer_encoding)) {
      has_te = true;
    } else if (header_name_equals(name, header_names::content_length)) {
      has_cl = true;
    }
  }
  if (request_.version == Version::Http11 && host_count != 1) {
    return ParseError::MissingHost;
  }
  if (!has_te && !has_cl) {
    body_reader_.start(detail::BodyReader::Framing::None, 0);
    return ParseError::None;
  }
  if (has_te) {
    const auto te_values = request_.headers.get_all(header_names::transfer_encoding);
    // Transfer-Encoding and Content-Length together: reject (request smuggling, RFC 9112 section 6.3)
    if (has_cl) {
      return ParseError::ConflictingFraming;
    }
    std::vector<std::string_view> codings;
    for (const auto& te : te_values) {
      for (const auto& c : detail::split_commas(te)) {
        codings.push_back(c);
      }
    }
    if (codings.empty() || codings.back().empty()) {
      return ParseError::BadHeader;
    }
    // a request Transfer-Encoding must end with chunked, otherwise the body
    // length cannot be determined reliably (RFC 9112 section 6.1)
    bool last_is_chunked = false;
    for (std::uint64_t i = 0; i < static_cast<std::uint64_t>(codings.size()); i += 1) {
      const bool is_chunked = detail::iequals(codings[static_cast<std::size_t>(i)], "chunked");
      if (i + 1 == codings.size()) {
        last_is_chunked = is_chunked;
      } else if (!is_chunked) {
        return ParseError::UnsupportedTransferCoding;
      }
    }
    if (!last_is_chunked) {
      return ParseError::ConflictingFraming;
    }
    body_reader_.start(detail::BodyReader::Framing::Chunked, 0);
    return ParseError::None;
  }
  if (has_cl) {
    bool first = true;
    std::uint64_t length = 0;
    for (const auto& [name, value] : request_.headers) {
      if (!header_name_equals(name, header_names::content_length)) {
        continue;
      }
      const ParseError e = detail::parse_content_length_entry(value, first, length);
      if (e != ParseError::None) {
        return e;
      }
    }
    if (max_body_size_ != 0 && length > max_body_size_) {
      return ParseError::BodyTooLarge;
    }
    body_reader_.start(detail::BodyReader::Framing::ContentLength, length);
    return ParseError::None;
  }
  body_reader_.start(detail::BodyReader::Framing::None, 0);
  return ParseError::None;
}

ParseError RequestParser::finish_trailers() {
  auto reader = detail::finalize_reader(trailers_writer_, resource_);
  if (!reader.has_value()) {
    return ParseError::BadHeader;
  }
  request_.trailers = std::move(*reader);
  trailers_writer_ = HeadersWriter{scratch_resource_};
  return ParseError::None;
}

RequestParser::FeedResult RequestParser::feed(std::string_view data) {
  FeedResult out;
  out.rest = data;
  std::uint64_t pos = 0;
  const std::uint64_t n = static_cast<std::uint64_t>(data.size());
  if (state_ == State::Done) {
    return out; // reset() must be called before the next request
  }
  if (state_ == State::Head) {
    bool head_done = false;
    while (pos < n) {
      std::string_view line;
      std::uint64_t consumed = 0;
      if (!detail::next_line(data, pos, line_, line, consumed)) {
        head_size_ += consumed;
        if (head_size_ > max_header_size_) {
          out.step = Step::Error;
          out.error = ParseError::HeaderTooLarge;
          out.rest = {};
          return out;
        }
        out.step = Step::NeedMore;
        out.rest = {};
        return out;
      }
      head_size_ += consumed;
      if (head_size_ > max_header_size_) {
        out.step = Step::Error;
        out.error = ParseError::HeaderTooLarge;
        out.rest = {};
        return out;
      }
      if (line.empty()) {
        line_.clear();
        if (!request_line_parsed_) {
          continue; // ignore empty lines before the request-line (RFC 9112 section 2.2)
        }
        head_done = true;
        break;
      }
      ParseError e = ParseError::None;
      if (!request_line_parsed_) {
        e = parse_request_line(line);
        if (e == ParseError::None) {
          request_line_parsed_ = true;
        }
      } else {
        e = detail::parse_header_line(line, head_writer_);
      }
      line_.clear();
      if (e != ParseError::None) {
        out.step = Step::Error;
        out.error = e;
        out.rest = {};
        return out;
      }
    }
    if (!head_done) {
      out.step = Step::NeedMore;
      out.rest = {};
      return out;
    }
    // turn the accumulated fields into the message's parsed header reader
    {
      auto reader = detail::finalize_reader(head_writer_, resource_);
      if (!reader.has_value()) {
        out.step = Step::Error;
        out.error = ParseError::BadHeader;
        out.rest = {};
        return out;
      }
      request_.headers = std::move(*reader);
      head_writer_ = HeadersWriter{scratch_resource_};
    }
    const ParseError e = validate_head();
    if (e != ParseError::None) {
      out.step = Step::Error;
      out.error = e;
      out.rest = {};
      return out;
    }
    state_ = State::Body;
    out.rest = data.substr(static_cast<std::size_t>(pos));
    if (body_reader_.framing() == detail::BodyReader::Framing::None) {
      state_ = State::Done;
      request_.body.clear();
      out.step = Step::Message;
      return out;
    }
    out.step = Step::Head; // body still pending; the caller may send 100 Continue
    return out;
  }
  // state_ == State::Body
  ParseError error = ParseError::None;
  const auto step = body_reader_.feed(data, pos, max_body_size_, error, &trailers_writer_, max_header_size_);
  out.rest = data.substr(static_cast<std::size_t>(pos));
  if (step == detail::BodyReader::Step::Error) {
    out.step = Step::Error;
    out.error = error;
    return out;
  }
  if (step == detail::BodyReader::Step::Complete) {
    request_.body = body_reader_.body();
    const ParseError trailer_error = finish_trailers();
    if (trailer_error != ParseError::None) {
      out.step = Step::Error;
      out.error = trailer_error;
      return out;
    }
    state_ = State::Done;
    out.step = Step::Message;
    return out;
  }
  out.step = Step::NeedMore;
  return out;
}

void RequestParser::reset() {
  state_ = State::Head;
  max_body_size_ = initial_max_body_size_; // a per-request limit never leaks to the next request
  request_.method = Method::Get;
  request_.version = Version::Http11;
  detail::reset_pmr_string(request_.target, resource_);
  detail::reset_pmr_string(request_.body, resource_);
  request_.headers = HeadersReader{};
  request_.trailers = HeadersReader{};
  body_reader_.start(detail::BodyReader::Framing::None, 0);
  head_size_ = 0;
  detail::reset_pmr_string(line_, resource_);
  head_writer_ = HeadersWriter{scratch_resource_};
  trailers_writer_ = HeadersWriter{scratch_resource_};
  request_line_parsed_ = false;
}

// ---------------------------------------------------------------- ResponseParser

ParseError ResponseParser::parse_status_line(std::string_view line) {
  const auto sp1 = line.find(' ');
  if (sp1 == std::string_view::npos) {
    return ParseError::BadStatusLine;
  }
  const std::string_view version_token = line.substr(0, sp1);
  bool major_unsupported = false;
  const auto version = detail::parse_version_token(version_token, major_unsupported);
  if (major_unsupported) {
    return ParseError::VersionNotSupported;
  }
  if (!version.has_value()) {
    return ParseError::BadStatusLine;
  }
  const std::string_view rest = line.substr(sp1 + 1);
  const auto sp2 = rest.find(' ');
  const std::string_view code_str = sp2 == std::string_view::npos ? rest : rest.substr(0, sp2);
  const std::string_view reason = sp2 == std::string_view::npos ? std::string_view{} : rest.substr(sp2 + 1);
  if (code_str.size() != 3) {
    return ParseError::BadStatusLine;
  }
  std::uint64_t code = 0;
  const auto* begin = code_str.data();
  const auto* end = begin + code_str.size();
  const auto [ptr, ec] = std::from_chars(begin, end, code, 10);
  if (ec != std::errc{} || ptr != end || code < 100 || code > 599) {
    return ParseError::BadStatusLine;
  }
  for (const char c : reason) {
    if (!detail::is_field_value_char(c)) {
      return ParseError::BadStatusLine;
    }
  }
  response_.version = *version;
  response_.status = static_cast<Status>(static_cast<std::uint16_t>(code));
  // the reason phrase is not stored: kiwaii regenerates it from the status code
  return ParseError::None;
}

ParseError ResponseParser::validate_head() {
  const Status status = response_.status;
  const std::uint16_t code = value(status);
  // framing (RFC 9112 section 6): HEAD responses, 1xx, 204 and 304 have no body
  if (flags_.test(k_head_request) || code == 101 || body_forbidden(status)) {
    body_reader_.start(detail::BodyReader::Framing::None, 0);
    return ParseError::None;
  }
  bool has_te = false;
  bool has_cl = false;
  for (const auto& [name, value] : response_.headers) {
    (void)value;
    if (header_name_equals(name, header_names::transfer_encoding)) {
      has_te = true;
    } else if (header_name_equals(name, header_names::content_length)) {
      has_cl = true;
    }
  }
  if (!has_te && !has_cl) {
    body_reader_.start(detail::BodyReader::Framing::UntilClose, 0);
    return ParseError::None;
  }
  if (has_te) {
    // Transfer-Encoding overrides Content-Length in a response (RFC 9112 section 6.3)
    const auto te_values = response_.headers.get_all(header_names::transfer_encoding);
    std::vector<std::string_view> codings;
    for (const auto& te : te_values) {
      for (const auto& c : detail::split_commas(te)) {
        codings.push_back(c);
      }
    }
    if (codings.empty() || codings.back().empty()) {
      return ParseError::BadHeader;
    }
    bool last_is_chunked = false;
    for (std::uint64_t i = 0; i < static_cast<std::uint64_t>(codings.size()); i += 1) {
      const bool is_chunked = detail::iequals(codings[static_cast<std::size_t>(i)], "chunked");
      if (i + 1 == codings.size()) {
        last_is_chunked = is_chunked;
      } else if (!is_chunked) {
        return ParseError::UnsupportedTransferCoding;
      }
    }
    if (!last_is_chunked) {
      return ParseError::ConflictingFraming;
    }
    body_reader_.start(detail::BodyReader::Framing::Chunked, 0);
    return ParseError::None;
  }
  bool first = true;
  std::uint64_t length = 0;
  for (const auto& [name, value] : response_.headers) {
    if (!header_name_equals(name, header_names::content_length)) {
      continue;
    }
    const ParseError e = detail::parse_content_length_entry(value, first, length);
    if (e != ParseError::None) {
      return e;
    }
  }
  if (max_body_size_ != 0 && length > max_body_size_) {
    return ParseError::BodyTooLarge;
  }
  body_reader_.start(detail::BodyReader::Framing::ContentLength, length);
  return ParseError::None;
}

void ResponseParser::reset_head() {
  response_.status = Status::Ok;
  response_.version = Version::Http11;
  detail::reset_pmr_string(response_.body, resource_);
  response_.headers = HeadersReader{};
  response_.trailers = HeadersReader{};
  body_reader_.start(detail::BodyReader::Framing::None, 0);
  head_size_ = 0;
  detail::reset_pmr_string(line_, resource_);
  head_writer_ = HeadersWriter{scratch_resource_};
  trailers_writer_ = HeadersWriter{scratch_resource_};
  flags_.reset(k_status_line_parsed);
  state_ = State::Head;
}

ParseError ResponseParser::finish_trailers() {
  auto reader = detail::finalize_reader(trailers_writer_, resource_);
  if (!reader.has_value()) {
    return ParseError::BadHeader;
  }
  response_.trailers = std::move(*reader);
  trailers_writer_ = HeadersWriter{scratch_resource_};
  return ParseError::None;
}

ResponseParser::FeedResult ResponseParser::feed(std::string_view data) {
  FeedResult out;
  out.rest = data;
  std::uint64_t pos = 0;
  const std::uint64_t n = static_cast<std::uint64_t>(data.size());
  if (state_ == State::Done) {
    return out; // reset() must be called before the next response
  }
  if (state_ == State::Head) {
    bool head_done = false;
    while (pos < n) {
      std::string_view line;
      std::uint64_t consumed = 0;
      if (!detail::next_line(data, pos, line_, line, consumed)) {
        head_size_ += consumed;
        if (head_size_ > max_header_size_) {
          out.step = Step::Error;
          out.error = ParseError::HeaderTooLarge;
          out.rest = {};
          return out;
        }
        out.step = Step::NeedMore;
        out.rest = {};
        return out;
      }
      head_size_ += consumed;
      if (head_size_ > max_header_size_) {
        out.step = Step::Error;
        out.error = ParseError::HeaderTooLarge;
        out.rest = {};
        return out;
      }
      if (line.empty()) {
        line_.clear();
        if (!flags_.test(k_status_line_parsed)) {
          continue; // ignore empty lines before the status-line
        }
        head_done = true;
        break;
      }
      ParseError e = ParseError::None;
      if (!flags_.test(k_status_line_parsed)) {
        e = parse_status_line(line);
        if (e == ParseError::None) {
          flags_.set(k_status_line_parsed);
        }
      } else {
        e = detail::parse_header_line(line, head_writer_);
      }
      line_.clear();
      if (e != ParseError::None) {
        out.step = Step::Error;
        out.error = e;
        out.rest = {};
        return out;
      }
    }
    if (!head_done) {
      out.step = Step::NeedMore;
      out.rest = {};
      return out;
    }
    // turn the accumulated fields into the message's parsed header reader
    {
      auto reader = detail::finalize_reader(head_writer_, resource_);
      if (!reader.has_value()) {
        out.step = Step::Error;
        out.error = ParseError::BadHeader;
        out.rest = {};
        return out;
      }
      response_.headers = std::move(*reader);
      head_writer_ = HeadersWriter{scratch_resource_};
    }
    const ParseError e = validate_head();
    if (e != ParseError::None) {
      out.step = Step::Error;
      out.error = e;
      out.rest = {};
      return out;
    }
    out.rest = data.substr(static_cast<std::size_t>(pos));
    // interim 1xx responses (except 101) carry no body: report them (response()
    // stays readable) and expect the final response next
    if (is_informational(response_.status) && response_.status != Status::SwitchingProtocols) {
      out.step = Step::Interim;
      head_size_ = 0;
      line_.clear();
      head_writer_ = HeadersWriter{scratch_resource_};
      trailers_writer_ = HeadersWriter{scratch_resource_};
      flags_.reset(k_status_line_parsed);
      state_ = State::Head;
      return out;
    }
    if (body_reader_.framing() == detail::BodyReader::Framing::None) {
      state_ = State::Done;
      response_.body.clear();
      out.step = Step::Message;
      return out;
    }
    state_ = State::Body;
    // fall through: a body may already be available in the same buffer
  }
  // state_ == State::Body
  ParseError error = ParseError::None;
  const auto step = body_reader_.feed(data, pos, max_body_size_, error, &trailers_writer_, max_header_size_);
  out.rest = data.substr(static_cast<std::size_t>(pos));
  if (step == detail::BodyReader::Step::Error) {
    out.step = Step::Error;
    out.error = error;
    return out;
  }
  if (step == detail::BodyReader::Step::Complete) {
    response_.body = body_reader_.body();
    const ParseError trailer_error = finish_trailers();
    if (trailer_error != ParseError::None) {
      out.step = Step::Error;
      out.error = trailer_error;
      return out;
    }
    state_ = State::Done;
    out.step = Step::Message;
    return out;
  }
  out.step = Step::NeedMore;
  return out;
}

ResponseParser::FeedResult ResponseParser::feed_eof() {
  FeedResult out;
  out.rest = {};
  if (state_ == State::Done) {
    out.step = Step::NeedMore;
    return out;
  }
  if (state_ == State::Body) {
    ParseError error = ParseError::None;
    const auto step = body_reader_.feed_eof(error);
    if (step == detail::BodyReader::Step::Complete) {
      response_.body = body_reader_.body();
      const ParseError trailer_error = finish_trailers();
      if (trailer_error != ParseError::None) {
        out.step = Step::Error;
        out.error = trailer_error;
        return out;
      }
      state_ = State::Done;
      out.step = Step::Message;
      return out;
    }
    out.step = Step::Error;
    out.error = error;
    return out;
  }
  out.step = Step::Error;
  out.error = ParseError::UnexpectedEof;
  return out;
}

void ResponseParser::reset() { reset_head(); }

} // namespace kiwaii::http
