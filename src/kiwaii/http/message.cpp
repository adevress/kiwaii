#include <kiwaii/http/message.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <ctime>
#include <span>
#include <type_traits>
#include <utility>

#include <dojio/dojio.hpp>

namespace kiwaii::http {

namespace {

/// Appends the decimal representation of value to out (hot path: no fmt, no
/// format-string parsing, no allocation).
void append_uint(std::string& out, std::uint64_t value) {
  char buf[20];
  const auto [end, ec] = std::to_chars(buf, buf + sizeof(buf), value);
  (void)ec;
  out.append(buf, static_cast<std::size_t>(end - buf));
}

/// Appends the lowercase hexadecimal representation of value to out.
void append_hex(std::string& out, std::uint64_t value) {
  char buf[16];
  const auto [end, ec] = std::to_chars(buf, buf + sizeof(buf), value, 16);
  (void)ec;
  out.append(buf, static_cast<std::size_t>(end - buf));
}

[[nodiscard]] std::string_view message_body_view(const MessageBody& body) {
  if (const auto* text = std::get_if<std::pmr::string>(&body)) {
    return *text;
  }
  if (const auto* bytes = std::get_if<std::pmr::vector<std::byte>>(&body)) {
    if (bytes->empty()) {
      return {};
    }
    return {reinterpret_cast<const char*>(bytes->data()), bytes->size()};
  }
  return {};
}

void append_body_bytes(std::string& out, std::string_view data, bool chunked) {
  if (data.empty()) {
    return;
  }
  if (chunked) {
    append_hex(out, static_cast<std::uint64_t>(data.size()));
    out += "\r\n";
    out.append(data.data(), data.size());
    out += "\r\n";
    return;
  }
  out.append(data.data(), data.size());
}

void append_body_end(std::string& out, bool chunked) {
  if (chunked) {
    out += "0\r\n\r\n";
  }
}

[[nodiscard]] bool iequals_token(std::string_view a, std::string_view b) {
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

/// Splits a comma-separated header value into trimmed tokens.
[[nodiscard]] std::vector<std::string_view> split_tokens(std::string_view value) {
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
    if (!token.empty()) {
      out.push_back(token);
    }
    if (comma == std::string_view::npos) {
      break;
    }
    start = static_cast<std::uint64_t>(comma) + 1;
  }
  return out;
}

} // namespace

std::string_view to_string(Method method) {
  switch (method) {
  case Method::Get:
    return "GET";
  case Method::Head:
    return "HEAD";
  case Method::Post:
    return "POST";
  case Method::Put:
    return "PUT";
  case Method::Delete:
    return "DELETE";
  case Method::Connect:
    return "CONNECT";
  case Method::Options:
    return "OPTIONS";
  case Method::Trace:
    return "TRACE";
  case Method::Patch:
    return "PATCH";
  case Method::Propfind:
    return "PROPFIND";
  case Method::Proppatch:
    return "PROPPATCH";
  case Method::Mkcol:
    return "MKCOL";
  case Method::Copy:
    return "COPY";
  case Method::Move:
    return "MOVE";
  case Method::Lock:
    return "LOCK";
  case Method::Unlock:
    return "UNLOCK";
  case Method::Acl:
    return "ACL";
  case Method::Mkcalendar:
    return "MKCALENDAR";
  case Method::Search:
    return "SEARCH";
  }
  return "UNKNOWN"; // unreachable: Method is a closed enum
}

std::optional<Method> parse_method(std::string_view token) {
  // HTTP methods are case-sensitive (RFC 9110 section 9.1)
  if (token == "GET") {
    return Method::Get;
  }
  if (token == "HEAD") {
    return Method::Head;
  }
  if (token == "POST") {
    return Method::Post;
  }
  if (token == "PUT") {
    return Method::Put;
  }
  if (token == "DELETE") {
    return Method::Delete;
  }
  if (token == "CONNECT") {
    return Method::Connect;
  }
  if (token == "OPTIONS") {
    return Method::Options;
  }
  if (token == "TRACE") {
    return Method::Trace;
  }
  if (token == "PATCH") {
    return Method::Patch;
  }
  if (token == "PROPFIND") {
    return Method::Propfind;
  }
  if (token == "PROPPATCH") {
    return Method::Proppatch;
  }
  if (token == "MKCOL") {
    return Method::Mkcol;
  }
  if (token == "COPY") {
    return Method::Copy;
  }
  if (token == "MOVE") {
    return Method::Move;
  }
  if (token == "LOCK") {
    return Method::Lock;
  }
  if (token == "UNLOCK") {
    return Method::Unlock;
  }
  if (token == "ACL") {
    return Method::Acl;
  }
  if (token == "MKCALENDAR") {
    return Method::Mkcalendar;
  }
  if (token == "SEARCH") {
    return Method::Search;
  }
  return std::nullopt;
}

std::string_view reason_phrase(Status status) {
  switch (status) {
  case Status::Continue:
    return "Continue";
  case Status::SwitchingProtocols:
    return "Switching Protocols";
  case Status::Processing:
    return "Processing";
  case Status::Ok:
    return "OK";
  case Status::Created:
    return "Created";
  case Status::Accepted:
    return "Accepted";
  case Status::NonAuthoritativeInformation:
    return "Non-Authoritative Information";
  case Status::NoContent:
    return "No Content";
  case Status::ResetContent:
    return "Reset Content";
  case Status::PartialContent:
    return "Partial Content";
  case Status::MultipleChoices:
    return "Multiple Choices";
  case Status::MovedPermanently:
    return "Moved Permanently";
  case Status::Found:
    return "Found";
  case Status::SeeOther:
    return "See Other";
  case Status::NotModified:
    return "Not Modified";
  case Status::TemporaryRedirect:
    return "Temporary Redirect";
  case Status::PermanentRedirect:
    return "Permanent Redirect";
  case Status::BadRequest:
    return "Bad Request";
  case Status::Unauthorized:
    return "Unauthorized";
  case Status::PaymentRequired:
    return "Payment Required";
  case Status::Forbidden:
    return "Forbidden";
  case Status::NotFound:
    return "Not Found";
  case Status::MethodNotAllowed:
    return "Method Not Allowed";
  case Status::NotAcceptable:
    return "Not Acceptable";
  case Status::ProxyAuthenticationRequired:
    return "Proxy Authentication Required";
  case Status::RequestTimeout:
    return "Request Timeout";
  case Status::Conflict:
    return "Conflict";
  case Status::Gone:
    return "Gone";
  case Status::LengthRequired:
    return "Length Required";
  case Status::PreconditionFailed:
    return "Precondition Failed";
  case Status::PayloadTooLarge:
    return "Content Too Large";
  case Status::UriTooLong:
    return "URI Too Long";
  case Status::UnsupportedMediaType:
    return "Unsupported Media Type";
  case Status::RangeNotSatisfiable:
    return "Range Not Satisfiable";
  case Status::ExpectationFailed:
    return "Expectation Failed";
  case Status::ImATeapot:
    return "I'm a teapot";
  case Status::MisdirectedRequest:
    return "Misdirected Request";
  case Status::UpgradeRequired:
    return "Upgrade Required";
  case Status::TooManyRequests:
    return "Too Many Requests";
  case Status::RequestHeaderFieldsTooLarge:
    return "Request Header Fields Too Large";
  case Status::UnavailableForLegalReasons:
    return "Unavailable For Legal Reasons";
  case Status::InternalServerError:
    return "Internal Server Error";
  case Status::NotImplemented:
    return "Not Implemented";
  case Status::BadGateway:
    return "Bad Gateway";
  case Status::ServiceUnavailable:
    return "Service Unavailable";
  case Status::GatewayTimeout:
    return "Gateway Timeout";
  case Status::HttpVersionNotSupported:
    return "HTTP Version Not Supported";
  default:
    return "";
  }
}

bool connection_has_close(std::string_view connection_header) {
  for (const auto token : split_tokens(connection_header)) {
    if (iequals_token(token, "close")) {
      return true;
    }
  }
  return false;
}

bool connection_has_keep_alive(std::string_view connection_header) {
  for (const auto token : split_tokens(connection_header)) {
    if (iequals_token(token, "keep-alive")) {
      return true;
    }
  }
  return false;
}

bool keep_alive_for(Version version, std::string_view connection_header) {
  if (connection_has_close(connection_header)) {
    return false;
  }
  if (version == Version::Http11) {
    return true;
  }
  return connection_has_keep_alive(connection_header);
}

std::string_view Request::path() const {
  const auto q = target.find('?');
  if (q == std::string::npos) {
    return target;
  }
  return std::string_view{target}.substr(0, q);
}

std::string_view Request::query() const {
  const auto q = target.find('?');
  if (q == std::string::npos) {
    return {};
  }
  return std::string_view{target}.substr(q + 1);
}

std::optional<std::uint64_t> Request::content_length() const {
  const auto cl = header(header_names::content_length);
  if (!cl.has_value() || cl->empty()) {
    return std::nullopt;
  }
  std::uint64_t out = 0;
  const auto* first = cl->data();
  const auto* last = first + cl->size();
  const auto [ptr, ec] = std::from_chars(first, last, out, 10);
  if (ec != std::errc{} || ptr != last) {
    return std::nullopt;
  }
  return out;
}

bool Request::chunked() const {
  const auto te = header(header_names::transfer_encoding);
  if (!te.has_value()) {
    return false;
  }
  for (const auto token : split_tokens(*te)) {
    if (iequals_token(token, "chunked")) {
      return true;
    }
  }
  return false;
}

bool Request::expect_continue() const {
  const auto expect = header(header_names::expect);
  if (!expect.has_value()) {
    return false;
  }
  for (const auto token : split_tokens(*expect)) {
    if (iequals_token(token, "100-continue")) {
      return true;
    }
  }
  return false;
}

bool ClientRequestBuilder::expect_continue() const {
  const auto expect = header(header_names::expect);
  if (!expect.has_value()) {
    return false;
  }
  for (const auto token : split_tokens(*expect)) {
    if (iequals_token(token, "100-continue")) {
      return true;
    }
  }
  return false;
}

namespace detail {

std::optional<std::uint64_t> message_body_size(const MessageBody& body) {
  if (const auto* text = std::get_if<std::pmr::string>(&body)) {
    return static_cast<std::uint64_t>(text->size());
  }
  if (const auto* bytes = std::get_if<std::pmr::vector<std::byte>>(&body)) {
    return static_cast<std::uint64_t>(bytes->size());
  }
  if (const auto* file = std::get_if<MessageFileBody>(&body)) {
    return file->size;
  }
  if (const auto* stream = std::get_if<dojio::BoxPtr<BodySource>>(&body)) {
    if (!*stream) {
      return std::uint64_t{0};
    }
    return (*stream)->size();
  }
  return std::nullopt;
}

RequestFraming serialize_request_head_into(std::string& out, const ClientRequestBuilder& request,
                                           const ClientRequestDefaults& defaults,
                                           std::optional<std::uint64_t> body_size) {
  out += to_string(request.method);
  out += ' ';
  out += request.url.target;
  out += ' ';
  out += to_string(request.version);
  out += "\r\n";
  // An untrusted field (e.g. reflected by a caller) must never inject CRLF into
  // the request head, so an invalid field is dropped. Framing is decided on the
  // fields that are actually emitted, so a dropped Content-Length or
  // Transfer-Encoding never leaves the body framed by a header that is absent
  // from the wire. A repeated field name is allowed (RFC 9110 section 5.2).
  bool has_cl = false;
  bool has_te = false;
  bool has_host = false;
  bool has_user_agent = false;
  bool has_accept_encoding = false;
  bool has_connection = false;
  for (const auto& [name, value] : request.headers) {
    if (!is_valid_header_name(name) || !is_valid_header_value(value)) {
      continue;
    }
    has_cl = has_cl || header_name_equals(name, header_names::content_length);
    has_te = has_te || header_name_equals(name, header_names::transfer_encoding);
    has_host = has_host || header_name_equals(name, header_names::host);
    has_user_agent = has_user_agent || header_name_equals(name, header_names::user_agent);
    has_accept_encoding = has_accept_encoding || header_name_equals(name, header_names::accept_encoding);
    has_connection = has_connection || header_name_equals(name, header_names::connection);
    out += name;
    out += ": ";
    out += value;
    out += "\r\n";
  }
  if (!has_host && !defaults.host.empty()) {
    out += header_names::host;
    out += ": ";
    out.append(defaults.host.data(), defaults.host.size());
    out += "\r\n";
  }
  if (!has_user_agent && !defaults.user_agent.empty()) {
    out += header_names::user_agent;
    out += ": ";
    out.append(defaults.user_agent.data(), defaults.user_agent.size());
    out += "\r\n";
  }
  if (!has_accept_encoding && defaults.accept_encoding) {
    out += header_names::accept_encoding;
    out += ": gzip, deflate\r\n";
  }
  if (!has_connection && defaults.keep_alive) {
    out += header_names::connection;
    out += ": keep-alive\r\n";
  }
  if (!has_te && !has_cl) {
    if (body_size.has_value()) {
      out += header_names::content_length;
      out += ": ";
      append_uint(out, *body_size);
      out += "\r\n";
    } else {
      out += header_names::transfer_encoding;
      out += ": chunked\r\n";
      has_te = true;
    }
  }
  out += "\r\n";
  return RequestFraming{has_te};
}

} // namespace detail

void serialize_request_into(std::string& out, const ClientRequestBuilder& request,
                            const ClientRequestDefaults& defaults) {
  const detail::RequestFraming framing =
      detail::serialize_request_head_into(out, request, defaults, detail::message_body_size(request.body));
  std::visit(
      [&](const auto& body) {
        using BodyType = std::decay_t<decltype(body)>;
        if constexpr (std::is_same_v<BodyType, std::pmr::string> ||
                      std::is_same_v<BodyType, std::pmr::vector<std::byte>>) {
          append_body_bytes(out, message_body_view(request.body), framing.chunked);
        } else if constexpr (std::is_same_v<BodyType, MessageFileBody>) {
          if (!body.descriptor) {
            return;
          }
          std::array<std::byte, 16 * 1024> buffer{};
          std::uint64_t offset = body.offset;
          std::uint64_t remaining = body.size;
          while (remaining > 0) {
            const std::uint64_t wanted = std::min<std::uint64_t>(remaining, buffer.size());
            auto read = dojio::effio::pread(body.descriptor, offset,
                                            std::span<std::byte>{buffer.data(), static_cast<std::size_t>(wanted)});
            if (!read.has_value() || read->size == 0) {
              break;
            }
            const std::string_view chunk{reinterpret_cast<const char*>(buffer.data()),
                                         static_cast<std::size_t>(read->size)};
            append_body_bytes(out, chunk, framing.chunked);
            offset += read->size;
            remaining -= read->size;
          }
        } else {
          if (!body) {
            return;
          }
          for (;;) {
            auto chunk = body->next();
            if (!chunk.has_value() || chunk->empty()) {
              break;
            }
            const std::string_view data{reinterpret_cast<const char*>(chunk->data()), chunk->size()};
            append_body_bytes(out, data, framing.chunked);
          }
        }
      },
      request.body);
  append_body_end(out, framing.chunked);
}

std::string serialize_request(const ClientRequestBuilder& request, const ClientRequestDefaults& defaults) {
  std::string out;
  if (const auto* text = std::get_if<std::pmr::string>(&request.body)) {
    out.reserve(text->size() + 256);
  } else if (const auto* bytes = std::get_if<std::pmr::vector<std::byte>>(&request.body)) {
    out.reserve(bytes->size() + 256);
  } else {
    out.reserve(256);
  }
  serialize_request_into(out, request, defaults);
  return out;
}

std::string serialize_request(const ClientRequestBuilder& request) {
  return serialize_request(request, ClientRequestDefaults{});
}

std::string http_date_now() {
  const std::time_t now = std::time(nullptr);
  std::tm tm{};
  gmtime_r(&now, &tm); // C API boundary
  std::array<char, 64> buf{};
  const std::size_t n = std::strftime(buf.data(), buf.size(), "%a, %d %b %Y %H:%M:%S GMT", &tm); // C API boundary
  return std::string(buf.data(), n);
}

} // namespace kiwaii::http
