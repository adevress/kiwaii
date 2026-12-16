#include <kiwaii/http/message.hpp>

#include <array>
#include <charconv>
#include <ctime>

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

ServerResponse ServerResponse::make(Status status, std::string_view body, std::string_view content_type,
                                    std::pmr::memory_resource* resource) {
  ServerResponse res{resource};
  res.status = status;
  res.headers.set(header_names::content_type, content_type);
  res.body.assign(body.data(), body.size());
  return res;
}

ServerResponse ServerResponse::from_file(dojio::FileDescriptor source, std::uint64_t size,
                                         std::string_view content_type, std::uint64_t offset,
                                         std::pmr::memory_resource* resource) {
  ServerResponse res{resource};
  res.status = Status::Ok;
  res.headers.set(header_names::content_type, content_type);
  res.body_kind = BodyKind::File;
  res.file = source;
  res.file_offset = offset;
  res.file_size = size;
  return res;
}

ServerResponse ServerResponse::stream_response(dojio::BoxPtr<BodySource> source, std::string_view content_type,
                                               std::pmr::memory_resource* resource) {
  ServerResponse res{resource};
  res.status = Status::Ok;
  res.headers.set(header_names::content_type, content_type);
  res.body_kind = BodyKind::Stream;
  res.stream = std::move(source);
  return res;
}

bool ClientRequest::expect_continue() const {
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

void serialize_request_into(std::string& out, const ClientRequest& request, const ClientRequestDefaults& defaults) {
  out += to_string(request.method);
  out += ' ';
  out += request.target;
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
    out += header_names::content_length;
    out += ": ";
    append_uint(out, static_cast<std::uint64_t>(request.body.size()));
    out += "\r\n";
  }
  out += "\r\n";
  if (has_te) {
    // chunked framing
    if (!request.body.empty()) {
      append_hex(out, static_cast<std::uint64_t>(request.body.size()));
      out += "\r\n";
      out += request.body;
      out += "\r\n";
    }
    out += "0\r\n\r\n";
  } else {
    out += request.body;
  }
}

std::string serialize_request(const ClientRequest& request, const ClientRequestDefaults& defaults) {
  std::string out;
  out.reserve(request.body.size() + 256);
  serialize_request_into(out, request, defaults);
  return out;
}

std::string serialize_request(const ClientRequest& request) {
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
