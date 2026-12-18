// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/http/multipart.hpp>

#include <cerrno>

#include <kiwaii/http/parser.hpp>

namespace kiwaii::http {

namespace {

[[nodiscard]] char lower_char(char c) {
  const auto u = static_cast<unsigned char>(c);
  if (u >= 'A' && u <= 'Z') {
    return static_cast<char>(u + ('a' - 'A'));
  }
  return c;
}

[[nodiscard]] std::string lower(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const char c : s) {
    out.push_back(lower_char(c));
  }
  return out;
}

[[nodiscard]] std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
    s.remove_suffix(1);
  }
  return s;
}

/// Parses the parameters of a Content-Type / Content-Disposition value:
/// `type; name="value"; filename="f.txt"` honoring RFC 9110 quoted-strings so
/// semicolons inside quotes do not split parameters.
[[nodiscard]] std::vector<std::pair<std::string, std::string>> parse_params(std::string_view value,
                                                                            std::string& type_out) {
  std::vector<std::pair<std::string, std::string>> params;
  const auto semi = value.find(';');
  type_out = lower(trim(semi == std::string_view::npos ? value : value.substr(0, semi)));
  if (semi == std::string_view::npos) {
    return params;
  }
  std::size_t pos = semi + 1;
  const std::size_t n = value.size();
  while (pos < n) {
    while (pos < n && (value[pos] == ' ' || value[pos] == '\t' || value[pos] == ';')) {
      pos += 1;
    }
    if (pos >= n) {
      break;
    }
    const std::size_t name_start = pos;
    while (pos < n && value[pos] != '=' && value[pos] != ';') {
      pos += 1;
    }
    if (pos >= n || value[pos] == ';') {
      continue; // bare parameter without '='
    }
    const std::string name = lower(trim(value.substr(name_start, pos - name_start)));
    pos += 1; // skip '='
    while (pos < n && (value[pos] == ' ' || value[pos] == '\t')) {
      pos += 1;
    }
    std::string value_str;
    if (pos < n && value[pos] == '"') {
      // RFC 9110 section 5.6.4 quoted-string
      pos += 1;
      bool escaped = false;
      bool closed = false;
      while (pos < n) {
        const char c = value[pos];
        pos += 1;
        if (escaped) {
          value_str.push_back(c);
          escaped = false;
        } else if (c == '\\') {
          escaped = true;
        } else if (c == '"') {
          closed = true;
          break;
        } else {
          value_str.push_back(c);
        }
      }
      // Advance to the next ';' (skipping any trailing whitespace).
      while (pos < n && value[pos] != ';') {
        pos += 1;
      }
      if (!closed) {
        continue; // drop malformed unclosed quoted-string
      }
    } else {
      const std::size_t val_start = pos;
      while (pos < n && value[pos] != ';') {
        pos += 1;
      }
      value_str = std::string{trim(value.substr(val_start, pos - val_start))};
    }
    if (!name.empty()) {
      params.emplace_back(std::move(name), std::move(value_str));
    }
  }
  return params;
}

/// True when boundary matches RFC 2046 section 5.1.1 (1-70 bchars, no trailing space).
[[nodiscard]] bool is_valid_boundary(std::string_view boundary) {
  if (boundary.empty() || boundary.size() > 70 || boundary.back() == ' ') {
    return false;
  }
  for (const char c : boundary) {
    const auto u = static_cast<unsigned char>(c);
    const bool alpha_num = (u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z') || (u >= '0' && u <= '9');
    const bool special = c == '\'' || c == '(' || c == ')' || c == '+' || c == '_' || c == ',' || c == '-' ||
                         c == '.' || c == '/' || c == ':' || c == '=' || c == '?' || c == ' ';
    if (!alpha_num && !special) {
      return false;
    }
  }
  return true;
}

/// Appends value as the content of an RFC 2046 quoted-string: backslash and
/// double quote are escaped, CTL bytes are dropped so a caller-controlled name
/// or filename can neither break out of quotes nor inject a header.
void append_quoted(std::string& out, std::string_view value) {
  for (const char c : value) {
    const auto u = static_cast<unsigned char>(c);
    if (u < 0x20U || u == 0x7FU) {
      continue;
    }
    if (c == '"' || c == '\\') {
      out += '\\';
    }
    out += c;
  }
}

/// Extracts a parameter from a Content-Disposition value (returned by value:
/// the parsed parameters are local to this call).
[[nodiscard]] std::optional<std::string> disposition_param(const HeadersReader& headers, std::string_view param) {
  const auto cd = headers.get(header_names::content_disposition);
  if (!cd.has_value()) {
    return std::nullopt;
  }
  std::string type;
  const auto params = parse_params(*cd, type);
  for (const auto& [name, value] : params) {
    if (name == param) {
      return value;
    }
  }
  return std::nullopt;
}

} // namespace

std::optional<std::string_view> ContentType::param(std::string_view name) const {
  const std::string target = lower(name);
  for (const auto& [n, v] : params) {
    if (n == target) {
      return std::string_view{v};
    }
  }
  return std::nullopt;
}

std::optional<ContentType> parse_content_type(std::string_view value) {
  ContentType out;
  out.params = parse_params(value, out.type);
  if (out.type.empty()) {
    return std::nullopt;
  }
  return out;
}

std::optional<std::string> MultipartPart::name() const { return disposition_param(headers, "name"); }

std::optional<std::string> MultipartPart::filename() const { return disposition_param(headers, "filename"); }

std::optional<std::string_view> MultipartPart::content_type() const { return headers.get(header_names::content_type); }

const MultipartPart* MultipartForm::find(std::string_view name) const {
  for (const auto& part : parts) {
    const auto n = part.name();
    if (n.has_value() && *n == name) {
      return &part;
    }
  }
  return nullptr;
}

dojio::Result<MultipartForm> parse_multipart(std::string_view body, std::string_view boundary,
                                             const MultipartOptions& options) {
  if (!is_valid_boundary(boundary)) {
    // RFC 2046 section 5.1.1: boundary is 1-70 valid bchars
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  MultipartForm form;
  const std::string delimiter = "--" + std::string{boundary};
  const std::string part_sep = "\r\n" + delimiter;

  std::uint64_t pos = 0;
  std::uint64_t total_header_bytes = 0;
  const std::uint64_t n = static_cast<std::uint64_t>(body.size());
  // the body must start with the delimiter (a leading CRLF preamble is tolerated)
  if (body.substr(0, delimiter.size()) == delimiter) {
    pos = static_cast<std::uint64_t>(delimiter.size());
  } else if (body.substr(0, 2) == "\r\n" && body.substr(2, delimiter.size()) == delimiter) {
    pos = 2 + static_cast<std::uint64_t>(delimiter.size());
  } else {
    return tl::unexpected(dojio::IoError{-EBADMSG});
  }
  for (;;) {
    // after a delimiter: either "--" (close) or transport padding then CRLF
    if (pos + 2 <= n && body.substr(static_cast<std::size_t>(pos), 2) == "--") {
      return form; // close delimiter: done
    }
    if (static_cast<std::uint64_t>(form.parts.size()) >= options.max_parts) {
      return tl::unexpected(dojio::IoError{-EFBIG});
    }
    while (pos < n && (body[static_cast<std::size_t>(pos)] == ' ' || body[static_cast<std::size_t>(pos)] == '\t')) {
      pos += 1; // transport padding (RFC 2046 section 5.1.1)
    }
    if (pos + 2 > n || body.substr(static_cast<std::size_t>(pos), 2) != "\r\n") {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
    pos += 2;
    // part header section: lines until an empty line
    MultipartPart part;
    HeadersWriter part_headers;
    std::uint64_t part_header_count = 0;
    for (;;) {
      const auto nl = body.find('\n', static_cast<std::size_t>(pos));
      if (nl == std::string_view::npos) {
        return tl::unexpected(dojio::IoError{-EBADMSG});
      }
      const std::uint64_t line_bytes = static_cast<std::uint64_t>(nl) + 1 - pos;
      if (options.max_header_bytes != 0 && (total_header_bytes > options.max_header_bytes ||
                                            line_bytes > options.max_header_bytes - total_header_bytes)) {
        return tl::unexpected(dojio::IoError{-EFBIG});
      }
      total_header_bytes += line_bytes;
      std::string_view line = body.substr(static_cast<std::size_t>(pos), nl - static_cast<std::size_t>(pos));
      pos = static_cast<std::uint64_t>(nl) + 1;
      if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
      }
      if (line.empty()) {
        break; // end of the part header section
      }
      part_header_count += 1;
      if (part_header_count > options.max_headers_per_part) {
        return tl::unexpected(dojio::IoError{-EFBIG});
      }
      const ParseError e = detail::parse_header_line(line, part_headers);
      if (e != ParseError::None) {
        return tl::unexpected(dojio::IoError{-EBADMSG});
      }
    }
    auto part_reader = HeadersReader::create_from_writer(std::move(part_headers));
    if (!part_reader.has_value()) {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
    part.headers = std::move(*part_reader);
    // part body: everything up to the next CRLF + delimiter
    const auto next = body.find(part_sep, static_cast<std::size_t>(pos));
    if (next == std::string_view::npos) {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
    part.data = std::string{body.substr(static_cast<std::size_t>(pos), next - static_cast<std::size_t>(pos))};
    pos = static_cast<std::uint64_t>(next) + static_cast<std::uint64_t>(part_sep.size());
    form.parts.push_back(std::move(part));
  }
}

dojio::Result<MultipartForm> parse_multipart(std::string_view body, std::string_view boundary) {
  return parse_multipart(body, boundary, MultipartOptions{});
}

dojio::Result<MultipartForm> parse_multipart_body(std::string_view content_type, std::string_view body,
                                                  const MultipartOptions& options) {
  const auto ct = parse_content_type(content_type);
  if (!ct.has_value()) {
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  if (ct->type.substr(0, 10) != "multipart/") {
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  const auto boundary = ct->param("boundary");
  if (!boundary.has_value() || boundary->empty()) {
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  return parse_multipart(body, *boundary, options);
}

dojio::Result<MultipartForm> parse_multipart_body(std::string_view content_type, std::string_view body) {
  return parse_multipart_body(content_type, body, MultipartOptions{});
}

MultipartPart make_multipart_part(std::string_view name, std::string_view filename, std::string_view content_type) {
  HeadersWriter writer;
  std::string disposition = "form-data; name=\"";
  append_quoted(disposition, name);
  disposition += '"';
  if (!filename.empty()) {
    disposition += "; filename=\"";
    append_quoted(disposition, filename);
    disposition += '"';
  }
  writer.set(header_names::content_disposition, disposition);
  if (!content_type.empty() && is_valid_header_value(content_type)) {
    writer.set(header_names::content_type, content_type);
  }
  MultipartPart part;
  auto reader = HeadersReader::create_from_writer(std::move(writer));
  if (reader.has_value()) {
    part.headers = std::move(*reader);
  }
  return part;
}

std::string build_multipart_body(std::string_view boundary, const std::vector<MultipartPart>& parts) {
  if (!is_valid_boundary(boundary)) {
    return {};
  }
  std::string out;
  const std::string delimiter = "--" + std::string{boundary};
  const std::string part_sep = "\r\n" + delimiter;
  for (const auto& part : parts) {
    // Reject part payloads that collide with the boundary delimiter (multipart smuggling).
    if (part.data.find(part_sep) != std::string::npos ||
        (part.data.size() >= delimiter.size() &&
         std::string_view{part.data}.substr(0, delimiter.size()) == delimiter)) {
      return {};
    }
    out += delimiter;
    out += "\r\n";
    out += header_names::content_disposition;
    out += ": form-data";
    const auto name = part.name();
    if (name.has_value()) {
      out += "; name=\"";
      append_quoted(out, *name);
      out += "\"";
    }
    const auto filename = part.filename();
    if (filename.has_value()) {
      out += "; filename=\"";
      append_quoted(out, *filename);
      out += "\"";
    }
    out += "\r\n";
    const auto ct = part.content_type();
    if (ct.has_value() && is_valid_header_value(*ct)) {
      out += header_names::content_type;
      out += ": ";
      out += *ct;
      out += "\r\n";
    }
    // keep any other explicitly set headers, never emitting an invalid field
    for (const auto& [hname, hvalue] : part.headers) {
      if (header_name_equals(hname, header_names::content_disposition) ||
          header_name_equals(hname, header_names::content_type)) {
        continue;
      }
      if (!is_valid_header_name(hname) || !is_valid_header_value(hvalue)) {
        continue;
      }
      out += hname;
      out += ": ";
      out += hvalue;
      out += "\r\n";
    }
    out += "\r\n";
    out += part.data;
    out += "\r\n";
  }
  out += delimiter;
  out += "--\r\n";
  return out;
}

} // namespace kiwaii::http
