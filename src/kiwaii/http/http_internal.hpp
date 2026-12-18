// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Internal pure HTTP formatting, header-token, and buffer utilities shared
/// across src/kiwaii/http/*.cpp.

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>
#include <variant>

#include <kiwaii/http/headers.hpp>
#include <kiwaii/http/message.hpp>

namespace kiwaii::http::detail {

/// Appends the decimal representation of value to out without heap formatting.
inline void append_uint(std::string& out, std::uint64_t value) {
  std::array<char, 20> buf{};
  const auto [end, ec] = std::to_chars(buf.data(), buf.data() + buf.size(), value);
  static_cast<void>(ec);
  out.append(buf.data(), static_cast<std::size_t>(end - buf.data()));
}

/// Appends the lowercase hexadecimal representation of value to out.
inline void append_hex(std::string& out, std::uint64_t value) {
  std::array<char, 20> buf{};
  const auto [end, ec] = std::to_chars(buf.data(), buf.data() + buf.size(), value, 16);
  static_cast<void>(ec);
  out.append(buf.data(), static_cast<std::size_t>(end - buf.data()));
}

/// Appends one HTTP/1.1 chunked-transfer-encoding frame for data to out.
inline void frame_chunk(std::string& out, std::string_view data) {
  append_hex(out, static_cast<std::uint64_t>(data.size()));
  out += "\r\n";
  out.append(data.data(), data.size());
  out += "\r\n";
}

/// Strips leading and trailing HTTP OWS (SP / HTAB) from value.
[[nodiscard]] inline std::string_view trim_ows(std::string_view value) noexcept {
  while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
    value.remove_prefix(1);
  }
  while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
    value.remove_suffix(1);
  }
  return value;
}

/// True when a comma-separated HTTP header value contains target (matched
/// ASCII case-insensitively after stripping OWS). Zero allocations.
[[nodiscard]] inline bool header_has_token(std::string_view value, std::string_view target) noexcept {
  std::uint64_t start = 0;
  const std::uint64_t n = static_cast<std::uint64_t>(value.size());
  while (start <= n) {
    const auto comma = value.find(',', static_cast<std::size_t>(start));
    const std::uint64_t end = comma == std::string_view::npos ? n : static_cast<std::uint64_t>(comma);
    const std::string_view token =
        trim_ows(value.substr(static_cast<std::size_t>(start), static_cast<std::size_t>(end - start)));
    if (header_name_equals(token, target)) {
      return true;
    }
    if (comma == std::string_view::npos) {
      break;
    }
    start = static_cast<std::uint64_t>(comma) + 1;
  }
  return false;
}

/// View over an in-memory MessageBody variant (empty for file/stream bodies).
[[nodiscard]] inline std::string_view memory_body_view(const MessageBody& body) noexcept {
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

/// Rewrites headers after transparent decompression: removes Content-Encoding
/// and updates Content-Length to decoded_size.
inline void rewrite_decompressed_headers(HeadersReader& headers, std::uint64_t decoded_size,
                                         std::pmr::memory_resource* resource) {
  HeadersWriter rewritten{resource};
  for (const auto& [name, header_value] : headers) {
    if (!header_name_equals(name, header_names::content_encoding)) {
      rewritten.append(name, header_value);
    }
  }
  std::array<char, 20> len_buf{};
  const auto [end, ec] = std::to_chars(len_buf.data(), len_buf.data() + len_buf.size(), decoded_size);
  static_cast<void>(ec);
  rewritten.set(header_names::content_length,
                std::string_view{len_buf.data(), static_cast<std::size_t>(end - len_buf.data())});
  auto reader = HeadersReader::create_from_writer(std::move(rewritten));
  if (reader.has_value()) {
    headers = std::move(*reader);
  }
}

/// Drops consumed prefix [0, pos) from buf and resets pos to 0.
inline void compact_buffer(std::string& buf, std::size_t& pos) {
  if (pos >= buf.size()) {
    buf.clear();
    pos = 0;
  } else if (pos > 0) {
    buf.erase(0, pos);
    pos = 0;
  }
}

} // namespace kiwaii::http::detail
