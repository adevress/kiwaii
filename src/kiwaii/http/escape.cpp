// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/http/escape.hpp>

#include <cstdint>

namespace kiwaii::http {

namespace {

/// True when value is in the URL-unreserved set (RFC 3986 section 2.3).
[[nodiscard]] bool is_url_unreserved(std::uint32_t value) noexcept {
  return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') || (value >= '0' && value <= '9') ||
         value == '-' || value == '_' || value == '.' || value == '~';
}

[[nodiscard]] std::int32_t hex_digit_value(char digit) noexcept {
  if (digit >= '0' && digit <= '9') {
    return digit - '0';
  }
  if (digit >= 'a' && digit <= 'f') {
    return digit - 'a' + 10;
  }
  if (digit >= 'A' && digit <= 'F') {
    return digit - 'A' + 10;
  }
  return -1;
}

} // namespace

void append_html_escaped(std::pmr::string& out, std::string_view text) {
  for (const char c : text) {
    switch (c) {
    case '&':
      out += "&amp;";
      break;
    case '<':
      out += "&lt;";
      break;
    case '>':
      out += "&gt;";
      break;
    case '"':
      out += "&quot;";
      break;
    case '\'':
      out += "&#39;";
      break;
    default:
      out += c;
      break;
    }
  }
}

std::pmr::string html_escape(std::string_view text, std::pmr::memory_resource* resource) {
  std::pmr::string out{resource};
  out.reserve(text.size());
  append_html_escaped(out, text);
  return out;
}

void append_percent_encoded(std::pmr::string& out, std::string_view text) {
  static constexpr std::string_view hex = "0123456789ABCDEF";
  for (const char c : text) {
    const auto value = static_cast<std::uint32_t>(static_cast<unsigned char>(c));
    if (is_url_unreserved(value)) {
      out += c;
    } else {
      out += '%';
      out += hex[static_cast<std::size_t>(value >> 4)];
      out += hex[static_cast<std::size_t>(value & 0x0FU)];
    }
  }
}

std::pmr::string percent_encode(std::string_view text, std::pmr::memory_resource* resource) {
  std::pmr::string out{resource};
  out.reserve(text.size());
  append_percent_encoded(out, text);
  return out;
}

bool append_percent_decoded(std::pmr::string& out, std::string_view text) {
  const std::size_t initial_size = out.size();
  const std::uint64_t size = static_cast<std::uint64_t>(text.size());
  std::uint64_t i = 0;
  while (i < size) {
    const char c = text[static_cast<std::size_t>(i)];
    if (c != '%') {
      out += c;
      i += 1;
      continue;
    }
    if (i + 2 >= size) {
      out.resize(initial_size);
      return false;
    }
    const std::int32_t high = hex_digit_value(text[static_cast<std::size_t>(i + 1)]);
    const std::int32_t low = hex_digit_value(text[static_cast<std::size_t>(i + 2)]);
    if (high < 0 || low < 0) {
      out.resize(initial_size);
      return false;
    }
    out += static_cast<char>(static_cast<std::uint32_t>(high * 16 + low));
    i += 3;
  }
  return true;
}

std::optional<std::pmr::string> percent_decode(std::string_view text, std::pmr::memory_resource* resource) {
  std::pmr::string out{resource};
  out.reserve(text.size());
  if (!append_percent_decoded(out, text)) {
    return std::nullopt;
  }
  return out;
}

} // namespace kiwaii::http
