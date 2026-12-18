// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/http/headers.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <new>

#include "http_internal.hpp"

namespace kiwaii::http {

namespace {

constexpr std::array<unsigned char, 256> make_lower_table() noexcept {
  std::array<unsigned char, 256> table{};
  for (std::size_t i = 0; i < table.size(); i += 1) {
    unsigned char c = static_cast<unsigned char>(i);
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<unsigned char>(c + ('a' - 'A'));
    }
    table[i] = c;
  }
  return table;
}

constexpr std::array<unsigned char, 256> k_lower = make_lower_table();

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

constexpr std::array<bool, 256> k_token = make_token_table();

/// Parses one field line of a received header section into a reader entry.
/// Returns false when the line is malformed or injects a forbidden byte.
[[nodiscard]] bool parse_reader_line(std::string_view line, HeadersReader::Container& entries) {
  if (line.empty()) {
    return false; // an empty line inside the header section is malformed
  }
  if (line.front() == ' ' || line.front() == '\t') {
    return false; // obs-fold is rejected (RFC 9112 section 5.2)
  }
  const auto colon = line.find(':');
  if (colon == std::string_view::npos || colon == 0) {
    return false;
  }
  const std::string_view name = line.substr(0, colon);
  if (!is_valid_header_name(name)) {
    return false;
  }
  const std::string_view value = detail::trim_ows(line.substr(colon + 1));
  if (!is_valid_header_value(value)) {
    return false; // CR / LF / NUL or a non field-value byte: header injection
  }
  std::pmr::memory_resource* resource = entries.get_allocator().resource();
  entries.emplace_back(std::pmr::string{name, resource}, std::pmr::string{value, resource});
  return true;
}

template <typename Container>
[[nodiscard]] std::optional<std::string_view> find_first_header(const Container& entries, std::string_view name) {
  for (const auto& entry : entries) {
    if (header_name_equals(entry.first, name)) {
      return std::string_view{entry.second};
    }
  }
  return std::nullopt;
}

template <typename Container>
[[nodiscard]] std::pmr::vector<std::string_view> find_all_headers(const Container& entries, std::string_view name,
                                                                  std::pmr::memory_resource* resource) {
  std::pmr::vector<std::string_view> out{resource};
  for (const auto& entry : entries) {
    if (header_name_equals(entry.first, name)) {
      out.emplace_back(entry.second);
    }
  }
  return out;
}

} // namespace

bool header_name_equals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); i += 1) {
    if (k_lower[static_cast<unsigned char>(a[i])] != k_lower[static_cast<unsigned char>(b[i])]) {
      return false;
    }
  }
  return true;
}

bool is_valid_header_name(std::string_view name) {
  if (name.empty()) {
    return false;
  }
  for (const char c : name) {
    if (!k_token[static_cast<unsigned char>(c)]) {
      return false;
    }
  }
  return true;
}

bool is_valid_header_value(std::string_view value) {
  for (const char c : value) {
    const auto u = static_cast<unsigned char>(c);
    // field-value = VCHAR / SP / HTAB / obs-text, and never CR, LF or NUL
    if (!(u == 0x09U || (u >= 0x20U && u != 0x7FU))) {
      return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------- HeadersReader

HeadersReader::HeadersReader() : entries_(std::pmr::get_default_resource()) {}
HeadersReader::HeadersReader(HeadersReader&& other) noexcept = default;
HeadersReader& HeadersReader::operator=(HeadersReader&& other) noexcept {
  if (this != &other) {
    // Move-construct into the storage so the destination adopts the source's
    // memory resource and steals its vector buffer in O(1).
    entries_.~Container();
    ::new (static_cast<void*>(&entries_)) Container(std::move(other.entries_));
  }
  return *this;
}
HeadersReader::~HeadersReader() = default;

HeadersReader::HeadersReader(std::pmr::memory_resource* resource) : entries_(resource) {}

dojio::Result<HeadersReader> HeadersReader::create(std::pmr::string blob) {
  HeadersReader reader{blob.get_allocator().resource()};
  // Cap initial reservation so a hostile newline-only blob cannot trigger large
  // upfront allocations before the first line fails validation.
  std::uint64_t lines = 0;
  for (const char c : blob) {
    if (c == '\n') {
      lines += 1;
    }
  }
  const std::uint64_t max_valid_lines = static_cast<std::uint64_t>(blob.size()) / 4U;
  const std::uint64_t initial_reserve = lines < max_valid_lines ? lines : max_valid_lines;
  reader.entries_.reserve(static_cast<std::size_t>(initial_reserve < 1024U ? initial_reserve : 1024U));

  const std::string_view text{blob};
  std::uint64_t pos = 0;
  while (pos < static_cast<std::uint64_t>(text.size())) {
    const auto nl = text.find('\n', static_cast<std::size_t>(pos));
    const std::uint64_t end =
        nl == std::string_view::npos ? static_cast<std::uint64_t>(text.size()) : static_cast<std::uint64_t>(nl);
    std::string_view line = text.substr(static_cast<std::size_t>(pos), static_cast<std::size_t>(end - pos));
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    if (!parse_reader_line(line, reader.entries_)) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
    }
    if (nl == std::string_view::npos) {
      break;
    }
    pos = static_cast<std::uint64_t>(nl) + 1;
  }
  return reader;
}

dojio::Result<HeadersReader> HeadersReader::create(std::string_view blob, std::pmr::memory_resource* resource) {
  return create(std::pmr::string{blob, resource});
}

dojio::Result<HeadersReader> HeadersReader::create_from_writer(HeadersWriter&& writer) {
  for (const auto& [name, header_value] : writer.entries_) {
    if (!is_valid_header_name(name) || !is_valid_header_value(header_value)) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
    }
  }
  HeadersReader reader{writer.resource()};
  reader.entries_ = std::move(writer.entries_);
  return reader;
}

std::optional<std::string_view> HeadersReader::get(std::string_view name) const {
  return find_first_header(entries_, name);
}

std::pmr::vector<std::string_view> HeadersReader::get_all(std::string_view name) const {
  return find_all_headers(entries_, name, resource());
}

// ---------------------------------------------------------------- HeadersWriter

void HeadersWriter::append(std::string_view name, std::string_view value) {
  // both strings are allocated with the builder's resource
  entries_.emplace_back(String{name, resource()}, String{value, resource()});
}

void HeadersWriter::set(std::string_view name, std::string_view value) {
  erase(name);
  append(name, value);
}

std::optional<std::string_view> HeadersWriter::get(std::string_view name) const {
  return find_first_header(entries_, name);
}

std::pmr::vector<std::string_view> HeadersWriter::get_all(std::string_view name) const {
  return find_all_headers(entries_, name, resource());
}

bool HeadersWriter::erase(std::string_view name) {
  const auto old_size = entries_.size();
  entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                [&](const Entry& e) { return header_name_equals(e.first, name); }),
                 entries_.end());
  return entries_.size() != old_size;
}

dojio::Result<std::pmr::string> HeadersWriter::finalize() const {
  std::pmr::string out{resource()};
  for (const auto& [name, value] : entries_) {
    if (!is_valid_header_name(name) || !is_valid_header_value(value)) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
    }
    out += name;
    out += ": ";
    out += value;
    out += "\r\n";
  }
  return out;
}

} // namespace kiwaii::http
