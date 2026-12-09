#include <kiwaii/http/headers.hpp>

#include "headers_internal.hpp"

#include <kiwaii/siphash.hpp>

#include <algorithm>
#include <cctype>

namespace kiwaii::http {

namespace {

/// Fixed 128-bit key of the header-name hash. It does not need to be secret:
/// the hash only accelerates lookups among the fields of one message.
constexpr std::uint64_t k_header_hash_key_low = 0x0706050403020100ULL;
constexpr std::uint64_t k_header_hash_key_high = 0x0f0e0d0c0b0a0908ULL;

[[nodiscard]] char lower_char(char c) {
  const auto u = static_cast<unsigned char>(c);
  if (u >= 'A' && u <= 'Z') {
    return static_cast<char>(u + ('a' - 'A'));
  }
  return c;
}

} // namespace

bool header_name_equals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::uint64_t i = 0; i < static_cast<std::uint64_t>(a.size()); i += 1) {
    if (lower_char(a[static_cast<std::size_t>(i)]) != lower_char(b[static_cast<std::size_t>(i)])) {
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
    // RFC 9110 section 5.6.2 tchar
    const bool token = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '!' ||
                       c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' || c == '+' || c == '-' ||
                       c == '.' || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
    if (!token) {
      return false;
    }
  }
  return true;
}

bool is_valid_header_value(std::string_view value) {
  for (const char c : value) {
    const auto u = static_cast<unsigned char>(c);
    // field-value = VCHAR / SP / HTAB / obs-text, and never CR, LF or NUL
    const bool field_value_char = (u >= 0x20 && u != 0x7F) || u == '\t' || u >= 0x80;
    if (!field_value_char) {
      return false;
    }
  }
  return true;
}

namespace detail {

std::uint32_t header_name_hash(std::string_view name) {
  // hash the lowercased name without allocating a temporary copy
  const std::uint64_t tag = siphash_detail::siphash24_with(
      static_cast<std::uint64_t>(name.size()),
      [name](std::uint64_t i) { return static_cast<unsigned char>(lower_char(name[static_cast<std::size_t>(i)])); },
      k_header_hash_key_low, k_header_hash_key_high);
  // SipHash returns 64 bits; the container keeps a 32-bit filter.
  return static_cast<std::uint32_t>(tag & 0xffffffffULL);
}

} // namespace detail

void Headers::add(std::string_view name, std::string_view value) {
  const std::uint32_t hash = detail::header_name_hash(name);
  for (auto& entry : entries_) {
    if (std::get<2>(entry) != hash) {
      continue;
    }
    if (header_name_equals(std::get<0>(entry), name)) {
      // same name (case-insensitive): replace the value in place
      std::get<1>(entry).assign(value);
      return;
    }
  }
  // no field with this name: append it (a hash-only match was a collision)
  entries_.emplace_back(String{name, resource()}, String{value, resource()}, hash);
}

void Headers::append(std::string_view name, std::string_view value) {
  // both strings are allocated with the collection's resource
  entries_.emplace_back(String{name, resource()}, String{value, resource()}, detail::header_name_hash(name));
}

void Headers::set(std::string_view name, std::string_view value) {
  erase(name);
  add(name, value);
}

std::optional<std::string_view> Headers::get(std::string_view name) const {
  const std::uint32_t hash = detail::header_name_hash(name);
  for (const auto& entry : entries_) {
    if (std::get<2>(entry) == hash && header_name_equals(std::get<0>(entry), name)) {
      return std::string_view{std::get<1>(entry)};
    }
  }
  return std::nullopt;
}

std::pmr::vector<std::string_view> Headers::get_all(std::string_view name) const {
  std::pmr::vector<std::string_view> out{resource()};
  const std::uint32_t hash = detail::header_name_hash(name);
  for (const auto& entry : entries_) {
    if (std::get<2>(entry) == hash && header_name_equals(std::get<0>(entry), name)) {
      out.emplace_back(std::get<1>(entry));
    }
  }
  return out;
}

bool Headers::erase(std::string_view name) {
  const std::uint32_t hash = detail::header_name_hash(name);
  const auto old_size = entries_.size();
  entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                [&](const Entry& e) {
                                  return std::get<2>(e) == hash && header_name_equals(std::get<0>(e), name);
                                }),
                 entries_.end());
  return entries_.size() != old_size;
}

} // namespace kiwaii::http
