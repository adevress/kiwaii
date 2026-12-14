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

/// Removes the leading / trailing optional whitespace (SP / HTAB) of a value.
[[nodiscard]] std::string_view trim_ows(std::string_view value) {
  while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
    value.remove_prefix(1);
  }
  while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
    value.remove_suffix(1);
  }
  return value;
}

/// Parses one field line of a received header section into reader's entries.
/// Returns false when the line is malformed, injects a forbidden byte or
/// duplicates an already parsed field name.
[[nodiscard]] bool parse_reader_line(std::string_view line, HeadersReader::Container& entries) {
  std::pmr::memory_resource* resource = entries.get_allocator().resource();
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
  const std::string_view value = trim_ows(line.substr(colon + 1));
  if (!is_valid_header_value(value)) {
    return false; // CR / LF / NUL or a non field-value byte: header injection
  }
  const std::uint32_t hash = detail::header_name_hash(name);
  for (const auto& entry : entries) {
    if (std::get<2>(entry) == hash && header_name_equals(std::get<0>(entry), name)) {
      return false; // duplicate field name
    }
  }
  entries.emplace_back(HeadersReader::String{name, resource}, HeadersReader::String{value, resource}, hash);
  return true;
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

// ---------------------------------------------------------------- HeadersReader

dojio::Result<HeadersReader> HeadersReader::create(std::pmr::string blob) {
  HeadersReader reader{blob.get_allocator().resource()};
  // a field line is at most one LF away: reserve once from the newline count
  std::uint64_t lines = 0;
  for (const char c : blob) {
    if (c == '\n') {
      lines += 1;
    }
  }
  reader.entries_->reserve(static_cast<std::size_t>(lines));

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
    if (!parse_reader_line(line, *reader.entries_)) {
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

HeadersReader::HeadersReader() : entries_(std::make_unique<Container>()) {}
HeadersReader::HeadersReader(HeadersReader&& other) noexcept = default;
HeadersReader& HeadersReader::operator=(HeadersReader&& other) noexcept = default;
HeadersReader::~HeadersReader() = default;

HeadersReader::HeadersReader(std::pmr::memory_resource* resource) : entries_(std::make_unique<Container>(resource)) {}

std::optional<std::string_view> HeadersReader::get(std::string_view name) const {
  const std::uint32_t hash = detail::header_name_hash(name);
  for (const auto& entry : *entries_) {
    if (std::get<2>(entry) == hash && header_name_equals(std::get<0>(entry), name)) {
      return std::get<1>(entry);
    }
  }
  return std::nullopt;
}

// ---------------------------------------------------------------- HeadersWriter

void HeadersWriter::add(std::string_view name, std::string_view value) {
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

void HeadersWriter::append(std::string_view name, std::string_view value) {
  // both strings are allocated with the builder's resource
  entries_.emplace_back(String{name, resource()}, String{value, resource()}, detail::header_name_hash(name));
}

void HeadersWriter::set(std::string_view name, std::string_view value) {
  erase(name);
  add(name, value);
}

std::optional<std::string_view> HeadersWriter::get(std::string_view name) const {
  const std::uint32_t hash = detail::header_name_hash(name);
  for (const auto& entry : entries_) {
    if (std::get<2>(entry) == hash && header_name_equals(std::get<0>(entry), name)) {
      return std::string_view{std::get<1>(entry)};
    }
  }
  return std::nullopt;
}

std::pmr::vector<std::string_view> HeadersWriter::get_all(std::string_view name) const {
  std::pmr::vector<std::string_view> out{resource()};
  const std::uint32_t hash = detail::header_name_hash(name);
  for (const auto& entry : entries_) {
    if (std::get<2>(entry) == hash && header_name_equals(std::get<0>(entry), name)) {
      out.emplace_back(std::get<1>(entry));
    }
  }
  return out;
}

bool HeadersWriter::erase(std::string_view name) {
  const std::uint32_t hash = detail::header_name_hash(name);
  const auto old_size = entries_.size();
  entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                [&](const Entry& e) {
                                  return std::get<2>(e) == hash && header_name_equals(std::get<0>(e), name);
                                }),
                 entries_.end());
  return entries_.size() != old_size;
}

dojio::Result<std::pmr::string> HeadersWriter::finalize() const {
  std::pmr::string out{resource()};
  for (std::uint64_t i = 0; i < static_cast<std::uint64_t>(entries_.size()); i += 1) {
    const auto& entry = entries_[static_cast<std::size_t>(i)];
    const std::string_view name = std::get<0>(entry);
    const std::string_view value = std::get<1>(entry);
    if (!is_valid_header_name(name) || !is_valid_header_value(value)) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
    }
    // no two fields may share a (case-insensitive) name: the serialized section
    // would be ambiguous to the peer
    for (std::uint64_t j = 0; j < i; j += 1) {
      const auto& other = entries_[static_cast<std::size_t>(j)];
      if (std::get<2>(other) == std::get<2>(entry) && header_name_equals(std::get<0>(other), name)) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
      }
    }
    out += name;
    out += ": ";
    out += value;
    out += "\r\n";
  }
  return out;
}

} // namespace kiwaii::http
