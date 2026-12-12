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

/// Upper bound of the header text blob accepted by HeadersReader: the index
/// stores 32-bit offsets, and a larger section is a denial-of-service vector.
constexpr std::uint64_t k_max_header_blob_size = 1024 * 1024;

[[nodiscard]] char lower_char(char c) {
  const auto u = static_cast<unsigned char>(c);
  if (u >= 'A' && u <= 'Z') {
    return static_cast<char>(u + ('a' - 'A'));
  }
  return c;
}

/// True when c is SEQUENTIAL whitespace (SP / HTAB), the only characters
/// stripped around a field value (RFC 9110 section 5.5 OWS).
[[nodiscard]] bool is_ows(char c) { return c == ' ' || c == '\t'; }

/// Trims leading and trailing OWS from value.
[[nodiscard]] std::string_view trim_ows(std::string_view value) {
  while (!value.empty() && is_ows(value.front())) {
    value.remove_prefix(1);
  }
  while (!value.empty() && is_ows(value.back())) {
    value.remove_suffix(1);
  }
  return value;
}

/// View of size bytes of blob starting at offset.
[[nodiscard]] std::string_view slice_of(const std::pmr::string& blob, std::uint32_t offset, std::uint32_t size) {
  return std::string_view{blob}.substr(offset, size);
}

/// Validation shared by the reader and the writer finalizer.
[[nodiscard]] HeaderError validate_field(std::string_view name, std::string_view value) {
  if (!is_valid_header_name(name)) {
    return HeaderError::InvalidName;
  }
  if (!is_valid_header_value(value)) {
    for (const char c : value) {
      if (c == '\r' || c == '\n' || c == '\0') {
        return HeaderError::Injection;
      }
    }
    return HeaderError::InvalidValue;
  }
  return HeaderError::None;
}

} // namespace

std::string_view text_for_error(HeaderError error) {
  switch (error) {
  case HeaderError::None:
    return "no error";
  case HeaderError::MissingColon:
    return "header field without a colon";
  case HeaderError::InvalidName:
    return "invalid header field name";
  case HeaderError::InvalidValue:
    return "invalid header field value";
  case HeaderError::Injection:
    return "header injection (CR, LF or NUL in a field)";
  case HeaderError::ObsFold:
    return "obsolete line folding in a header section";
  case HeaderError::Duplicate:
    return "duplicate header field";
  case HeaderError::Malformed:
    return "malformed header section";
  case HeaderError::TooLarge:
    return "header section too large";
  }
  return "unknown header error";
}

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
  // SipHash returns 64 bits; the containers keep a 32-bit filter.
  return static_cast<std::uint32_t>(tag & 0xffffffffULL);
}

} // namespace detail

// ---------------------------------------------------------------- HeadersReader

tl::expected<HeadersReader, HeaderError> HeadersReader::create(std::pmr::string blob,
                                                               std::pmr::memory_resource* index_resource) {
  if (static_cast<std::uint64_t>(blob.size()) > k_max_header_blob_size) {
    return tl::unexpected(HeaderError::TooLarge);
  }
  std::pmr::memory_resource* const resource =
      index_resource != nullptr ? index_resource : blob.get_allocator().resource();
  std::pmr::vector<Entry> entries{resource};
  // a small initial hint: the real count is only known after validation, and a
  // hostile blob must not force a large up-front allocation
  const std::uint64_t index_hint = blob.size() / 16 + 1;
  entries.reserve(static_cast<std::size_t>(index_hint < 64 ? index_hint : 64));

  const std::uint64_t n = static_cast<std::uint64_t>(blob.size());
  std::uint64_t pos = 0;
  while (pos < n) {
    // find the end of the current line: a CRLF is required, a final line
    // without its terminator is tolerated
    const auto line_begin = static_cast<std::size_t>(pos);
    const auto eol = blob.find("\r\n", line_begin);
    std::uint64_t line_end = 0;
    std::uint64_t next = 0;
    if (eol == std::pmr::string::npos) {
      line_end = static_cast<std::uint64_t>(blob.size());
      next = line_end;
    } else {
      line_end = static_cast<std::uint64_t>(eol);
      next = line_end + 2;
    }
    if (line_end < static_cast<std::uint64_t>(line_begin)) {
      return tl::unexpected(HeaderError::Malformed);
    }
    std::string_view line = std::string_view{blob}.substr(static_cast<std::size_t>(line_begin),
                                                          static_cast<std::size_t>(line_end - line_begin));
    pos = next;

    // a bare CR, a bare LF or a NUL is never part of a valid header line
    if (line.find('\r') != std::string_view::npos || line.find('\n') != std::string_view::npos ||
        line.find('\0') != std::string_view::npos) {
      return tl::unexpected(HeaderError::Malformed);
    }
    if (line.empty()) {
      // the empty line terminating the header section: accept it only at the end
      if (pos >= n) {
        break;
      }
      return tl::unexpected(HeaderError::Malformed);
    }
    // obs-fold is rejected (RFC 9112 section 5.2)
    if (line.front() == ' ' || line.front() == '\t') {
      return tl::unexpected(HeaderError::ObsFold);
    }
    const auto colon = line.find(':');
    if (colon == std::string_view::npos) {
      return tl::unexpected(HeaderError::MissingColon);
    }
    const std::string_view raw_name = line.substr(0, colon);
    // whitespace between the field name and the colon enables request
    // smuggling: reject it (RFC 9112 section 5.1)
    if (raw_name.empty() || is_ows(raw_name.back())) {
      return tl::unexpected(HeaderError::InvalidName);
    }
    const std::string_view raw_value = line.substr(colon + 1);
    std::uint64_t leading_ows = 0;
    while (leading_ows < static_cast<std::uint64_t>(raw_value.size()) &&
           is_ows(raw_value[static_cast<std::size_t>(leading_ows)])) {
      leading_ows += 1;
    }
    const std::string_view value = trim_ows(raw_value);
    const HeaderError field_error = validate_field(raw_name, value);
    if (field_error != HeaderError::None) {
      return tl::unexpected(field_error);
    }
    const std::uint32_t hash = detail::header_name_hash(raw_name);
    for (const auto& entry : entries) {
      if (entry.hash == hash && header_name_equals(slice_of(blob, entry.name_offset, entry.name_size), raw_name)) {
        return tl::unexpected(HeaderError::Duplicate); // duplicated field name
      }
    }
    Entry entry{};
    entry.name_offset = static_cast<std::uint32_t>(line_begin);
    entry.name_size = static_cast<std::uint32_t>(raw_name.size());
    entry.value_offset = static_cast<std::uint32_t>(line_begin + static_cast<std::uint64_t>(colon) + 1 + leading_ows);
    entry.value_size = static_cast<std::uint32_t>(value.size());
    entry.hash = hash;
    entries.push_back(entry);
  }
  return HeadersReader{std::move(blob), std::move(entries)};
}

tl::expected<HeadersReader, HeaderError> HeadersReader::parse(std::string_view header_block,
                                                              std::pmr::memory_resource* resource) {
  std::pmr::string blob{header_block, resource};
  return create(std::move(blob), resource);
}

std::optional<std::string_view> HeadersReader::get(std::string_view name) const {
  const std::uint32_t hash = detail::header_name_hash(name);
  for (const auto& entry : entries_) {
    if (entry.hash == hash && header_name_equals(slice(entry.name_offset, entry.name_size), name)) {
      return slice(entry.value_offset, entry.value_size);
    }
  }
  return std::nullopt;
}

HeaderField HeadersReader::at(std::uint64_t index) const {
  const auto& entry = entries_[static_cast<std::size_t>(index)];
  return HeaderField{slice(entry.name_offset, entry.name_size), slice(entry.value_offset, entry.value_size)};
}

// ---------------------------------------------------------------- HeadersWriter

HeadersWriter HeadersWriter::create(std::pmr::memory_resource* resource, std::uint64_t estimated_number_of_headers) {
  HeadersWriter writer{resource};
  if (estimated_number_of_headers != 0) {
    writer.entries_.reserve(static_cast<std::size_t>(estimated_number_of_headers));
  }
  return writer;
}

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
  entries_.emplace_back(std::pmr::string{name, resource()}, std::pmr::string{value, resource()}, hash);
}

void HeadersWriter::append(std::string_view name, std::string_view value) {
  // both strings are allocated with the collection's resource
  entries_.emplace_back(std::pmr::string{name, resource()}, std::pmr::string{value, resource()},
                        detail::header_name_hash(name));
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

tl::expected<std::pmr::string, HeaderError> HeadersWriter::finalize() const {
  // reject a duplicated field name and any field that cannot be serialized
  for (std::uint64_t i = 0; i < size(); i += 1) {
    const auto& entry = entries_[static_cast<std::size_t>(i)];
    const std::string_view name = std::get<0>(entry);
    const std::string_view value = std::get<1>(entry);
    const HeaderError field_error = validate_field(name, value);
    if (field_error != HeaderError::None) {
      return tl::unexpected(field_error);
    }
    for (std::uint64_t j = 0; j < i; j += 1) {
      const auto& previous = entries_[static_cast<std::size_t>(j)];
      if (std::get<2>(previous) == std::get<2>(entry) && header_name_equals(std::get<0>(previous), name)) {
        return tl::unexpected(HeaderError::Duplicate);
      }
    }
  }

  std::pmr::string out{resource()};
  std::uint64_t reserve = 0;
  for (const auto& entry : entries_) {
    reserve += std::get<0>(entry).size() + std::get<1>(entry).size() + 4;
  }
  out.reserve(static_cast<std::size_t>(reserve));
  for (const auto& entry : entries_) {
    out += std::get<0>(entry);
    out += ": ";
    out += std::get<1>(entry);
    out += "\r\n";
  }
  return out;
}

} // namespace kiwaii::http
