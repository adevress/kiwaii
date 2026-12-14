#include <kiwaii/http/escape.hpp>

#include <cstdint>

namespace kiwaii::http {

namespace {

/// True when value is in the URL-unreserved set (RFC 3986 section 2.3).
[[nodiscard]] bool is_url_unreserved(std::uint32_t value) noexcept {
  return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') || (value >= '0' && value <= '9') ||
         value == '-' || value == '_' || value == '.' || value == '~';
}

} // namespace

void append_html_escaped(std::pmr::string& out, std::string_view text) {
  for (std::uint64_t i = 0; i < static_cast<std::uint64_t>(text.size()); i += 1) {
    switch (text[static_cast<std::uint64_t>(i)]) {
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
      out += text[static_cast<std::uint64_t>(i)];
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
  for (std::uint64_t i = 0; i < static_cast<std::uint64_t>(text.size()); i += 1) {
    const auto value = static_cast<std::uint32_t>(static_cast<unsigned char>(text[static_cast<std::uint64_t>(i)]));
    if (is_url_unreserved(value)) {
      out += static_cast<char>(value);
    } else {
      out += '%';
      out += hex[static_cast<std::uint64_t>(value >> 4)];
      out += hex[static_cast<std::uint64_t>(value & 0x0FU)];
    }
  }
}

std::pmr::string percent_encode(std::string_view text, std::pmr::memory_resource* resource) {
  std::pmr::string out{resource};
  out.reserve(text.size());
  append_percent_encoded(out, text);
  return out;
}

} // namespace kiwaii::http
