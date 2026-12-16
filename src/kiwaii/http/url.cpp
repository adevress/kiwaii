#include <kiwaii/http/url.hpp>

#include <cerrno>
#include <charconv>
#include <fmt/format.h>

namespace kiwaii::http {

Url::Url() : scheme("http"), target("/") {}

Url::Url(std::pmr::memory_resource* resource) : scheme("http", resource), host(resource), target("/", resource) {}

dojio::Result<Url> parse_url(std::string_view text, std::pmr::memory_resource* resource) {
  constexpr std::string_view scheme_sep = "://";
  const auto sep = text.find(scheme_sep);
  if (sep == std::string_view::npos) {
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  const std::string_view scheme = text.substr(0, sep);
  const bool tls = scheme == "https";
  if (scheme != "http" && !tls) {
    return tl::unexpected(dojio::IoError{-EPROTONOSUPPORT});
  }
  std::string_view rest = text.substr(sep + scheme_sep.size());
  // RFC 3986 / RFC 9110: client-side #fragment must never be sent on the wire.
  if (const auto hash = rest.find('#'); hash != std::string_view::npos) {
    rest = rest.substr(0, hash);
  }
  // RFC 3986 section 3.2: authority ends at the first '/', '?' or end of string.
  std::string_view authority = rest;
  std::string_view path_query = "/";
  bool prepend_slash = false;
  const auto delim = rest.find_first_of("/?");
  if (delim != std::string_view::npos) {
    authority = rest.substr(0, delim);
    path_query = rest.substr(delim);
    prepend_slash = (rest[delim] == '?');
  }
  if (authority.empty()) {
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  // Reject userinfo ('@') and backslash ('\\') to prevent URL parser confusion / SSRF.
  if (authority.find('@') != std::string_view::npos || authority.find('\\') != std::string_view::npos) {
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  Url url{resource};
  url.port = tls ? 443 : 80;
  // host[:port]; reject ambiguous multiple colons (unbracketed IPv6).
  const auto colon = authority.rfind(':');
  std::string_view host = authority;
  if (colon != std::string_view::npos) {
    host = authority.substr(0, colon);
    if (host.find(':') != std::string_view::npos) {
      return tl::unexpected(dojio::IoError{-EINVAL});
    }
    const std::string_view port_str = authority.substr(colon + 1);
    std::uint64_t port = 0;
    const auto* first = port_str.data();
    const auto* last = first + port_str.size();
    const auto [ptr, ec] = std::from_chars(first, last, port, 10);
    if (ec != std::errc{} || ptr != last || port == 0 || port > 65535) {
      return tl::unexpected(dojio::IoError{-EINVAL});
    }
    url.port = static_cast<std::uint16_t>(port);
  }
  if (host.empty()) {
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  // Reject control chars, spaces, and non-ASCII bytes in target (RFC 9112 section 3).
  for (const char c : path_query) {
    const auto u = static_cast<unsigned char>(c);
    if (u <= 0x20U || u >= 0x7FU) {
      return tl::unexpected(dojio::IoError{-EINVAL});
    }
  }
  // Validate host characters strictly (DNS hostname / IPv4 literal).
  for (const char c : host) {
    const auto u = static_cast<unsigned char>(c);
    const bool ok =
        (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || c == '.' || c == '-' || c == '_';
    if (!ok) {
      return tl::unexpected(dojio::IoError{-EINVAL});
    }
  }
  url.scheme = tls ? "https" : "http";
  url.host.assign(host.data(), host.size());
  if (prepend_slash) {
    url.target.assign("/");
    url.target.append(path_query.data(), path_query.size());
  } else {
    url.target.assign(path_query.data(), path_query.size());
  }
  return url;
}

bool Url::is_tls() const { return scheme == "https"; }

std::string ipv4_to_string(std::uint32_t address_host_order) {
  return fmt::format("{}.{}.{}.{}", (address_host_order >> 24) & 0xFFu, (address_host_order >> 16) & 0xFFu,
                     (address_host_order >> 8) & 0xFFu, address_host_order & 0xFFu);
}

} // namespace kiwaii::http
