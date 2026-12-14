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
  // authority ends at the first '/'
  std::string_view authority = rest;
  std::string_view path_query = "/";
  const auto slash = rest.find('/');
  if (slash != std::string_view::npos) {
    authority = rest.substr(0, slash);
    path_query = rest.substr(slash);
  }
  if (authority.empty()) {
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  Url url{resource};
  url.port = tls ? 443 : 80;
  // host[:port]; IPv6 literals are not supported (dojio connects over IPv4)
  const auto colon = authority.rfind(':');
  std::string_view host = authority;
  if (colon != std::string_view::npos) {
    host = authority.substr(0, colon);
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
  // the target is concatenated verbatim into the request line: reject any
  // control byte (space included) so a caller cannot inject a header or a
  // second request-line (RFC 9112 section 3)
  for (const char c : path_query) {
    const auto u = static_cast<unsigned char>(c);
    if (u <= 0x20 || u == 0x7F) {
      return tl::unexpected(dojio::IoError{-EINVAL});
    }
  }
  for (const char c : host) {
    const auto u = static_cast<unsigned char>(c);
    if (u <= 0x20 || u == 0x7F) {
      return tl::unexpected(dojio::IoError{-EINVAL});
    }
  }
  url.scheme = tls ? "https" : "http";
  url.host.assign(host.data(), host.size());
  url.target.assign(path_query.data(), path_query.size());
  return url;
}

bool Url::is_tls() const { return scheme == "https"; }

std::string ipv4_to_string(std::uint32_t address_host_order) {
  return fmt::format("{}.{}.{}.{}", (address_host_order >> 24) & 0xFFu, (address_host_order >> 16) & 0xFFu,
                     (address_host_order >> 8) & 0xFFu, address_host_order & 0xFFu);
}

} // namespace kiwaii::http
