// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/http/url.hpp>

#include <cerrno>
#include <charconv>
#include <optional>
#include <string>

#include <dojio/socket.hpp>

#include "../ip_format.hpp"

namespace kiwaii::http {

namespace {

[[nodiscard]] std::optional<std::uint16_t> parse_port(std::string_view port_str) noexcept {
  if (port_str.empty()) {
    return std::nullopt;
  }
  std::uint64_t port = 0;
  const auto* first = port_str.data();
  const auto* last = first + port_str.size();
  const auto [ptr, ec] = std::from_chars(first, last, port, 10);
  if (ec != std::errc{} || ptr != last || port == 0 || port > 65535) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(port);
}

} // namespace

Url::Url() : scheme("http"), target("/") {}

Url::Url(std::pmr::memory_resource* resource) : scheme("http", resource), host(resource), target("/", resource) {}

dojio::Result<Url> parse_url(std::string_view text, std::pmr::memory_resource* resource) {
  constexpr std::string_view scheme_sep = "://";
  const auto sep = text.find(scheme_sep);
  if (sep == std::string_view::npos) {
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  const std::string_view scheme = text.substr(0, sep);
  // the scheme is case-insensitive and normalized to lowercase (RFC 3986 3.1)
  std::string scheme_lower;
  scheme_lower.reserve(scheme.size());
  for (const char c : scheme) {
    scheme_lower.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c);
  }
  const bool tls = scheme_lower == "https";
  if (scheme_lower != "http" && !tls) {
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
  std::string_view host = authority;
  bool ipv6_literal = false;
  if (authority.front() == '[') {
    // RFC 3986 IPv6 literal: [address] or [address]:port
    const auto close = authority.find(']');
    if (close == std::string_view::npos || close == 1) {
      return tl::unexpected(dojio::IoError{-EINVAL});
    }
    host = authority.substr(1, close - 1);
    if (!dojio::Ipv6Endpoint::parse(host, 1).has_value()) {
      return tl::unexpected(dojio::IoError{-EINVAL});
    }
    ipv6_literal = true;
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':') {
        return tl::unexpected(dojio::IoError{-EINVAL});
      }
      const auto port = parse_port(authority.substr(close + 2));
      if (!port.has_value()) {
        return tl::unexpected(dojio::IoError{-EINVAL});
      }
      url.port = *port;
    }
  } else {
    if (authority.find('[') != std::string_view::npos || authority.find(']') != std::string_view::npos) {
      return tl::unexpected(dojio::IoError{-EINVAL});
    }
    const auto colon = authority.find(':');
    if (colon != std::string_view::npos) {
      // Unbracketed IPv6 literals contain multiple colons and are invalid in URLs.
      if (authority.find(':', colon + 1) != std::string_view::npos) {
        return tl::unexpected(dojio::IoError{-EINVAL});
      }
      host = authority.substr(0, colon);
      const auto port = parse_port(authority.substr(colon + 1));
      if (!port.has_value()) {
        return tl::unexpected(dojio::IoError{-EINVAL});
      }
      url.port = *port;
    }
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
  // Validate host characters strictly (DNS hostname / IPv4 / bracketed IPv6 literal).
  if (!ipv6_literal) {
    for (const char c : host) {
      const auto u = static_cast<unsigned char>(c);
      const bool ok = (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || c == '.' ||
                      c == '-' || c == '_';
      if (!ok) {
        return tl::unexpected(dojio::IoError{-EINVAL});
      }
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

std::string ipv4_to_string(std::uint32_t address_host_order) { return kiwaii::detail::format_ipv4(address_host_order); }

std::string ipv6_to_string(const std::array<std::uint8_t, 16>& address) { return kiwaii::detail::format_ipv6(address); }

} // namespace kiwaii::http
