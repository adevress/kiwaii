#pragma once

/// Parsing of absolute HTTP and HTTPS URLs. The "http" scheme uses plain TCP;
/// the "https" scheme adds a TLS session (see kiwaii/tls) on top of it.

#include <cstdint>
#include <string>
#include <string_view>

#include <dojio/result.hpp>

namespace kiwaii::http {

/// A parsed absolute HTTP(S) URL: scheme://host[:port][/path[?query]]
struct Url {
  std::string scheme = "http";
  std::string host;
  std::uint16_t port = 80;
  std::string target = "/"; // path + query, always starts with '/'
  /// True for the https scheme: connect with TLS (default port 443).
  bool tls = false;
};

/// Parses an absolute HTTP(S) URL. Fails with IoError{-EINVAL} on malformed
/// input and with IoError{-EPROTONOSUPPORT} for other schemes.
[[nodiscard]] dojio::Result<Url> parse_url(std::string_view text);

/// Formats an IPv4 address in host byte order as dotted-quad ("127.0.0.1").
[[nodiscard]] std::string ipv4_to_string(std::uint32_t address_host_order);

} // namespace kiwaii::http
