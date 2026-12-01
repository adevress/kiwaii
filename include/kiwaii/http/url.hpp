#pragma once

/// Parsing of absolute HTTP and HTTPS URLs. The "http" scheme uses plain TCP;
/// the "https" scheme adds a TLS session (see kiwaii/tls) on top of it.

#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>

#include <dojio/result.hpp>

namespace kiwaii::http {

/// A parsed absolute HTTP(S) URL: scheme://host[:port][/path[?query]]
///
/// The string fields are std::pmr strings: parse_url (or the resource
/// constructor) allocates them with the supplied memory resource.
struct Url {
  std::pmr::string scheme;
  std::pmr::string host;
  std::uint16_t port = 80;
  std::pmr::string target; // path + query, always starts with '/'

  Url();
  /// Constructs a default URL whose fields are allocated with resource.
  explicit Url(std::pmr::memory_resource* resource);

  /// True when the URL must be fetched over TLS (the "https" scheme, default
  /// port 443). The determination is an implementation detail of the URL.
  [[nodiscard]] bool is_tls() const;
};

/// Parses an absolute HTTP(S) URL. Fails with IoError{-EINVAL} on malformed
/// input and with IoError{-EPROTONOSUPPORT} for other schemes. The URL fields
/// are allocated with resource (defaults to the process default resource).
[[nodiscard]] dojio::Result<Url> parse_url(std::string_view text,
                                           std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Formats an IPv4 address in host byte order as dotted-quad ("127.0.0.1").
[[nodiscard]] std::string ipv4_to_string(std::uint32_t address_host_order);

} // namespace kiwaii::http
