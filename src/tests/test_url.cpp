// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <kiwaii/http/url.hpp>

namespace http = kiwaii::http;

TEST_CASE("parse_url: full url") {
  auto u = http::parse_url("http://example.com:8080/some/path?a=1");
  REQUIRE(u.has_value());
  CHECK(u->scheme == "http");
  CHECK(u->host == "example.com");
  CHECK(u->port == 8080);
  CHECK(u->target == "/some/path?a=1");
}

TEST_CASE("parse_url: defaults") {
  auto u = http::parse_url("http://example.com");
  REQUIRE(u.has_value());
  CHECK(u->port == 80);
  CHECK(u->target == "/");
  CHECK_FALSE(u->is_tls());
}

TEST_CASE("parse_url: https defaults to port 443 and enables tls") {
  auto u = http::parse_url("https://example.com/path");
  REQUIRE(u.has_value());
  CHECK(u->scheme == "https");
  CHECK(u->port == 443);
  CHECK(u->is_tls());
  CHECK(u->target == "/path");

  auto explicit_port = http::parse_url("https://example.com:8443/");
  REQUIRE(explicit_port.has_value());
  CHECK(explicit_port->port == 8443);
  CHECK(explicit_port->is_tls());
}

TEST_CASE("parse_url: host only with path") {
  auto u = http::parse_url("http://127.0.0.1/ping");
  REQUIRE(u.has_value());
  CHECK(u->host == "127.0.0.1");
  CHECK(u->target == "/ping");
}

TEST_CASE("parse_url: IPv6 literals") {
  auto loopback = http::parse_url("http://[::1]");
  REQUIRE(loopback.has_value());
  CHECK(loopback->scheme == "http");
  CHECK(loopback->host == "::1");
  CHECK(loopback->port == 80);
  CHECK(loopback->target == "/");

  auto with_port = http::parse_url("http://[::1]:8080/v6/path?k=v");
  REQUIRE(with_port.has_value());
  CHECK(with_port->host == "::1");
  CHECK(with_port->port == 8080);
  CHECK(with_port->target == "/v6/path?k=v");

  auto tls_v6 = http::parse_url("https://[2001:db8::1]/status");
  REQUIRE(tls_v6.has_value());
  CHECK(tls_v6->scheme == "https");
  CHECK(tls_v6->host == "2001:db8::1");
  CHECK(tls_v6->port == 443);
  CHECK(tls_v6->is_tls());
  CHECK(tls_v6->target == "/status");
}

TEST_CASE("parse_url: the scheme is case-insensitive and normalized to lowercase") {
  auto upper = http::parse_url("HTTP://example.com/path");
  REQUIRE(upper.has_value());
  CHECK(upper->scheme == "http");
  CHECK(upper->host == "example.com");
  CHECK(upper->port == 80);
  CHECK(upper->target == "/path");
  CHECK_FALSE(upper->is_tls());

  auto mixed = http::parse_url("HtTpS://example.com/secure");
  REQUIRE(mixed.has_value());
  CHECK(mixed->scheme == "https");
  CHECK(mixed->port == 443);
  CHECK(mixed->is_tls());
}

TEST_CASE("parse_url: rejects unsupported schemes and malformed input") {
  CHECK_FALSE(http::parse_url("ftp://example.com").has_value());
  CHECK_FALSE(http::parse_url("example.com").has_value());
  CHECK_FALSE(http::parse_url("http://").has_value());
  CHECK_FALSE(http::parse_url("http://host:0/").has_value());
  CHECK_FALSE(http::parse_url("http://host:99999/").has_value());
  CHECK_FALSE(http::parse_url("http://host:abc/").has_value());
  CHECK_FALSE(http::parse_url("http://[::1").has_value());
  CHECK_FALSE(http::parse_url("http://[]/").has_value());
  CHECK_FALSE(http::parse_url("http://[::1]80/").has_value());
  CHECK_FALSE(http::parse_url("http://[::1]:0/").has_value());
  CHECK_FALSE(http::parse_url("http://[::1]:/").has_value());
  CHECK_FALSE(http::parse_url("http://[not-ipv6]/").has_value());
  CHECK_FALSE(http::parse_url("http://::1:80/").has_value());
  CHECK_FALSE(http::parse_url("http://bad]host/").has_value());
}

TEST_CASE("ipv4_to_string and ipv6_to_string") {
  CHECK(http::ipv4_to_string(0x7F000001u) == "127.0.0.1");
  CHECK(http::ipv4_to_string(0x00000000u) == "0.0.0.0");
  CHECK(http::ipv4_to_string(0xFFFFFFFFu) == "255.255.255.255");

  const std::array<std::uint8_t, 16> loopback{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  CHECK(http::ipv6_to_string(loopback) == "::1");
  const std::array<std::uint8_t, 16> doc{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  CHECK(http::ipv6_to_string(doc) == "2001:db8::1");
}
