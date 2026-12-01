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

TEST_CASE("parse_url: rejects unsupported schemes and malformed input") {
  CHECK_FALSE(http::parse_url("ftp://example.com").has_value());
  CHECK_FALSE(http::parse_url("example.com").has_value());
  CHECK_FALSE(http::parse_url("http://").has_value());
  CHECK_FALSE(http::parse_url("http://host:0/").has_value());
  CHECK_FALSE(http::parse_url("http://host:99999/").has_value());
  CHECK_FALSE(http::parse_url("http://host:abc/").has_value());
}

TEST_CASE("ipv4_to_string") {
  CHECK(http::ipv4_to_string(0x7F000001u) == "127.0.0.1");
  CHECK(http::ipv4_to_string(0x00000000u) == "0.0.0.0");
  CHECK(http::ipv4_to_string(0xFFFFFFFFu) == "255.255.255.255");
}
