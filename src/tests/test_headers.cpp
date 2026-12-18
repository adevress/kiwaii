// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <kiwaii/http/headers.hpp>

#include <array>
#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

using kiwaii::http::header_name_equals;
using kiwaii::http::HeadersReader;
using kiwaii::http::HeadersWriter;
using kiwaii::http::is_valid_header_name;
using kiwaii::http::header_names::accept;
using kiwaii::http::header_names::access_control_allow_origin;
using kiwaii::http::header_names::age;
using kiwaii::http::header_names::allow;
using kiwaii::http::header_names::authorization;
using kiwaii::http::header_names::cache_control;
using kiwaii::http::header_names::connection;
using kiwaii::http::header_names::content_disposition;
using kiwaii::http::header_names::content_encoding;
using kiwaii::http::header_names::content_length;
using kiwaii::http::header_names::content_type;
using kiwaii::http::header_names::cookie;
using kiwaii::http::header_names::date;
using kiwaii::http::header_names::etag;
using kiwaii::http::header_names::expect;
using kiwaii::http::header_names::host;
using kiwaii::http::header_names::location;
using kiwaii::http::header_names::origin;
using kiwaii::http::header_names::range;
using kiwaii::http::header_names::referer;
using kiwaii::http::header_names::sec_websocket_accept;
using kiwaii::http::header_names::server;
using kiwaii::http::header_names::set_cookie;
using kiwaii::http::header_names::te;
using kiwaii::http::header_names::transfer_encoding;
using kiwaii::http::header_names::user_agent;
using kiwaii::http::header_names::vary;
using kiwaii::http::header_names::www_authenticate;
using kiwaii::http::header_names::x_content_type_options;
using kiwaii::http::header_names::x_forwarded_for;

// HeadersWriter owns its fields: it is movable but deliberately not copyable.
static_assert(std::is_move_constructible_v<HeadersWriter>);
static_assert(std::is_move_assignable_v<HeadersWriter>);
static_assert(std::is_nothrow_move_constructible_v<HeadersWriter>);
static_assert(!std::is_copy_constructible_v<HeadersWriter>);
static_assert(!std::is_copy_assignable_v<HeadersWriter>);

// The well-known field names are constexpr views: usable in a constant
// expression, with the registered capitalisation (acronyms included).
static_assert(content_type == "Content-Type");
static_assert(transfer_encoding == "Transfer-Encoding");
static_assert(user_agent == "User-Agent");
static_assert(set_cookie == "Set-Cookie");
static_assert(etag == "ETag");
static_assert(te == "TE");
static_assert(www_authenticate == "WWW-Authenticate");
static_assert(access_control_allow_origin == "Access-Control-Allow-Origin");
static_assert(sec_websocket_accept == "Sec-WebSocket-Accept");
static_assert(x_forwarded_for == "X-Forwarded-For");

namespace {

/// True when name is a hyphen-separated list of words that each start with an
/// upper-case letter: the canonical CamelCase spelling of a field name.
[[nodiscard]] bool is_camel_case(std::string_view name) {
  bool start_of_word = true;
  for (const char c : name) {
    if (c == '-') {
      if (start_of_word) {
        return false;
      }
      start_of_word = true;
      continue;
    }
    const bool is_upper = c >= 'A' && c <= 'Z';
    const bool is_lower = c >= 'a' && c <= 'z';
    const bool is_digit = c >= '0' && c <= '9';
    if ((!is_upper && !is_lower && !is_digit) || (start_of_word && !is_upper)) {
      return false;
    }
    start_of_word = false;
  }
  return !name.empty() && !start_of_word;
}

} // namespace

TEST_CASE("header names: every well-known field is a valid CamelCase name") {
  const std::array<std::string_view, 30> names = {
      accept,
      access_control_allow_origin,
      age,
      allow,
      authorization,
      cache_control,
      connection,
      content_disposition,
      content_encoding,
      content_length,
      content_type,
      cookie,
      date,
      etag,
      expect,
      host,
      location,
      origin,
      range,
      referer,
      sec_websocket_accept,
      server,
      set_cookie,
      te,
      transfer_encoding,
      user_agent,
      vary,
      www_authenticate,
      x_content_type_options,
      x_forwarded_for,
  };
  for (const std::string_view name : names) {
    const std::string shown{name};
    CAPTURE(shown);
    CHECK(is_valid_header_name(name));
    CHECK(is_camel_case(name));
  }
}

TEST_CASE("header names: constants drive the writer and the reader") {
  HeadersWriter h;
  h.set(content_type, "text/html");
  h.append(set_cookie, "a=1");
  auto blob = h.finalize();
  REQUIRE(blob.has_value());
  CHECK(*blob == "Content-Type: text/html\r\nSet-Cookie: a=1\r\n");
  auto reader = HeadersReader::create(*blob, std::pmr::get_default_resource());
  REQUIRE(reader.has_value());
  CHECK(*reader->get(content_type) == "text/html");
  CHECK(*reader->get("content-type") == "text/html"); // the lookup stays case-insensitive
  CHECK(reader->contains(set_cookie));
}

// ---------------------------------------------------------------- HeadersWriter

TEST_CASE("headers writer: append keeps repeated fields") {
  HeadersWriter h;
  h.append("Set-Cookie", "a=1");
  h.append("set-cookie", "b=2");
  h.append("Other", "x");
  CHECK(h.size() == 3);
  CHECK(*h.get("set-cookie") == "a=1"); // first match wins
  const auto all = h.get_all("Set-Cookie");
  REQUIRE(all.size() == 2);
  CHECK(all[0] == "a=1");
  CHECK(all[1] == "b=2");
  CHECK(h.contains("OTHER"));
}

TEST_CASE("headers writer: set replaces every field with the name") {
  HeadersWriter h;
  h.append("X-A", "1");
  h.append("x-a", "2");
  h.append("X-B", "keep");
  REQUIRE(h.size() == 3);
  h.set("X-A", "3");
  CHECK(h.size() == 2);
  CHECK(*h.get("x-a") == "3");
  CHECK(h.get_all("X-A").size() == 1);
  CHECK(*h.get("x-b") == "keep");
}

TEST_CASE("headers writer: erase removes every field with the name") {
  HeadersWriter h;
  h.append("X-A", "1");
  h.append("X-B", "2");
  h.append("x-a", "3");
  CHECK(h.erase("X-a"));
  CHECK(h.size() == 1);
  CHECK_FALSE(h.erase("X-A"));
  CHECK(*h.get("x-b") == "2");
}

TEST_CASE("headers writer: lookups on an empty or missing field") {
  HeadersWriter h;
  CHECK(h.empty());
  CHECK(h.size() == 0);
  CHECK_FALSE(h.get("host").has_value());
  CHECK_FALSE(h.contains("host"));
  CHECK(h.get_all("host").empty());
  CHECK_FALSE(h.erase("host"));
}

TEST_CASE("headers writer: every allocation uses the supplied memory resource") {
  std::pmr::monotonic_buffer_resource resource;
  HeadersWriter h{&resource, 4};
  CHECK(h.resource() == &resource);
  h.append("Content-Type", "text/html");
  h.append("Set-Cookie", "a=1");
  REQUIRE(h.size() == 2);
  for (const auto& [name, value] : h) {
    CHECK(name.get_allocator().resource() == &resource);
    CHECK(value.get_allocator().resource() == &resource);
  }
  CHECK(h.get_all("set-cookie").get_allocator().resource() == &resource);
}

TEST_CASE("headers writer: finalize serializes every field line, duplicates included") {
  HeadersWriter h;
  h.set("content-type", "text/plain");
  h.append("set-cookie", "a=1");
  h.append("set-cookie", "b=2");
  auto blob = h.finalize();
  REQUIRE(blob.has_value());
  CHECK(*blob == "content-type: text/plain\r\nset-cookie: a=1\r\nset-cookie: b=2\r\n");
}

TEST_CASE("headers writer: finalize rejects an injection or an invalid name") {
  HeadersWriter h;
  h.append("x-bad", "value\r\ninjected: 1");
  CHECK_FALSE(h.finalize().has_value());

  HeadersWriter bad_name;
  bad_name.append("bad name", "value");
  CHECK_FALSE(bad_name.finalize().has_value());
}

// ---------------------------------------------------------------- HeadersReader

TEST_CASE("headers reader: parses a header blob and looks a field up case-insensitively") {
  std::pmr::string blob{"Content-Type: text/html\r\nHost: example.com\r\n"};
  auto reader = HeadersReader::create(std::move(blob));
  REQUIRE(reader.has_value());
  CHECK(reader->size() == 2);
  CHECK(*reader->get("content-type") == "text/html");
  CHECK(*reader->get("HOST") == "example.com");
  CHECK_FALSE(reader->get("accept").has_value());
  CHECK(reader->contains("host"));
}

TEST_CASE("headers reader: keeps every value of a repeated field") {
  std::pmr::string blob{"Set-Cookie: a=1\r\nset-cookie: b=2\r\nOther: x\r\n"};
  auto reader = HeadersReader::create(std::move(blob));
  REQUIRE(reader.has_value());
  CHECK(reader->size() == 3);
  CHECK(*reader->get("set-cookie") == "a=1"); // first match wins
  const auto all = reader->get_all("Set-Cookie");
  REQUIRE(all.size() == 2);
  CHECK(all[0] == "a=1");
  CHECK(all[1] == "b=2");
}

TEST_CASE("headers reader: tolerates LF line endings and trims optional whitespace") {
  std::pmr::string blob{"X-A:   spaced value \nX-B:\t1\t\n"};
  auto reader = HeadersReader::create(std::move(blob));
  REQUIRE(reader.has_value());
  CHECK(*reader->get("x-a") == "spaced value");
  CHECK(*reader->get("x-b") == "1");
}

TEST_CASE("headers reader: rejects header injection and obs-fold") {
  std::pmr::string injection{"X-A: ok\r\nX-B: bad\rvalue\r\n"};
  CHECK_FALSE(HeadersReader::create(std::move(injection)).has_value());

  std::pmr::string obs_fold{"X-A: first\r\n  continued\r\n"};
  CHECK_FALSE(HeadersReader::create(std::move(obs_fold)).has_value());

  std::pmr::string no_colon{"broken\r\n"};
  CHECK_FALSE(HeadersReader::create(std::move(no_colon)).has_value());
}

TEST_CASE("headers reader: every allocation uses the blob's memory resource") {
  std::pmr::monotonic_buffer_resource resource;
  std::pmr::string blob{"X-A: 1\r\nX-B: 2\r\n", &resource};
  auto reader = HeadersReader::create(std::move(blob));
  REQUIRE(reader.has_value());
  CHECK(reader->resource() == &resource);
}

TEST_CASE("headers reader: create from a view copies into the resource") {
  std::pmr::monotonic_buffer_resource resource;
  auto reader = HeadersReader::create("X-A: 1\r\n", &resource);
  REQUIRE(reader.has_value());
  CHECK(reader->resource() == &resource);
  CHECK(*reader->get("x-a") == "1");
}

TEST_CASE("header_name_equals") {
  CHECK(header_name_equals("Host", "HOST"));
  CHECK(header_name_equals("content-length", "Content-Length"));
  CHECK_FALSE(header_name_equals("Host", "Hosts"));
  CHECK_FALSE(header_name_equals("Host", "Hos"));
}
