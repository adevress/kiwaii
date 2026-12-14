#include <doctest/doctest.h>

#include <kiwaii/http/headers.hpp>

#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

using kiwaii::http::header_name_equals;
using kiwaii::http::HeadersReader;
using kiwaii::http::HeadersWriter;

// HeadersWriter owns its fields: it is movable but deliberately not copyable.
static_assert(std::is_move_constructible_v<HeadersWriter>);
static_assert(std::is_move_assignable_v<HeadersWriter>);
static_assert(std::is_nothrow_move_constructible_v<HeadersWriter>);
static_assert(!std::is_copy_constructible_v<HeadersWriter>);
static_assert(!std::is_copy_assignable_v<HeadersWriter>);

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
