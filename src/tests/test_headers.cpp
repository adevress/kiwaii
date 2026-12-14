#include <doctest/doctest.h>

#include <kiwaii/http/headers.hpp>
#include <kiwaii/http/headers_internal.hpp>

#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>

using kiwaii::http::header_name_equals;
using kiwaii::http::HeadersReader;
using kiwaii::http::HeadersWriter;
using kiwaii::http::detail::header_name_hash;

// HeadersWriter owns its fields: it is movable but deliberately not copyable.
static_assert(std::is_move_constructible_v<HeadersWriter>);
static_assert(std::is_move_assignable_v<HeadersWriter>);
static_assert(std::is_nothrow_move_constructible_v<HeadersWriter>);
static_assert(!std::is_copy_constructible_v<HeadersWriter>);
static_assert(!std::is_copy_assignable_v<HeadersWriter>);

// ---------------------------------------------------------------- HeadersWriter

TEST_CASE("headers writer: add replaces the value of an existing name, case-insensitively") {
  HeadersWriter h;
  h.add("Content-Type", "text/html");
  CHECK(h.size() == 1);
  h.add("content-type", "application/json"); // same name, different case
  CHECK(h.size() == 1);
  CHECK(*h.get("CONTENT-TYPE") == "application/json"); // last value wins
  CHECK(h.get_all("Content-Type").size() == 1);
  CHECK(h.contains("cOnTeNt-TyPe"));
  CHECK_FALSE(h.contains("accept"));
}

TEST_CASE("headers writer: add keeps the case of the first insertion") {
  HeadersWriter h;
  h.add("X-Custom-Header", "1");
  h.add("x-custom-header", "2");
  REQUIRE(h.size() == 1);
  const auto& [name, value, hash] = *h.begin();
  CHECK(name == "X-Custom-Header");
  CHECK(value == "2");
  CHECK(hash == header_name_hash("x-custom-header"));
}

TEST_CASE("headers writer: add keeps distinct names") {
  HeadersWriter h;
  h.add("A", "1");
  h.add("B", "2");
  h.add("AA", "3");
  CHECK(h.size() == 3);
  CHECK(*h.get("a") == "1");
  CHECK(*h.get("b") == "2");
  CHECK(*h.get("aa") == "3");
}

TEST_CASE("headers writer: add does not disturb the position of a replaced field") {
  HeadersWriter h;
  h.add("A", "1");
  h.add("B", "2");
  h.add("A", "3");
  std::string order;
  for (const auto& [name, value, hash] : h) {
    (void)hash;
    order += name;
    order += value;
  }
  CHECK(order == "A3B2");
}

TEST_CASE("headers writer: append preserves repeated fields") {
  HeadersWriter h;
  h.append("Content-Type", "text/html");
  h.append("content-type", "application/json");
  CHECK(h.size() == 2);
  CHECK(*h.get("content-type") == "text/html"); // first match wins
  const auto all = h.get_all("Content-Type");
  REQUIRE(all.size() == 2);
  CHECK(all[0] == "text/html");
  CHECK(all[1] == "application/json");
}

TEST_CASE("headers writer: set replaces every field with the name") {
  HeadersWriter h;
  h.append("X-A", "1");
  h.append("x-a", "2");
  h.add("X-B", "keep");
  REQUIRE(h.size() == 3); // duplicates are only produced by append
  h.set("X-A", "3");
  CHECK(h.size() == 2);
  CHECK(*h.get("x-a") == "3");
  CHECK(h.get_all("X-A").size() == 1);
  CHECK(*h.get("x-b") == "keep");
}

TEST_CASE("headers writer: erase removes every field with the name") {
  HeadersWriter h;
  h.add("X-A", "1");
  h.add("X-B", "2");
  h.add("x-a", "3");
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
  h.add("Content-Type", "text/html");
  h.append("Set-Cookie", "a=1");
  REQUIRE(h.size() == 2);
  for (const auto& [name, value, hash] : h) {
    (void)hash;
    CHECK(name.get_allocator().resource() == &resource);
    CHECK(value.get_allocator().resource() == &resource);
  }
  CHECK(h.get_all("set-cookie").get_allocator().resource() == &resource);
}

TEST_CASE("headers writer: finalize serializes every field line") {
  HeadersWriter h;
  h.set("content-type", "text/plain");
  h.set("content-length", "5");
  auto blob = h.finalize();
  REQUIRE(blob.has_value());
  CHECK(*blob == "content-type: text/plain\r\ncontent-length: 5\r\n");
}

TEST_CASE("headers writer: finalize rejects a duplicated field name") {
  HeadersWriter h;
  h.append("set-cookie", "a=1");
  h.append("Set-Cookie", "b=2");
  CHECK_FALSE(h.finalize().has_value());
}

TEST_CASE("headers writer: finalize rejects an injection or an invalid name") {
  HeadersWriter h;
  h.set("x-bad", "value\r\ninjected: 1");
  CHECK_FALSE(h.finalize().has_value());

  HeadersWriter bad_name;
  bad_name.set("bad name", "value");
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

TEST_CASE("headers reader: tolerates LF line endings and trims optional whitespace") {
  std::pmr::string blob{"X-A:   spaced value \nX-B:\t1\t\n"};
  auto reader = HeadersReader::create(std::move(blob));
  REQUIRE(reader.has_value());
  CHECK(*reader->get("x-a") == "spaced value");
  CHECK(*reader->get("x-b") == "1");
}

TEST_CASE("headers reader: rejects a duplicated field name") {
  std::pmr::string blob{"Host: a\r\nhost: b\r\n"};
  CHECK_FALSE(HeadersReader::create(std::move(blob)).has_value());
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
