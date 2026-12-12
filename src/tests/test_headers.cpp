#include <doctest/doctest.h>

#include <kiwaii/http/headers.hpp>
#include <kiwaii/http/headers_internal.hpp>

#include <array>
#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>

using kiwaii::http::header_name_equals;
using kiwaii::http::HeaderError;
using kiwaii::http::HeadersReader;
using kiwaii::http::HeadersWriter;
using kiwaii::http::detail::header_name_hash;

// Both handles own their storage: movable, deliberately not copyable.
static_assert(std::is_move_constructible_v<HeadersReader>);
static_assert(std::is_move_assignable_v<HeadersReader>);
static_assert(std::is_nothrow_move_constructible_v<HeadersReader>);
static_assert(!std::is_copy_constructible_v<HeadersReader>);
static_assert(!std::is_copy_assignable_v<HeadersReader>);
static_assert(std::is_move_constructible_v<HeadersWriter>);
static_assert(std::is_move_assignable_v<HeadersWriter>);
static_assert(!std::is_copy_constructible_v<HeadersWriter>);

TEST_CASE("headers reader: parses a header section and answers lookups") {
  auto reader = HeadersReader::parse("Content-Type: text/html\r\nHost: example.com\r\n");
  REQUIRE(reader.has_value());
  CHECK(reader->size() == 2);
  CHECK_FALSE(reader->empty());
  CHECK(*reader->get("content-type") == "text/html");
  CHECK(*reader->get("CONTENT-TYPE") == "text/html");
  CHECK(*reader->get("host") == "example.com");
  CHECK(reader->contains("hOsT"));
  CHECK_FALSE(reader->contains("accept"));
  CHECK_FALSE(reader->get("accept").has_value());
}

TEST_CASE("headers reader: optional whitespace around the value is stripped") {
  auto reader = HeadersReader::parse("x-a: \t value \t\r\nx-b:value\r\nx-c:\r\n");
  REQUIRE(reader.has_value());
  CHECK(*reader->get("x-a") == "value");
  CHECK(*reader->get("x-b") == "value");
  CHECK(*reader->get("x-c") == "");
}

TEST_CASE("headers reader: iteration keeps wire order and the field case") {
  auto reader = HeadersReader::parse("X-First: 1\r\nx-second: 2\r\n");
  REQUIRE(reader.has_value());
  std::string names;
  std::string values;
  for (const auto field : *reader) {
    names += field.name;
    names += ';';
    values += field.value;
    values += ';';
  }
  CHECK(names == "X-First;x-second;");
  CHECK(values == "1;2;");
}

TEST_CASE("headers reader: a duplicated field is an error") {
  auto reader = HeadersReader::parse("x-a: 1\r\nX-A: 2\r\n");
  REQUIRE_FALSE(reader.has_value());
  CHECK(reader.error() == HeaderError::Duplicate);
}

TEST_CASE("headers reader: injection and malformed input are rejected") {
  CHECK(HeadersReader::parse("bad name: v\r\n").error() == HeaderError::InvalidName);
  CHECK(HeadersReader::parse("x-a : v\r\n").error() == HeaderError::InvalidName);
  CHECK(HeadersReader::parse("x-a: va\rlue\r\n").error() == HeaderError::Malformed);
  CHECK(HeadersReader::parse("x-a: va\nlue\r\n").error() == HeaderError::Malformed);
  CHECK(HeadersReader::parse(std::string_view{"x-a: va\0lue\r\n", 13}).error() == HeaderError::Malformed);
  CHECK(HeadersReader::parse("x-a: v\n").error() == HeaderError::Malformed);
  CHECK(HeadersReader::parse("missing colon\r\n").error() == HeaderError::MissingColon);
  CHECK(HeadersReader::parse("x-a: 1\r\n folded\r\n").error() == HeaderError::ObsFold);
  CHECK(HeadersReader::parse("x-a: 1\r\n\r\nx-b: 2\r\n").error() == HeaderError::Malformed);
}

TEST_CASE("headers reader: a final empty line is tolerated") {
  auto reader = HeadersReader::parse("x-a: 1\r\n\r\n");
  REQUIRE(reader.has_value());
  CHECK(*reader->get("x-a") == "1");
}

TEST_CASE("headers reader: allocations go to the supplied resource") {
  std::array<std::byte, 4096> arena{};
  std::pmr::monotonic_buffer_resource resource{arena.data(), arena.size()};
  auto reader = HeadersReader::parse("x-a: value\r\n", &resource);
  REQUIRE(reader.has_value());
  CHECK(reader->resource() == &resource);
  CHECK(*reader->get("x-a") == "value");
}

TEST_CASE("headers writer: add replaces the value of an existing name, case-insensitively") {
  auto writer = HeadersWriter::create(std::pmr::get_default_resource());
  writer.add("Content-Type", "text/html");
  CHECK(writer.size() == 1);
  writer.add("content-type", "application/json"); // same name, different case
  CHECK(writer.size() == 1);
  CHECK(*writer.get("CONTENT-TYPE") == "application/json"); // last value wins
  CHECK(writer.get_all("Content-Type").size() == 1);
  CHECK(writer.contains("cOnTeNt-TyPe"));
  CHECK_FALSE(writer.contains("accept"));
}

TEST_CASE("headers writer: add keeps the case of the first insertion") {
  auto writer = HeadersWriter::create(std::pmr::get_default_resource());
  writer.add("X-Custom-Header", "1");
  writer.add("x-custom-header", "2");
  REQUIRE(writer.size() == 1);
  const auto& [name, value, hash] = *writer.begin();
  CHECK(name == "X-Custom-Header");
  CHECK(value == "2");
  CHECK(hash == header_name_hash("x-custom-header"));
}

TEST_CASE("headers writer: add keeps distinct names") {
  auto writer = HeadersWriter::create(std::pmr::get_default_resource());
  writer.add("A", "1");
  writer.add("B", "2");
  writer.add("AA", "3");
  CHECK(writer.size() == 3);
  CHECK(*writer.get("a") == "1");
  CHECK(*writer.get("b") == "2");
  CHECK(*writer.get("aa") == "3");
}

TEST_CASE("headers writer: append preserves repeated fields and set collapses them") {
  auto writer = HeadersWriter::create(std::pmr::get_default_resource());
  writer.append("Content-Type", "text/html");
  writer.append("content-type", "application/json");
  CHECK(writer.size() == 2);
  CHECK(*writer.get("content-type") == "text/html"); // first match wins
  const auto all = writer.get_all("Content-Type");
  REQUIRE(all.size() == 2);
  CHECK(all[0] == "text/html");
  CHECK(all[1] == "application/json");
  writer.set("CONTENT-TYPE", "text/plain");
  CHECK(writer.size() == 1);
  CHECK(*writer.get("content-type") == "text/plain");
}

TEST_CASE("headers writer: erase removes every field with the name") {
  auto writer = HeadersWriter::create(std::pmr::get_default_resource());
  writer.append("A", "1");
  writer.append("a", "2");
  writer.add("B", "3");
  CHECK(writer.erase("a"));
  CHECK(writer.size() == 1);
  CHECK_FALSE(writer.erase("a"));
  CHECK(writer.contains("b"));
}

TEST_CASE("headers writer: finalize serializes the fields in order") {
  auto writer = HeadersWriter::create(std::pmr::get_default_resource());
  writer.add("Host", "example.com");
  writer.add("Content-Length", "0");
  const auto block = writer.finalize();
  REQUIRE(block.has_value());
  CHECK(*block == "Host: example.com\r\nContent-Length: 0\r\n");
}

TEST_CASE("headers writer: finalize rejects duplicated fields") {
  auto writer = HeadersWriter::create(std::pmr::get_default_resource());
  writer.append("X-A", "1");
  writer.append("x-a", "2");
  const auto block = writer.finalize();
  REQUIRE_FALSE(block.has_value());
  CHECK(block.error() == HeaderError::Duplicate);
}

TEST_CASE("headers writer: finalize rejects invalid and injected fields") {
  auto writer = HeadersWriter::create(std::pmr::get_default_resource());
  writer.add("bad name", "v");
  auto block = writer.finalize();
  REQUIRE_FALSE(block.has_value());
  CHECK(block.error() == HeaderError::InvalidName);

  auto injected = HeadersWriter::create(std::pmr::get_default_resource());
  injected.add("x-a", "value\r\nInjected: 1");
  block = injected.finalize();
  REQUIRE_FALSE(block.has_value());
  CHECK(block.error() == HeaderError::Injection);
}

TEST_CASE("headers writer: allocations go to the supplied resource") {
  std::array<std::byte, 4096> arena{};
  std::pmr::monotonic_buffer_resource resource{arena.data(), arena.size()};
  auto writer = HeadersWriter::create(&resource);
  CHECK(writer.resource() == &resource);
  writer.add("x-a", "value");
  CHECK(writer.resource() == &resource);
  const auto block = writer.finalize();
  REQUIRE(block.has_value());
  CHECK(block->get_allocator().resource() == &resource);
}

TEST_CASE("headers writer: a round-trip through finalize and reader keeps the fields") {
  auto writer = HeadersWriter::create(std::pmr::get_default_resource());
  writer.add("Host", "example.com");
  writer.add("X-Custom", "value");
  auto block = writer.finalize();
  REQUIRE(block.has_value());
  auto reader = HeadersReader::create(std::move(*block));
  REQUIRE(reader.has_value());
  CHECK(*reader->get("host") == "example.com");
  CHECK(*reader->get("x-custom") == "value");
}

TEST_CASE("header_name_equals is case-insensitive") {
  CHECK(header_name_equals("Content-Type", "content-type"));
  CHECK_FALSE(header_name_equals("Content-Type", "content-type2"));
  CHECK_FALSE(header_name_equals("A", "B"));
}

TEST_CASE("header name hash is case-insensitive and collision-resistant") {
  CHECK(header_name_hash("Content-Type") == header_name_hash("content-type"));
  CHECK(header_name_hash("A") != header_name_hash("B"));

  // Two names that collide in the 32-bit hash must remain distinct fields: the
  // hash is only a lookup filter.
  const char* a = "x-a";
  const char* b = "x-b";
  CHECK(header_name_hash(a) != header_name_hash(b));
  auto writer = HeadersWriter::create(std::pmr::get_default_resource());
  writer.add(a, "1");
  writer.add(b, "2");
  CHECK(writer.size() == 2);
  CHECK(*writer.get(a) == "1");
  CHECK(*writer.get(b) == "2");
}
