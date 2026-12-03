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
using kiwaii::http::Headers;
using kiwaii::http::detail::header_name_hash;

// Headers owns its fields: it is movable but deliberately not copyable.
static_assert(std::is_move_constructible_v<Headers>);
static_assert(std::is_move_assignable_v<Headers>);
static_assert(std::is_nothrow_move_constructible_v<Headers>);
static_assert(!std::is_copy_constructible_v<Headers>);
static_assert(!std::is_copy_assignable_v<Headers>);

TEST_CASE("headers: add replaces the value of an existing name, case-insensitively") {
  Headers h;
  h.add("Content-Type", "text/html");
  CHECK(h.size() == 1);
  h.add("content-type", "application/json"); // same name, different case
  CHECK(h.size() == 1);
  CHECK(*h.get("CONTENT-TYPE") == "application/json"); // last value wins
  CHECK(h.get_all("Content-Type").size() == 1);
  CHECK(h.contains("cOnTeNt-TyPe"));
  CHECK_FALSE(h.contains("accept"));
}

TEST_CASE("headers: add keeps the case of the first insertion") {
  Headers h;
  h.add("X-Custom-Header", "1");
  h.add("x-custom-header", "2");
  REQUIRE(h.size() == 1);
  const auto& [name, value, hash] = *h.begin();
  CHECK(name == "X-Custom-Header");
  CHECK(value == "2");
  CHECK(hash == header_name_hash("x-custom-header"));
}

TEST_CASE("headers: add keeps distinct names") {
  Headers h;
  h.add("A", "1");
  h.add("B", "2");
  h.add("AA", "3");
  CHECK(h.size() == 3);
  CHECK(*h.get("a") == "1");
  CHECK(*h.get("b") == "2");
  CHECK(*h.get("aa") == "3");
}

TEST_CASE("headers: add does not disturb the position of a replaced field") {
  Headers h;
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

TEST_CASE("headers: append preserves repeated fields") {
  Headers h;
  h.append("Content-Type", "text/html");
  h.append("content-type", "application/json");
  CHECK(h.size() == 2);
  CHECK(*h.get("content-type") == "text/html"); // first match wins
  const auto all = h.get_all("Content-Type");
  REQUIRE(all.size() == 2);
  CHECK(all[0] == "text/html");
  CHECK(all[1] == "application/json");
}

TEST_CASE("headers: set replaces every field with the name") {
  Headers h;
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

TEST_CASE("headers: erase removes every field with the name") {
  Headers h;
  h.add("X-A", "1");
  h.add("X-B", "2");
  h.add("x-a", "3");
  CHECK(h.erase("X-a"));
  CHECK(h.size() == 1);
  CHECK_FALSE(h.erase("X-A"));
  CHECK(*h.get("x-b") == "2");
}

TEST_CASE("headers: erase removes all duplicates produced by append") {
  Headers h;
  h.append("Set-Cookie", "a=1");
  h.append("set-cookie", "b=2");
  h.add("Other", "x");
  CHECK(h.size() == 3);
  CHECK(h.erase("SET-COOKIE"));
  CHECK(h.size() == 1);
  CHECK(h.get_all("set-cookie").empty());
  CHECK(*h.get("other") == "x");
}

TEST_CASE("headers: lookups on an empty or missing field") {
  Headers h;
  CHECK(h.empty());
  CHECK(h.size() == 0);
  CHECK_FALSE(h.get("host").has_value());
  CHECK_FALSE(h.contains("host"));
  CHECK(h.get_all("host").empty());
  CHECK_FALSE(h.erase("host"));
}

TEST_CASE("headers: move construction transfers the fields") {
  std::pmr::monotonic_buffer_resource resource;
  Headers a{&resource, 4};
  a.add("Host", "example.com");
  a.add("Accept", "*/*");

  Headers b{std::move(a)};
  CHECK(b.resource() == &resource);
  REQUIRE(b.size() == 2);
  CHECK(*b.get("host") == "example.com");
  CHECK(*b.get("accept") == "*/*");
  // the moved-from collection is valid though unspecified; here it is empty
  CHECK(a.empty());
}

TEST_CASE("headers: move assignment replaces the destination") {
  Headers a;
  a.add("A", "1");
  a.add("B", "2");

  Headers b;
  b.add("Discarded", "x");
  b = std::move(a);
  CHECK(b.size() == 2);
  CHECK_FALSE(b.contains("discarded"));
  CHECK(*b.get("a") == "1");
  CHECK(*b.get("b") == "2");
  CHECK(a.empty());
}

TEST_CASE("headers: clear empties the collection") {
  Headers h;
  h.add("A", "1");
  h.add("B", "2");
  h.clear();
  CHECK(h.empty());
  CHECK(h.size() == 0);
  CHECK_FALSE(h.contains("A"));
}

TEST_CASE("headers: empty values and names are stored") {
  Headers h;
  h.add("X-Empty", "");
  CHECK(h.size() == 1);
  CHECK(*h.get("x-empty") == "");
  h.add("", "value");
  CHECK(h.size() == 2);
  CHECK(*h.get("") == "value");
}

TEST_CASE("headers: iteration preserves insertion order") {
  Headers h;
  h.add("B", "1");
  h.add("A", "2");
  h.add("C", "3");
  std::string order;
  for (const auto& [name, value, hash] : h) {
    (void)hash;
    order += name;
    order += value;
  }
  CHECK(order == "B1A2C3");
}

TEST_CASE("headers: constructor reserves the estimated number of fields") {
  Headers none{std::pmr::get_default_resource(), 0};
  CHECK(none.capacity() == 0);

  Headers h{std::pmr::get_default_resource(), 64};
  CHECK(h.capacity() >= 64);
  CHECK(h.empty());

  // adding up to the estimate does not reallocate
  std::pmr::monotonic_buffer_resource resource;
  Headers r{&resource, 4};
  const std::uint64_t capacity = r.capacity();
  r.add("a", "1");
  r.add("b", "2");
  r.add("c", "3");
  r.add("d", "4");
  CHECK(r.capacity() == capacity);
}

TEST_CASE("headers: every allocation uses the supplied memory resource") {
  std::pmr::monotonic_buffer_resource resource;
  Headers h{&resource, 4};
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

TEST_CASE("headers: a 32-bit hash collision keeps the two fields distinct") {
  // These two names collide in the 32-bit SipHash used by Headers: the hash is
  // only a filter, a hash-only match must be resolved by comparing the names.
  REQUIRE(header_name_hash("x34435") == header_name_hash("x48132"));
  Headers h;
  h.add("x34435", "1");
  CHECK(h.size() == 1);
  h.add("x48132", "2"); // same hash, different name -> appended
  CHECK(h.size() == 2);
  CHECK(*h.get("x34435") == "1");
  CHECK(*h.get("x48132") == "2");
  CHECK(h.get_all("x34435").size() == 1);
  CHECK(h.get_all("x48132").size() == 1);

  // replacing one colliding name must not touch the other
  h.add("X34435", "3");
  CHECK(h.size() == 2);
  CHECK(*h.get("x34435") == "3");
  CHECK(*h.get("x48132") == "2");

  // erasing one colliding name must leave the other in place
  CHECK(h.erase("x34435"));
  CHECK(h.size() == 1);
  CHECK_FALSE(h.contains("x34435"));
  CHECK(*h.get("x48132") == "2");

  // and set() must collapse only the requested name
  h.add("x34435", "4");
  CHECK(h.size() == 2);
  h.set("x48132", "5");
  CHECK(h.size() == 2);
  CHECK(*h.get("x34435") == "4");
  CHECK(*h.get("x48132") == "5");
}

TEST_CASE("headers: hash collision with a repeated append is fully erased") {
  REQUIRE(header_name_hash("x34435") == header_name_hash("x48132"));
  Headers h;
  h.append("x34435", "a");
  h.append("x48132", "b");
  h.append("X34435", "c");
  CHECK(h.size() == 3);
  CHECK(h.erase("x34435"));
  CHECK(h.size() == 1);
  CHECK(*h.get("x48132") == "b");
}

TEST_CASE("header_name_equals") {
  CHECK(header_name_equals("Host", "HOST"));
  CHECK(header_name_equals("content-length", "Content-Length"));
  CHECK_FALSE(header_name_equals("Host", "Hosts"));
  CHECK_FALSE(header_name_equals("Host", "Hos"));
}
