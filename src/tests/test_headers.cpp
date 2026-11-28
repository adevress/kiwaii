#include <doctest/doctest.h>

#include <kiwaii/http/headers.hpp>

using kiwaii::http::Headers;

TEST_CASE("headers: add/get are case-insensitive") {
  Headers h;
  h.add("Content-Type", "text/html");
  h.add("content-type", "application/json");
  CHECK(h.size() == 2);
  CHECK(h.get("CONTENT-TYPE").has_value());
  CHECK(*h.get("content-type") == "text/html"); // first match wins
  CHECK(h.get_all("Content-Type").size() == 2);
  CHECK(h.contains("cOnTeNt-TyPe"));
  CHECK_FALSE(h.contains("accept"));
}

TEST_CASE("headers: set replaces all existing fields with the name") {
  Headers h;
  h.add("X-A", "1");
  h.add("x-a", "2");
  h.set("X-A", "3");
  CHECK(h.size() == 1);
  CHECK(*h.get("x-a") == "3");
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

TEST_CASE("headers: iteration preserves insertion order") {
  Headers h;
  h.add("B", "1");
  h.add("A", "2");
  h.add("C", "3");
  std::string order;
  for (const auto& [n, v] : h) {
    order += n;
    order += v;
  }
  CHECK(order == "B1A2C3");
}

TEST_CASE("header_name_equals") {
  CHECK(kiwaii::http::header_name_equals("Host", "HOST"));
  CHECK(kiwaii::http::header_name_equals("content-length", "Content-Length"));
  CHECK_FALSE(kiwaii::http::header_name_equals("Host", "Hosts"));
  CHECK_FALSE(kiwaii::http::header_name_equals("Host", "Hos"));
}
