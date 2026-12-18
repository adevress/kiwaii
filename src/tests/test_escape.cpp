// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <array>
#include <cstddef>
#include <memory_resource>
#include <string>
#include <string_view>

#include <kiwaii/http/escape.hpp>
#include <kiwaii/json_escape.hpp>

namespace http = kiwaii::http;

TEST_CASE("html_escape: metacharacters") {
  CHECK(http::html_escape("<script>alert(\"x\")</script>") == "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
  CHECK(http::html_escape("a & b") == "a &amp; b");
  CHECK(http::html_escape("it's") == "it&#39;s");
  CHECK(http::html_escape("plain text") == "plain text");
  CHECK(http::html_escape("") == "");
}

TEST_CASE("html_escape: append matches the returning overload") {
  std::pmr::string out;
  http::append_html_escaped(out, "a<b>&\"c\"");
  CHECK(out == http::html_escape("a<b>&\"c\""));
}

TEST_CASE("percent_encode: unreserved bytes are kept, the rest encoded") {
  CHECK(http::percent_encode("abcXYZ019-_.~") == "abcXYZ019-_.~");
  CHECK(http::percent_encode("a b") == "a%20b");
  CHECK(http::percent_encode("a/b?c=d&e") == "a%2Fb%3Fc%3Dd%26e");
  CHECK(http::percent_encode("\x01\x7f\x80") == "%01%7F%80");
  CHECK(http::percent_encode("") == "");
  // '.' is unreserved: a dot-segment is left literal (documented, not neutralised)
  CHECK(http::percent_encode("..") == "..");
  CHECK(http::percent_encode(".") == ".");
}

TEST_CASE("percent_encode: append matches the returning overload") {
  std::pmr::string out;
  http::append_percent_encoded(out, "a b/c");
  CHECK(out == http::percent_encode("a b/c"));
}

TEST_CASE("percent_decode: decodes valid escapes, rejects malformed ones, uses PMR resource") {
  const auto plain = http::percent_decode("hello%20world%2Ftest%3a1");
  REQUIRE(plain.has_value());
  CHECK(*plain == "hello world/test:1");

  const auto roundtrip = http::percent_decode(http::percent_encode("a b/c?d=e&f=\x01\x7f\x80"));
  REQUIRE(roundtrip.has_value());
  CHECK(*roundtrip == "a b/c?d=e&f=\x01\x7f\x80");

  CHECK_FALSE(http::percent_decode("%").has_value());
  CHECK_FALSE(http::percent_decode("abc%2").has_value());
  CHECK_FALSE(http::percent_decode("%ZZ").has_value());

  std::array<std::byte, 512> arena_buf{};
  std::pmr::monotonic_buffer_resource arena{arena_buf.data(), arena_buf.size()};
  const auto pmr_decoded = http::percent_decode("foo%20bar", &arena);
  REQUIRE(pmr_decoded.has_value());
  CHECK(*pmr_decoded == "foo bar");
  CHECK(pmr_decoded->get_allocator().resource() == &arena);

  std::pmr::string out{"prefix:", &arena};
  CHECK_FALSE(http::append_percent_decoded(out, "bad%2G"));
  CHECK(out == "prefix:"); // unchanged on failure
}

TEST_CASE("json_escape: escapes quotes, backslashes and control characters") {
  CHECK(kiwaii::escape_json_string("plain") == "plain");
  CHECK(kiwaii::escape_json_string("\"quoted\"") == "\\\"quoted\\\"");
  CHECK(kiwaii::escape_json_string("a\\b") == "a\\\\b");
  CHECK(kiwaii::escape_json_string("\b\f\n\r\t") == "\\b\\f\\n\\r\\t");
  CHECK(kiwaii::escape_json_string("\x01\x1f") == "\\u0001\\u001f");
  CHECK(kiwaii::escape_json_string("\xc3\xa9") == "\xc3\xa9");
}

TEST_CASE("json_quote: wraps escaped content in double quotes") {
  CHECK(kiwaii::quote_json("hello") == "\"hello\"");
  CHECK(kiwaii::quote_json("a\"b") == "\"a\\\"b\"");
  CHECK(kiwaii::quote_json("") == "\"\"");
}
