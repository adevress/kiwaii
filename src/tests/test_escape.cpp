#include <doctest/doctest.h>

#include <string>
#include <string_view>

#include <kiwaii/http/escape.hpp>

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
