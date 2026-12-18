// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <array>
#include <memory_resource>
#include <string>

#include <kiwaii/http/parser.hpp>

namespace http = kiwaii::http;

namespace {

constexpr std::uint64_t k_default_max_header = 64 * 1024;

} // namespace

TEST_CASE("parser: simple GET without body completes in one feed") {
  http::RequestParser parser{k_default_max_header};
  const auto r = parser.feed("GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n");
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(r.error == http::ParseError::None);
  CHECK(r.rest.empty());
  CHECK(parser.request().method == http::Method::Get);
  CHECK(parser.request().target == "/index.html");
  CHECK(parser.request().version == http::Version::Http11);
  CHECK(*parser.request().header("host") == "example.com");
  CHECK(*parser.request().header("USER-AGENT") == "test");
  CHECK(parser.request().body.empty());
  CHECK(parser.framing() == http::RequestParser::Framing::None);
}

TEST_CASE("parser: a header section over max_header_fields is rejected") {
  http::RequestParser parser{k_default_max_header};
  std::string raw = "GET / HTTP/1.1\r\nHost: example.com\r\n";
  for (std::uint64_t i = 0; i < http::max_header_fields; i += 1) {
    raw += "X-F: v\r\n";
  }
  raw += "\r\n";
  const auto r = parser.feed(raw);
  CHECK(r.step == http::RequestParser::Step::Error);
  CHECK(r.error == http::ParseError::HeaderTooLarge);
}

TEST_CASE("parser: head then body with Content-Length, split across feeds") {
  http::RequestParser parser{k_default_max_header};
  auto r = parser.feed("POST /submit HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\nhello");
  CHECK(r.step == http::RequestParser::Step::Head);
  CHECK(r.rest == "hello");
  CHECK(parser.framing() == http::RequestParser::Framing::ContentLength);
  r = parser.feed(r.rest);
  CHECK(r.step == http::RequestParser::Step::NeedMore);
  r = parser.feed(" wor");
  CHECK(r.step == http::RequestParser::Step::NeedMore);
  r = parser.feed("ld");
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(parser.request().body == "hello world");
}

TEST_CASE("parser: pipelined requests in a single buffer") {
  http::RequestParser parser{k_default_max_header};
  const std::string two =
      "GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc";
  auto r = parser.feed(two);
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(parser.request().target == "/a");
  CHECK(r.rest == "GET /b HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc");
  parser.reset();
  r = parser.feed(r.rest);
  CHECK(r.step == http::RequestParser::Step::Head);
  CHECK(r.rest == "abc");
  r = parser.feed(r.rest);
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(parser.request().target == "/b");
  CHECK(parser.request().body == "abc");
}

TEST_CASE("parser: chunked body with extensions and trailers") {
  http::RequestParser parser{k_default_max_header};
  const std::string req = "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
                          "5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: yes\r\n\r\n";
  auto r = parser.feed(req);
  CHECK(r.step == http::RequestParser::Step::Head);
  CHECK(parser.framing() == http::RequestParser::Framing::Chunked);
  r = parser.feed(r.rest);
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(parser.request().body == "hello world");
  CHECK(parser.request().trailers.contains("x-trailer"));
  CHECK(*parser.request().trailers.get("x-trailer") == "yes");
}

TEST_CASE("parser: trailer field count is capped") {
  const auto make_request = [](std::uint64_t fields) {
    std::string request = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
    for (std::uint64_t i = 0; i < fields; i += 1) {
      request += "X-T: v\r\n";
    }
    request += "\r\n";
    return request;
  };

  const std::string accepted_request = make_request(http::max_trailer_fields);
  http::RequestParser accepted{k_default_max_header};
  auto result = accepted.feed(accepted_request);
  REQUIRE(result.step == http::RequestParser::Step::Head);
  result = accepted.feed(result.rest);
  CHECK(result.step == http::RequestParser::Step::Message);

  const std::string rejected_request = make_request(http::max_trailer_fields + 1);
  http::RequestParser rejected{k_default_max_header};
  result = rejected.feed(rejected_request);
  REQUIRE(result.step == http::RequestParser::Step::Head);
  result = rejected.feed(result.rest);
  CHECK(result.step == http::RequestParser::Step::Error);
  CHECK(result.error == http::ParseError::HeaderTooLarge);
}

TEST_CASE("parser: chunked body fed byte by byte") {
  http::RequestParser parser{k_default_max_header};
  const std::string req =
      "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
  http::RequestParser::FeedResult r{};
  for (std::uint64_t i = 0; i < req.size(); i += 1) {
    r = parser.feed(req.substr(static_cast<std::size_t>(i), 1));
    if (r.step == http::RequestParser::Step::Head) {
      continue;
    }
    if (r.step == http::RequestParser::Step::Message) {
      break;
    }
  }
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(parser.request().body == "Wikipedia");
}

TEST_CASE("parser: leading empty lines before the request-line are ignored") {
  http::RequestParser parser{k_default_max_header};
  const auto r = parser.feed("\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(parser.request().target == "/");
}

TEST_CASE("parser: bare LF line endings are tolerated") {
  http::RequestParser parser{k_default_max_header};
  const auto r = parser.feed("GET / HTTP/1.1\nHost: x\n\n");
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(*parser.request().header("host") == "x");
}

TEST_CASE("parser: header values are OWS-trimmed") {
  http::RequestParser parser{k_default_max_header};
  const auto r = parser.feed("GET / HTTP/1.1\r\nHost: x\r\nX-Pad:   spaced value \t\r\n\r\n");
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(*parser.request().header("x-pad") == "spaced value");
}

TEST_CASE("parser: errors") {
  SUBCASE("bad request line") {
    http::RequestParser parser{k_default_max_header};
    CHECK(parser.feed("GET\r\n\r\n").error == http::ParseError::BadRequestLine);
    http::RequestParser p2{k_default_max_header};
    CHECK(p2.feed("GET /a b HTTP/1.1\r\nHost: x\r\n\r\n").error == http::ParseError::BadRequestLine);
    http::RequestParser p3{k_default_max_header};
    CHECK(p3.feed("GE T / HTTP/1.1\r\nHost: x\r\n\r\n").error == http::ParseError::BadRequestLine);
  }
  SUBCASE("unsupported version") {
    http::RequestParser parser{k_default_max_header};
    const auto r = parser.feed("PRI * HTTP/2.0\r\n\r\n");
    CHECK(r.step == http::RequestParser::Step::Error);
    CHECK(r.error == http::ParseError::VersionNotSupported);
    CHECK(http::status_for_error(r.error) == http::Status::HttpVersionNotSupported);
  }
  SUBCASE("malformed version token") {
    http::RequestParser parser{k_default_max_header};
    CHECK(parser.feed("GET / HTTX/1.1\r\nHost: x\r\n\r\n").error == http::ParseError::BadRequestLine);
  }
  SUBCASE("obs-fold is rejected") {
    http::RequestParser parser{k_default_max_header};
    const auto r = parser.feed("GET / HTTP/1.1\r\nHost: x\r\nX-Fold: a\r\n b\r\n\r\n");
    CHECK(r.error == http::ParseError::BadHeader);
  }
  SUBCASE("header without colon") {
    http::RequestParser parser{k_default_max_header};
    CHECK(parser.feed("GET / HTTP/1.1\r\nHost: x\r\nbroken\r\n\r\n").error == http::ParseError::BadHeader);
  }
  SUBCASE("empty header name") {
    http::RequestParser parser{k_default_max_header};
    CHECK(parser.feed("GET / HTTP/1.1\r\nHost: x\r\n: v\r\n\r\n").error == http::ParseError::BadHeader);
  }
  SUBCASE("CTL in header value") {
    http::RequestParser parser{k_default_max_header};
    const std::string req = std::string("GET / HTTP/1.1\r\nHost: x\r\nX-Bad: a") + '\x01' + "\r\n\r\n";
    CHECK(parser.feed(req).error == http::ParseError::BadHeader);
  }
  SUBCASE("missing Host on HTTP/1.1") {
    http::RequestParser parser{k_default_max_header};
    const auto r = parser.feed("GET / HTTP/1.1\r\n\r\n");
    CHECK(r.error == http::ParseError::MissingHost);
  }
  SUBCASE("duplicated Host on HTTP/1.1") {
    http::RequestParser parser{k_default_max_header};
    CHECK(parser.feed("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n").error == http::ParseError::MissingHost);
  }
  SUBCASE("Host optional on HTTP/1.0") {
    http::RequestParser parser{k_default_max_header};
    const auto r = parser.feed("GET / HTTP/1.0\r\n\r\n");
    CHECK(r.step == http::RequestParser::Step::Message);
    CHECK(parser.request().version == http::Version::Http10);
  }
  SUBCASE("Transfer-Encoding + Content-Length conflict") {
    http::RequestParser parser{k_default_max_header};
    const auto r =
        parser.feed("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    CHECK(r.error == http::ParseError::ConflictingFraming);
  }
  SUBCASE("request Transfer-Encoding without final chunked") {
    http::RequestParser parser{k_default_max_header};
    const auto r = parser.feed("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n");
    CHECK(r.error == http::ParseError::ConflictingFraming);
  }
  SUBCASE("unknown transfer coding before chunked") {
    http::RequestParser parser{k_default_max_header};
    const auto r = parser.feed("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n");
    CHECK(r.error == http::ParseError::UnsupportedTransferCoding);
  }
  SUBCASE("bad content-length") {
    http::RequestParser parser{k_default_max_header};
    CHECK(parser.feed("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n").error ==
          http::ParseError::BadContentLength);
    http::RequestParser p2{k_default_max_header};
    CHECK(p2.feed("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n").error ==
          http::ParseError::BadContentLength);
  }
  SUBCASE("identical Content-Length list is accepted") {
    http::RequestParser parser{k_default_max_header};
    auto r = parser.feed("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5, 5\r\n\r\nhello");
    CHECK(r.step == http::RequestParser::Step::Head);
    r = parser.feed(r.rest);
    CHECK(r.step == http::RequestParser::Step::Message);
    CHECK(parser.request().body == "hello");
  }
  SUBCASE("bad chunk size") {
    http::RequestParser parser{k_default_max_header};
    auto r = parser.feed("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n");
    CHECK(r.step == http::RequestParser::Step::Head);
    r = parser.feed("zz\r\nhello\r\n0\r\n\r\n");
    CHECK(r.step == http::RequestParser::Step::Error);
    CHECK(r.error == http::ParseError::BadChunk);
  }
  SUBCASE("missing CRLF after chunk data") {
    http::RequestParser parser{k_default_max_header};
    auto r = parser.feed("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n");
    r = parser.feed("5\r\nhelloXX0\r\n\r\n");
    CHECK(r.step == http::RequestParser::Step::Error);
    CHECK(r.error == http::ParseError::BadChunk);
  }
}

TEST_CASE("parser: default 64 KiB header limit, and it is tunable") {
  SUBCASE("default limit: 64 KiB head is accepted, 64 KiB + 1 is rejected with 431") {
    http::RequestParser parser{k_default_max_header};
    // build a head of exactly 64 KiB: "GET / HTTP/1.1\r\nHost: x\r\nX-Pad: <pad>\r\n\r\n"
    const std::string prefix = "GET / HTTP/1.1\r\nHost: x\r\nX-Pad: ";
    const std::string suffix = "\r\n\r\n";
    const std::uint64_t pad = k_default_max_header - prefix.size() - suffix.size();
    const std::string head = prefix + std::string(static_cast<std::size_t>(pad), 'a') + suffix;
    CHECK(head.size() == k_default_max_header);
    const auto r = parser.feed(head);
    CHECK(r.step == http::RequestParser::Step::Message);
    CHECK(*parser.request().header("x-pad") == std::string(static_cast<std::size_t>(pad), 'a'));

    http::RequestParser parser2{k_default_max_header};
    const std::string big_head = prefix + std::string(static_cast<std::size_t>(pad) + 1, 'a') + suffix;
    const auto r2 = parser2.feed(big_head);
    CHECK(r2.step == http::RequestParser::Step::Error);
    CHECK(r2.error == http::ParseError::HeaderTooLarge);
    CHECK(http::status_for_error(r2.error) == http::Status::RequestHeaderFieldsTooLarge);
  }
  SUBCASE("custom smaller limit") {
    http::RequestParser parser{1024};
    const std::string prefix = "GET / HTTP/1.1\r\nHost: x\r\nX-Pad: ";
    const std::string suffix = "\r\n\r\n";
    const std::string head = prefix + std::string(2048, 'a') + suffix;
    const auto r = parser.feed(head);
    CHECK(r.step == http::RequestParser::Step::Error);
    CHECK(r.error == http::ParseError::HeaderTooLarge);

    http::RequestParser parser2{1024};
    const std::string ok_head = prefix + std::string(512, 'a') + suffix;
    CHECK(parser2.feed(ok_head).step == http::RequestParser::Step::Message);
  }
  SUBCASE("limit applies across fragmented feeds") {
    http::RequestParser parser{128};
    auto r = parser.feed("GET / HTTP/1.1\r\nHost: x\r\nX-Pad: ");
    CHECK(r.step == http::RequestParser::Step::NeedMore);
    r = parser.feed(std::string(200, 'a'));
    CHECK(r.step == http::RequestParser::Step::Error);
    CHECK(r.error == http::ParseError::HeaderTooLarge);
  }
}

TEST_CASE("parser: max_body_size") {
  SUBCASE("content-length over the limit is rejected at head time") {
    http::RequestParser parser{k_default_max_header, 4};
    const auto r = parser.feed("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n");
    CHECK(r.step == http::RequestParser::Step::Error);
    CHECK(r.error == http::ParseError::BodyTooLarge);
    CHECK(http::status_for_error(r.error) == http::Status::PayloadTooLarge);
  }
  SUBCASE("body over the limit is rejected while reading") {
    http::RequestParser parser{k_default_max_header, 4};
    auto r = parser.feed("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nab");
    CHECK(r.step == http::RequestParser::Step::Head);
    r = parser.feed(r.rest);
    CHECK(r.step == http::RequestParser::Step::NeedMore);
    r = parser.feed("cd");
    CHECK(r.step == http::RequestParser::Step::Message);
    CHECK(parser.request().body == "abcd");
    // now a chunked body over the limit
    http::RequestParser p2{k_default_max_header, 4};
    r = p2.feed("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n");
    CHECK(r.step == http::RequestParser::Step::Head);
    r = p2.feed("5\r\nhello\r\n0\r\n\r\n");
    CHECK(r.step == http::RequestParser::Step::Error);
    CHECK(r.error == http::ParseError::BodyTooLarge);
  }
}

TEST_CASE("parser: reset prepares for the next request on the connection") {
  http::RequestParser parser{k_default_max_header};
  auto r = parser.feed("GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: y\r\n\r\n");
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(parser.request().target == "/1");
  parser.reset();
  r = parser.feed(r.rest);
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(parser.request().target == "/2");
  CHECK(*parser.request().header("host") == "y");
}

TEST_CASE("parser: WebDAV methods map to the enum") {
  http::RequestParser parser{k_default_max_header};
  const auto r = parser.feed("PROPFIND /dav/ HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n");
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(parser.request().method == http::Method::Propfind);
}

TEST_CASE("parser: an unrecognized method is rejected with 501") {
  http::RequestParser parser{k_default_max_header};
  const auto r = parser.feed("FROBNICATE /x HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(r.step == http::RequestParser::Step::Error);
  CHECK(r.error == http::ParseError::UnsupportedMethod);
  CHECK(http::status_for_error(r.error) == http::Status::NotImplemented);
}

TEST_CASE("pmr: the parser allocates the message from the supplied resource") {
  std::array<std::byte, 8192> arena{};
  std::pmr::monotonic_buffer_resource resource{arena.data(), arena.size()};
  http::RequestParser parser{k_default_max_header, 0, &resource};
  auto r = parser.feed("POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello");
  CHECK(r.step == http::RequestParser::Step::Head);
  CHECK(r.rest == "hello");
  r = parser.feed(r.rest);
  CHECK(r.step == http::RequestParser::Step::Message);
  CHECK(parser.request().target.get_allocator().resource() == &resource);
  CHECK(parser.request().headers.resource() == &resource);
  CHECK(parser.request().body.get_allocator().resource() == &resource);
  CHECK(parser.request().body == "hello");
  CHECK(*parser.request().header("host") == "example.com");
}

TEST_CASE("parser: detail helpers") {
  CHECK(http::detail::is_token("GET"));
  CHECK(http::detail::is_token("a-b_C.1~!"));
  CHECK_FALSE(http::detail::is_token(""));
  CHECK_FALSE(http::detail::is_token("a b"));
  CHECK_FALSE(http::detail::is_token("a:b"));
  CHECK(http::detail::is_token_char('a'));
  CHECK_FALSE(http::detail::is_token_char(':'));
  CHECK(http::detail::is_field_value_char('\t'));
  CHECK(http::detail::is_field_value_char(static_cast<char>(0x80)));
  CHECK_FALSE(http::detail::is_field_value_char('\0'));
  CHECK_FALSE(http::detail::is_field_value_char(static_cast<char>(0x7F)));
  bool major = false;
  CHECK(http::detail::parse_version_token("HTTP/1.1", major) == http::Version::Http11);
  CHECK(http::detail::parse_version_token("HTTP/1.0", major) == http::Version::Http10);
  CHECK(http::detail::parse_version_token("HTTP/1.9", major) == http::Version::Http11);
  CHECK_FALSE(http::detail::parse_version_token("HTTP/2.0", major).has_value());
  CHECK(major);
  CHECK_FALSE(http::detail::parse_version_token("HTTP/1", major).has_value());
}

TEST_CASE("parser: repeated request fields are preserved") {
  http::RequestParser parser{k_default_max_header};
  const auto r = parser.feed("GET / HTTP/1.1\r\nHost: x\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n");
  CHECK(r.step == http::RequestParser::Step::Message);
  const auto all = parser.request().headers.get_all("cookie");
  REQUIRE(all.size() == 2);
  CHECK(all[0] == "a=1");
  CHECK(all[1] == "b=2");
}
