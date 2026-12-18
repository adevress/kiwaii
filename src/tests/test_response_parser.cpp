// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <string>

#include <kiwaii/http/parser.hpp>

namespace http = kiwaii::http;

namespace {
constexpr std::uint64_t k_max_header = 64 * 1024;
}

TEST_CASE("response parser: simple Content-Length response") {
  http::ResponseParser parser{k_max_header};
  const auto r = parser.feed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello");
  CHECK(r.step == http::ResponseParser::Step::Message);
  CHECK(http::value(parser.response().status) == 200);
  CHECK(parser.response().version == http::Version::Http11);
  CHECK(*parser.response().header("content-type") == "text/plain");
  CHECK(parser.response().body == "hello");
  CHECK(r.rest.empty());
}

TEST_CASE("response parser: empty reason phrase is allowed") {
  http::ResponseParser parser{k_max_header};
  const auto r = parser.feed("HTTP/1.1 204 \r\n\r\n");
  CHECK(r.step == http::ResponseParser::Step::Message);
  CHECK(http::value(parser.response().status) == 204);
  CHECK(parser.response().body.empty());
  CHECK(parser.framing() == http::ResponseParser::Framing::None);
}

TEST_CASE("response parser: chunked response with trailers") {
  http::ResponseParser parser{k_max_header};
  const auto r =
      parser.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\nX-T: 1\r\n\r\n");
  CHECK(r.step == http::ResponseParser::Step::Message);
  CHECK(parser.response().body == "abcde");
  CHECK(*parser.response().trailers.get("x-t") == "1");
}

TEST_CASE("response parser: trailer field count is capped") {
  const auto make_response = [](std::uint64_t fields) {
    std::string response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
    for (std::uint64_t i = 0; i < fields; i += 1) {
      response += "X-T: v\r\n";
    }
    response += "\r\n";
    return response;
  };

  const std::string accepted_response = make_response(http::max_trailer_fields);
  http::ResponseParser accepted{k_max_header};
  CHECK(accepted.feed(accepted_response).step == http::ResponseParser::Step::Message);

  const std::string rejected_response = make_response(http::max_trailer_fields + 1);
  http::ResponseParser rejected{k_max_header};
  const auto result = rejected.feed(rejected_response);
  CHECK(result.step == http::ResponseParser::Step::Error);
  CHECK(result.error == http::ParseError::HeaderTooLarge);
}

TEST_CASE("response parser: read-until-close completes at EOF") {
  http::ResponseParser parser{k_max_header};
  auto r = parser.feed("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\npartial");
  CHECK(r.step == http::ResponseParser::Step::NeedMore);
  CHECK(parser.framing() == http::ResponseParser::Framing::UntilClose);
  r = parser.feed(" body");
  CHECK(r.step == http::ResponseParser::Step::NeedMore);
  r = parser.feed_eof();
  CHECK(r.step == http::ResponseParser::Step::Message);
  CHECK(parser.response().body == "partial body");
}

TEST_CASE("response parser: EOF mid Content-Length body is an error") {
  http::ResponseParser parser{k_max_header};
  auto r = parser.feed("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
  CHECK(r.step == http::ResponseParser::Step::NeedMore);
  r = parser.feed_eof();
  CHECK(r.step == http::ResponseParser::Step::Error);
  CHECK(r.error == http::ParseError::UnexpectedEof);
}

TEST_CASE("response parser: interim 1xx responses are skipped") {
  http::ResponseParser parser{k_max_header};
  const auto r = parser.feed("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
  // first feed returns Interim for the 100, with the rest of the buffer
  CHECK(r.step == http::ResponseParser::Step::Interim);
  CHECK(http::value(parser.response().status) == 100);
  auto r2 = parser.feed(r.rest);
  CHECK(r2.step == http::ResponseParser::Step::Message);
  CHECK(http::value(parser.response().status) == 200);
  CHECK(parser.response().body == "hi");
}

TEST_CASE("response parser: HEAD responses have no body despite Content-Length") {
  http::ResponseParser parser{k_max_header, 0, /*head_request=*/true};
  const auto r =
      parser.feed("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
  CHECK(r.step == http::ResponseParser::Step::Message);
  CHECK(parser.response().body.empty());
  CHECK(r.rest == "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
  parser.reset();
  parser.set_head_request(false);
  auto r2 = parser.feed(r.rest);
  CHECK(r2.step == http::ResponseParser::Step::Message);
  CHECK(parser.response().body == "hi");
}

TEST_CASE("response parser: 204 and 304 have no body") {
  http::ResponseParser parser{k_max_header};
  auto r = parser.feed("HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\n\r\n");
  CHECK(r.step == http::ResponseParser::Step::Message);
  CHECK(parser.framing() == http::ResponseParser::Framing::None);
}

TEST_CASE("response parser: Transfer-Encoding overrides Content-Length") {
  http::ResponseParser parser{k_max_header};
  const auto r =
      parser.feed("HTTP/1.1 200 OK\r\nContent-Length: 99\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n");
  CHECK(r.step == http::ResponseParser::Step::Message);
  CHECK(parser.response().body == "hi");
}

TEST_CASE("response parser: errors") {
  SUBCASE("bad status line") {
    http::ResponseParser parser{k_max_header};
    CHECK(parser.feed("garbage\r\n\r\n").error == http::ParseError::BadStatusLine);
    http::ResponseParser p2{k_max_header};
    CHECK(p2.feed("HTTP/1.1 99 X\r\n\r\n").error == http::ParseError::BadStatusLine);
    http::ResponseParser p3{k_max_header};
    // "HTTP/1.1 200" without the SP + empty reason is accepted leniently; with no
    // framing headers the body extends until close
    const auto r3 = p3.feed("HTTP/1.1 200\r\n\r\n");
    CHECK(r3.step == http::ResponseParser::Step::NeedMore);
    CHECK(p3.framing() == http::ResponseParser::Framing::UntilClose);
    const auto r4 = p3.feed_eof();
    CHECK(r4.step == http::ResponseParser::Step::Message);
    CHECK(http::value(p3.response().status) == 200);
  }
  SUBCASE("unsupported version") {
    http::ResponseParser parser{k_max_header};
    const auto r = parser.feed("HTTP/2.0 200 OK\r\n\r\n");
    CHECK(r.error == http::ParseError::VersionNotSupported);
  }
  SUBCASE("header too large") {
    http::ResponseParser parser{128};
    const std::string head = "HTTP/1.1 200 OK\r\nX-Pad: " + std::string(512, 'a') + "\r\n\r\n";
    const auto r = parser.feed(head);
    CHECK(r.step == http::ResponseParser::Step::Error);
    CHECK(r.error == http::ParseError::HeaderTooLarge);
  }
  SUBCASE("TE without final chunked") {
    http::ResponseParser parser{k_max_header};
    const auto r = parser.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n");
    CHECK(r.error == http::ParseError::ConflictingFraming);
  }
  SUBCASE("bad content-length") {
    http::ResponseParser parser{k_max_header};
    const auto r = parser.feed("HTTP/1.1 200 OK\r\nContent-Length: 1, 2\r\n\r\n");
    CHECK(r.error == http::ParseError::BadContentLength);
  }
  SUBCASE("body over max_body_size") {
    http::ResponseParser parser{k_max_header, 4};
    const auto r = parser.feed("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789");
    CHECK(r.step == http::ResponseParser::Step::Error);
    CHECK(r.error == http::ParseError::BodyTooLarge);
  }
}

TEST_CASE("response parser: pipelined responses in one buffer") {
  http::ResponseParser parser{k_max_header};
  const auto r =
      parser.feed("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nAHTTP/1.1 404 Not Found\r\nContent-Length: 1\r\n\r\nB");
  CHECK(r.step == http::ResponseParser::Step::Message);
  CHECK(parser.response().body == "A");
  parser.reset();
  const auto r2 = parser.feed(r.rest);
  CHECK(r2.step == http::ResponseParser::Step::Message);
  CHECK(http::value(parser.response().status) == 404);
  CHECK(parser.response().body == "B");
}

TEST_CASE("response parser: repeated Set-Cookie fields are preserved") {
  http::ResponseParser parser{k_max_header};
  const auto r = parser.feed("HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 0\r\n\r\n");
  CHECK(r.step == http::ResponseParser::Step::Message);
  const auto all = parser.response().headers.get_all("set-cookie");
  REQUIRE(all.size() == 2);
  CHECK(all[0] == "a=1");
  CHECK(all[1] == "b=2");
}
