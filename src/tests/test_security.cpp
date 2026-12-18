// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <cstdint>
#include <string>
#include <vector>

#include <kiwaii/kiwaii.hpp>

namespace http = kiwaii::http;
namespace dns = kiwaii::dns;

TEST_CASE("security: HTTP parser anti-smuggling, chunk limits, header count and 1xx cap") {
  SUBCASE("duplicate Transfer-Encoding: chunked, chunked is rejected") {
    http::RequestParser parser{64 * 1024};
    const auto r =
        parser.feed("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n");
    CHECK(r.step == http::RequestParser::Step::Error);
    CHECK(r.error == http::ParseError::ConflictingFraming);
  }

  SUBCASE("Transfer-Encoding on HTTP/1.0 is rejected") {
    http::RequestParser parser{64 * 1024};
    const auto r = parser.feed("POST / HTTP/1.0\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    CHECK(r.step == http::RequestParser::Step::Error);
    CHECK(r.error == http::ParseError::ConflictingFraming);
  }

  SUBCASE(
      "ResponseParser strips conflicting Content-Length when Transfer-Encoding is present and rejects duplicate TE") {
    http::ResponseParser parser{64 * 1024};
    const auto r =
        parser.feed("HTTP/1.1 200 OK\r\nContent-Length: 99\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n");
    CHECK(r.step == http::ResponseParser::Step::Message);
    CHECK(parser.response().body == "hi");
    CHECK_FALSE(parser.response().header("content-length").has_value());

    http::ResponseParser parser2{64 * 1024};
    const auto r2 = parser2.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n");
    CHECK(r2.step == http::ResponseParser::Step::Error);
    CHECK(r2.error == http::ParseError::ConflictingFraming);
  }

  SUBCASE("chunked framing requires strict CRLF after chunk data and rejects bare CR in chunk extensions") {
    http::RequestParser parser1{64 * 1024};
    auto r1 = parser1.feed("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n");
    REQUIRE(r1.step == http::RequestParser::Step::Head);
    // Bare LF after chunk data must fail.
    r1 = parser1.feed("5\r\nhello\n0\r\n\r\n");
    CHECK(r1.step == http::RequestParser::Step::Error);
    CHECK(r1.error == http::ParseError::BadChunk);

    // Split CR / LF across two feeds works cleanly.
    http::RequestParser parser2{64 * 1024};
    auto r2 = parser2.feed("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n");
    REQUIRE(r2.step == http::RequestParser::Step::Head);
    r2 = parser2.feed("5\r\nhello\r");
    CHECK(r2.step == http::RequestParser::Step::NeedMore);
    CHECK(r2.rest.empty());
    r2 = parser2.feed("\n0\r\n\r\n");
    CHECK(r2.step == http::RequestParser::Step::Message);
    CHECK(parser2.request().body == "hello");

    // Bare CR inside chunk extension must fail.
    http::RequestParser parser3{64 * 1024};
    auto r3 = parser3.feed("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n");
    REQUIRE(r3.step == http::RequestParser::Step::Head);
    r3 = parser3.feed("5;ext\rbad\r\nhello\r\n0\r\n\r\n");
    CHECK(r3.step == http::RequestParser::Step::Error);
  }

  SUBCASE("oversized complete chunk-size line is rejected") {
    http::RequestParser parser{64 * 1024};
    auto r = parser.feed("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n");
    REQUIRE(r.step == http::RequestParser::Step::Head);
    const std::string huge_ext = "0;" + std::string(20 * 1024, 'a') + "\r\n\r\n";
    r = parser.feed(huge_ext);
    CHECK(r.step == http::RequestParser::Step::Error);
    CHECK(r.error == http::ParseError::BadChunk);
  }

  SUBCASE("excessive header count is rejected even under max_header_size") {
    http::RequestParser parser{64 * 1024};
    std::string req = "GET / HTTP/1.1\r\nHost: example.com\r\n";
    for (std::uint32_t i = 0; i < 600; i += 1) {
      req += "X-H: 1\r\n";
    }
    req += "\r\n";
    const auto r = parser.feed(req);
    CHECK(r.step == http::RequestParser::Step::Error);
    CHECK(r.error == http::ParseError::HeaderTooLarge);
  }

  SUBCASE("1xx interim response flood is capped in ResponseParser") {
    http::ResponseParser parser{64 * 1024};
    std::string flood;
    for (std::uint32_t i = 0; i < 20; i += 1) {
      flood += "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
    }
    std::string_view rem = flood;
    http::ResponseParser::Step last_step = http::ResponseParser::Step::NeedMore;
    while (!rem.empty()) {
      const auto r = parser.feed(rem);
      last_step = r.step;
      if (r.step == http::ResponseParser::Step::Error) {
        CHECK(r.error == http::ParseError::HeaderTooLarge);
        break;
      }
      rem = r.rest;
    }
    CHECK(last_step == http::ResponseParser::Step::Error);
  }

  SUBCASE("invalid Host values and malformed forbidden trailers are rejected") {
    http::RequestParser p1{64 * 1024};
    CHECK(p1.feed("GET / HTTP/1.1\r\nHost: user@evil.com\r\n\r\n").step == http::RequestParser::Step::Error);

    http::RequestParser p2{64 * 1024};
    CHECK(p2.feed("GET / HTTP/1.0\r\nHost: a.com\r\nHost: b.com\r\n\r\n").step == http::RequestParser::Step::Error);

    // Sticky error state: subsequent feed() stays Error until reset().
    CHECK(p2.feed("GET / HTTP/1.1\r\nHost: ok.com\r\n\r\n").step == http::RequestParser::Step::Error);

    // Malformed trailer line without colon must not be silently skipped.
    http::RequestParser p3{64 * 1024};
    auto r3 = p3.feed("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n");
    REQUIRE(r3.step == http::RequestParser::Step::Head);
    r3 = p3.feed("0\r\nHost\r\n\r\n");
    CHECK(r3.step == http::RequestParser::Step::Error);
  }
}

TEST_CASE("security: HeadersReader::create_from_writer validates entries") {
  http::HeadersWriter writer;
  writer.append("X-Injected", "ok\r\nEvil: 1");
  auto reader = http::HeadersReader::create_from_writer(std::move(writer));
  CHECK_FALSE(reader.has_value());
}

TEST_CASE("security: URL parser blocks authority confusion and strips fragments") {
  auto q_url = http::parse_url("https://example.com?a=1");
  REQUIRE(q_url.has_value());
  CHECK(q_url->host == "example.com");
  CHECK(q_url->target == "/?a=1");

  auto frag = http::parse_url("https://example.com/cb#secret=token");
  REQUIRE(frag.has_value());
  CHECK(frag->target == "/cb");

  CHECK_FALSE(http::parse_url("https://trusted.com@127.0.0.1/admin").has_value());
  CHECK_FALSE(http::parse_url("https://trusted.com\\@evil.com/").has_value());
  CHECK_FALSE(http::parse_url("https://a:b:80/").has_value());
}

TEST_CASE("security: multipart quoted-string parsing, escaping and boundary collision") {
  const auto ct = http::parse_content_type("multipart/form-data; BOUNDARY=\"abc;def\"");
  REQUIRE(ct.has_value());
  CHECK(ct->param("boundary") == "abc;def");
  CHECK(ct->param("BOUNDARY") == "abc;def");

  // make_multipart_part escapes quotes in name/filename so parameters cannot be injected.
  auto part = http::make_multipart_part("x\"; filename=\"evil.sh", "", "text/plain");
  CHECK(part.name() == "x\"; filename=\"evil.sh");
  CHECK_FALSE(part.filename().has_value());

  // build_multipart_body rejects part data that collides with the boundary.
  part.data = "prefix\r\n--mybound\r\nContent-Disposition: form-data; name=\"injected\"";
  std::vector<http::MultipartPart> parts;
  parts.push_back(std::move(part));
  CHECK(http::build_multipart_body("mybound", parts).empty());
}

TEST_CASE("security: Router handles deeply repeated slashes without stack overflow") {
  http::Router router;
  REQUIRE(router.get("/a/b",
                     [](const http::Request&) { return http::ServerResponseBuilder::text(http::Status::Ok, "ok"); }));

  http::Request req;
  req.method = http::Method::Get;
  req.target = std::pmr::string(16000, '/');
  req.target += "a/b";
  auto resp = router.dispatch(req);
  REQUIRE(resp.has_value());
  CHECK(resp->status == http::Status::Ok);
}

TEST_CASE("security: DNS parser rejects count amplification, label dots and RDATA overrun") {
  // 12-byte packet claiming 65535 answers must be rejected immediately without huge reservation.
  const std::vector<std::uint8_t> amp = {0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00};
  CHECK_FALSE(dns::parse_message(amp).has_value());

  // Wire label containing literal '.' must be rejected.
  const std::vector<std::uint8_t> dot_label = {8, 'b', 'a', 'n', 'k', '.', 'c', 'o', 'm', 0};
  CHECK_FALSE(dns::wire_to_presentation(dot_label).has_value());

  // Wire name with trailing garbage must be rejected by wire_to_presentation.
  const std::vector<std::uint8_t> trailing = {3, 'f', 'o', 'o', 0, 0x42};
  CHECK_FALSE(dns::wire_to_presentation(trailing).has_value());

  // CNAME RDATA whose rdlength is too short for its encoded name must fail.
  std::vector<std::uint8_t> bad_cname = {0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
                                         0x00, 0x00, 1,    'a',  0,    0x00, 0x05, 0x00, 0x01, // Q: a CNAME IN
                                         0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01,                   // A: a CNAME IN
                                         0x00, 0x00, 0x00, 0x3C, 0x00, 0x02,                   // TTL=60, rdlength=2
                                         0x03, 'b',  'a',  'd',  0x00}; // name exceeds rdlength=2
  CHECK_FALSE(dns::parse_message(bad_cname).has_value());

  // resolv.conf clamps huge/negative timeout and attempts safely.
  const auto conf = dns::parse_resolv_conf("nameserver 127.0.0.1\noptions timeout:4294967296 attempts:-1\n");
  REQUIRE(conf.has_value());
  CHECK(conf->timeout_ms == 30000);
  CHECK(conf->attempts == 2); // invalid "-1" ignored, default preserved
}

TEST_CASE("security: gzip decompression rejects trailing garbage and supports multi-member within limits") {
  const auto gz1 = http::gzip_compress("hello ");
  const auto gz2 = http::gzip_compress("world");
  REQUIRE(gz1.has_value());
  REQUIRE(gz2.has_value());

  // Concatenated RFC 1952 gzip members decode cleanly.
  const auto combined = http::gzip_decompress(*gz1 + *gz2, 1024);
  REQUIRE(combined.has_value());
  CHECK(*combined == "hello world");

  // Trailing non-gzip garbage is rejected instead of silently dropped.
  CHECK_FALSE(http::gzip_decompress(*gz1 + "GARBAGE", 1024).has_value());
}
