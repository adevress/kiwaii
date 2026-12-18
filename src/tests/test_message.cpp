// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <kiwaii/http/message.hpp>
#include <kiwaii/http/parser.hpp>

namespace http = kiwaii::http;

namespace {

/// Parses a header blob into a reader (the received-message header type).
http::HeadersReader reader_from(std::string_view blob) {
  auto reader = http::HeadersReader::create(std::pmr::string{blob});
  return std::move(*reader);
}

} // namespace

TEST_CASE("version to_string") {
  CHECK(http::to_string(http::Version::Http11) == "HTTP/1.1");
  CHECK(http::to_string(http::Version::Http10) == "HTTP/1.0");
}

TEST_CASE("reason_phrase of common statuses") {
  CHECK(http::reason_phrase(http::Status::Ok) == "OK");
  CHECK(http::reason_phrase(http::Status::NotFound) == "Not Found");
  CHECK(http::reason_phrase(http::Status::RequestHeaderFieldsTooLarge) == "Request Header Fields Too Large");
  CHECK(http::reason_phrase(static_cast<http::Status>(599)).empty());
}

TEST_CASE("status helpers") {
  CHECK(http::is_informational(http::Status::Continue));
  CHECK_FALSE(http::is_informational(http::Status::Ok));
  CHECK(http::body_forbidden(http::Status::NoContent));
  CHECK(http::body_forbidden(http::Status::NotModified));
  CHECK(http::body_forbidden(http::Status::Continue));
  CHECK_FALSE(http::body_forbidden(http::Status::Ok));
  CHECK(http::content_length_forbidden(http::Status::NoContent));
  CHECK_FALSE(http::content_length_forbidden(http::Status::NotModified)); // 304 may carry Content-Length
}

TEST_CASE("keep_alive_for follows RFC 9112 section 9.3") {
  CHECK(http::keep_alive_for(http::Version::Http11, ""));
  CHECK(http::keep_alive_for(http::Version::Http11, "keep-alive"));
  CHECK_FALSE(http::keep_alive_for(http::Version::Http11, "close"));
  CHECK_FALSE(http::keep_alive_for(http::Version::Http11, "keep-alive, close"));
  CHECK_FALSE(http::keep_alive_for(http::Version::Http10, ""));
  CHECK(http::keep_alive_for(http::Version::Http10, "keep-alive"));
  CHECK_FALSE(http::keep_alive_for(http::Version::Http10, "close"));
}

TEST_CASE("request path/query/content_length helpers") {
  http::Request req;
  req.target = "/some/path?a=1&b=2";
  CHECK(req.path() == "/some/path");
  CHECK(req.query() == "a=1&b=2");
  req.target = "/only-path";
  CHECK(req.path() == "/only-path");
  CHECK(req.query().empty());
  req.headers = reader_from("Content-Length: 42\r\n");
  CHECK(req.content_length() == 42);
  req.headers = reader_from("content-length: abc\r\n");
  CHECK_FALSE(req.content_length().has_value());
  req.headers = reader_from("");
  CHECK_FALSE(req.content_length().has_value());
}

TEST_CASE("request chunked/expect_continue detection") {
  http::Request req;
  CHECK_FALSE(req.chunked());
  req.headers = reader_from("Transfer-Encoding: chunked\r\n");
  CHECK(req.chunked());
  CHECK_FALSE(req.expect_continue());
  req.headers = reader_from("Transfer-Encoding: chunked\r\nExpect: 100-Continue\r\n");
  CHECK(req.expect_continue());
}

TEST_CASE("serialize_request adds Content-Length when no framing header is set") {
  http::ClientRequestBuilder req;
  req.method = http::Method::Post;
  req.url.target = "/submit";
  req.body = "hello";
  const std::string wire = http::serialize_request(req);
  CHECK(wire == "POST /submit HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello");
}

TEST_CASE("serialize_request keeps an explicit Content-Length and headers") {
  http::ClientRequestBuilder req;
  req.method = http::Method::Get;
  req.url.target = "/";
  req.headers.set("Host", "example.com");
  req.headers.set("Content-Length", "0");
  const std::string wire = http::serialize_request(req);
  CHECK(wire.find("Host: example.com\r\n") != std::string::npos);
  CHECK(wire.find("Content-Length: 0\r\n") != std::string::npos);
  // a framing field set by the caller is not duplicated (and keeps its spelling)
  const auto first = wire.find("Content-Length:");
  REQUIRE(first != std::string::npos);
  CHECK(wire.find("Content-Length:", first + 1) == std::string::npos);
  CHECK(wire.substr(wire.size() - 2) == "\r\n");
}

TEST_CASE("serialize_request with chunked transfer encoding") {
  http::ClientRequestBuilder req;
  req.method = http::Method::Post;
  req.url.target = "/chunked";
  req.headers.set("Transfer-Encoding", "chunked");
  req.body = "hello world";
  const std::string wire = http::serialize_request(req);
  CHECK(wire == "POST /chunked HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nhello world\r\n0\r\n\r\n");
}

TEST_CASE("ServerResponseBuilder stores its body in a variant") {
  http::ServerResponseBuilder res;
  res.status = http::Status::NotFound;
  res.headers.set(http::header_names::content_type, "text/plain");
  res.body.emplace<std::pmr::string>().assign("nope");
  CHECK(http::value(res.status) == 404);
  CHECK(std::get<std::pmr::string>(res.body) == "nope");
  CHECK(*res.header("content-type") == "text/plain");

  http::ServerResponseBuilder file_response;
  file_response.body.emplace<http::ServerResponseBuilder::FileBody>(
      http::ServerResponseBuilder::FileBody{dojio::FileDescriptor{3}, 7, 11});
  const auto& file_body = std::get<http::ServerResponseBuilder::FileBody>(file_response.body);
  CHECK(file_body.descriptor.value() == 3);
  CHECK(file_body.offset == 7);
  CHECK(file_body.size == 11);

  http::ServerResponseBuilder bytes_response;
  bytes_response.body.emplace<std::pmr::vector<std::byte>>().push_back(std::byte{0x42});
  CHECK(std::get<std::pmr::vector<std::byte>>(bytes_response.body).size() == 1);
}

TEST_CASE("method: known verbs map to the enum and back") {
  CHECK(http::parse_method("GET") == http::Method::Get);
  CHECK(http::parse_method("HEAD") == http::Method::Head);
  CHECK(http::parse_method("PATCH") == http::Method::Patch);
  CHECK(http::parse_method("CONNECT") == http::Method::Connect);
  CHECK(http::parse_method("PROPFIND") == http::Method::Propfind);
  CHECK(http::parse_method("PROPPATCH") == http::Method::Proppatch);
  CHECK(http::parse_method("MKCOL") == http::Method::Mkcol);
  CHECK(http::parse_method("LOCK") == http::Method::Lock);
  CHECK(http::parse_method("UNLOCK") == http::Method::Unlock);
  CHECK(http::parse_method("COPY") == http::Method::Copy);
  CHECK(http::parse_method("MOVE") == http::Method::Move);
  CHECK(http::parse_method("ACL") == http::Method::Acl);
  CHECK(http::parse_method("MKCALENDAR") == http::Method::Mkcalendar);
  CHECK(http::parse_method("SEARCH") == http::Method::Search);
  // HTTP methods are case-sensitive (RFC 9110 section 9.1)
  CHECK_FALSE(http::parse_method("get").has_value());
  // the enum is closed: unrecognized (extension) methods are not representable
  CHECK_FALSE(http::parse_method("FROBNICATE").has_value());
  CHECK_FALSE(http::parse_method("REPORT").has_value());
  CHECK_FALSE(http::parse_method("BIND").has_value());
  CHECK(http::to_string(http::Method::Propfind) == "PROPFIND");
  CHECK(http::to_string(http::Method::Mkcalendar) == "MKCALENDAR");
  CHECK(http::to_string(static_cast<http::Method>(255)) == "UNKNOWN");
}

TEST_CASE("http_date_now produces an IMF-fixdate") {
  const std::string date = http::http_date_now();
  CHECK(date.size() == 29);
  CHECK(date.substr(3, 2) == ", ");
  CHECK(date.substr(date.size() - 4) == " GMT");
}

TEST_CASE("status_for_error mapping") {
  CHECK(http::status_for_error(http::ParseError::HeaderTooLarge) == http::Status::RequestHeaderFieldsTooLarge);
  CHECK(http::status_for_error(http::ParseError::VersionNotSupported) == http::Status::HttpVersionNotSupported);
  CHECK(http::status_for_error(http::ParseError::UnsupportedTransferCoding) == http::Status::NotImplemented);
  CHECK(http::status_for_error(http::ParseError::BodyTooLarge) == http::Status::PayloadTooLarge);
  CHECK(http::status_for_error(http::ParseError::UnsupportedContentEncoding) == http::Status::UnsupportedMediaType);
  CHECK(http::status_for_error(http::ParseError::BadRequestLine) == http::Status::BadRequest);
  CHECK(http::status_for_error(http::ParseError::MissingHost) == http::Status::BadRequest);
  CHECK(http::status_for_error(http::ParseError::ConflictingFraming) == http::Status::BadRequest);
  CHECK(http::status_for_error(http::ParseError::BadChunk) == http::Status::BadRequest);
}
