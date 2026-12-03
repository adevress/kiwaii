#include <doctest/doctest.h>

#include <string>

#include <kiwaii/http/multipart.hpp>

namespace http = kiwaii::http;

TEST_CASE("multipart: parse_content_type") {
  const auto ct = http::parse_content_type("multipart/form-data; boundary=abc123; charset=utf-8");
  REQUIRE(ct.has_value());
  CHECK(ct->type == "multipart/form-data");
  CHECK(ct->param("boundary") == "abc123");
  CHECK(ct->param("charset") == "utf-8");
  CHECK_FALSE(ct->param("missing").has_value());
  CHECK(http::parse_content_type("TEXT/PLAIN").has_value());
  CHECK(http::parse_content_type("TEXT/PLAIN")->type == "text/plain");
  CHECK_FALSE(http::parse_content_type("").has_value());
}

TEST_CASE("multipart: parse a form-data body with text and binary file parts") {
  const std::string boundary = "boundary42";
  const std::string file_content = std::string("binary\r\nwith -- fake boundary inside\r\n") + '\x00' + '\x01' + "\r\n";
  const std::string body = "--boundary42\r\n"
                           "Content-Disposition: form-data; name=\"field1\"\r\n"
                           "\r\n"
                           "value1\r\n"
                           "--boundary42\r\n"
                           "Content-Disposition: form-data; name=\"upload\"; filename=\"data.bin\"\r\n"
                           "Content-Type: application/octet-stream\r\n"
                           "\r\n" +
                           file_content +
                           "\r\n"
                           "--boundary42--\r\n";
  auto form = http::parse_multipart(body, boundary);
  REQUIRE(form.has_value());
  REQUIRE(form->parts.size() == 2);
  const auto& p0 = form->parts[0];
  CHECK(p0.name() == "field1");
  CHECK_FALSE(p0.filename().has_value());
  CHECK(p0.data == "value1");
  const auto& p1 = form->parts[1];
  CHECK(p1.name() == "upload");
  CHECK(p1.filename() == "data.bin");
  CHECK(p1.content_type() == "application/octet-stream");
  CHECK(p1.data == file_content);
  CHECK(form->find("field1") == &form->parts[0]);
  CHECK(form->find("upload") == &form->parts[1]);
  CHECK(form->find("nope") == nullptr);
}

TEST_CASE("multipart: parse_multipart_body via content-type header") {
  const std::string body = "--XYZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--XYZ--\r\n";
  auto form = http::parse_multipart_body("multipart/form-data; boundary=XYZ", body);
  REQUIRE(form.has_value());
  CHECK(form->parts.size() == 1);
  CHECK(form->parts[0].data == "1");
  // missing boundary
  CHECK_FALSE(http::parse_multipart_body("multipart/form-data", body).has_value());
  // not multipart
  CHECK_FALSE(http::parse_multipart_body("text/plain", body).has_value());
}

TEST_CASE("multipart: malformed bodies fail") {
  CHECK_FALSE(http::parse_multipart("no delimiter here", "b").has_value());
  CHECK_FALSE(
      http::parse_multipart("--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nunterminated", "b").has_value());
  CHECK_FALSE(http::parse_multipart("--b\r\n", "").has_value()); // empty boundary
  // header without colon inside a part
  CHECK_FALSE(http::parse_multipart("--b\r\nbroken header\r\n\r\ndata\r\n--b--\r\n", "b").has_value());
}

TEST_CASE("multipart: quoted-string escapes in content-disposition") {
  const std::string body = "--b\r\nContent-Disposition: form-data; name=\"quo\\\"ted\"\r\n\r\nv\r\n--b--\r\n";
  auto form = http::parse_multipart(body, "b");
  REQUIRE(form.has_value());
  CHECK(form->parts[0].name() == "quo\"ted");
}

TEST_CASE("multipart: build then parse round trip") {
  const std::string boundary = "roundtrip-boundary";
  http::MultipartPart text;
  text.headers.set("content-disposition", "form-data; name=\"comment\"");
  text.data = "hello multipart";
  http::MultipartPart file;
  file.headers.set("content-disposition", "form-data; name=\"f\"; filename=\"a.txt\"");
  file.headers.set("content-type", "text/plain");
  file.data = "file\r\ncontent\r\n";
  std::vector<http::MultipartPart> parts;
  parts.push_back(std::move(text));
  parts.push_back(std::move(file));
  const std::string body = http::build_multipart_body(boundary, parts);
  auto form = http::parse_multipart(body, boundary);
  REQUIRE(form.has_value());
  REQUIRE(form->parts.size() == 2);
  CHECK(form->parts[0].name() == "comment");
  CHECK(form->parts[0].data == "hello multipart");
  CHECK(form->parts[1].name() == "f");
  CHECK(form->parts[1].filename() == "a.txt");
  CHECK(form->parts[1].content_type() == "text/plain");
  CHECK(form->parts[1].data == "file\r\ncontent\r\n");
}

TEST_CASE("multipart: empty form (close delimiter only)") {
  auto form = http::parse_multipart("--b--\r\n", "b");
  REQUIRE(form.has_value());
  CHECK(form->parts.empty());
}
