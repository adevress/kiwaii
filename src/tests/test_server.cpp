#include <doctest/doctest.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>

#include <dojio/dojio.hpp>

#include <kiwaii/http/compression.hpp>
#include <kiwaii/http/multipart.hpp>

#include "test_util.hpp"

namespace http = kiwaii::http;
using kiwaii::test::RawConn;
using kiwaii::test::RunningServer;
using kiwaii::test::text_response;

namespace {

std::string big_text() {
  std::string out;
  for (std::uint64_t i = 0; i < 2000; i += 1) {
    out += "kiwaii http/1.1 over io_uring line of compressible text\n";
  }
  return out;
}

auto test_handler() {
  return [](const http::Request& req) -> http::ServerResponseBuilder {
    const std::string_view path = req.path();
    if (path == "/hello") {
      return text_response(http::Status::Ok, "hello world");
    }
    if (path == "/echo") {
      const std::string echo =
          std::string{http::to_string(req.method)} + " " + std::string{req.target} + "\n" + std::string{req.body};
      return text_response(http::Status::Ok, echo, req.header("content-type").value_or("text/plain; charset=utf-8"));
    }
    if (path == "/big") {
      static const std::string body = big_text();
      return text_response(http::Status::Ok, body, "text/plain; charset=utf-8");
    }
    if (path == "/upload" && req.method == http::Method::Post) {
      auto form = http::parse_multipart_body(req.header("content-type").value_or(""), req.body);
      if (!form.has_value()) {
        return text_response(http::Status::BadRequest, "multipart parse error\n");
      }
      std::string report = "parts=" + std::to_string(form->parts.size()) + "\n";
      for (const auto& part : form->parts) {
        report += "name=" + part.name().value_or("?") + " filename=" + part.filename().value_or("-") +
                  " size=" + std::to_string(part.data.size()) + "\n";
      }
      return text_response(http::Status::Ok, std::move(report));
    }
    return text_response(http::Status::NotFound, "nope\n");
  };
}

/// Extracts the body of a raw HTTP response (everything after the first CRLFCRLF).
std::string_view body_of(std::string_view raw) {
  const auto pos = raw.find("\r\n\r\n");
  if (pos == std::string_view::npos) {
    return {};
  }
  return raw.substr(pos + 4);
}

std::string lower(std::string_view s) {
  std::string out{s};
  for (auto& c : out) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c + ('a' - 'A'));
    }
  }
  return out;
}

std::string stream_payload() {
  std::string out;
  out.reserve(300000);
  for (std::uint64_t i = 0; i < 300000; i += 1) {
    out.push_back(static_cast<char>('a' + (i % 26)));
  }
  return out;
}

std::int32_t make_payload_file(std::string& path) {
  path = (std::filesystem::temp_directory_path() / ("kiwaii_stream_" + std::to_string(::getpid()) + ".bin")).string();
  const std::int32_t fd =
      static_cast<std::int32_t>(::open(path.c_str(), O_CREAT | O_RDWR | O_TRUNC, static_cast<mode_t>(0644)));
  if (fd < 0) {
    return -1;
  }
  const std::string payload = stream_payload();
  std::uint64_t written = 0;
  while (written < payload.size()) {
    const ssize_t n = ::write(fd, payload.data() + written, payload.size() - written); // C API boundary
    if (n <= 0) {
      ::close(fd);
      return -1;
    }
    written += static_cast<std::uint64_t>(n);
  }
  return fd;
}

std::vector<std::byte> bytes_of(std::string_view text) {
  std::vector<std::byte> out(text.size());
  for (std::size_t i = 0; i < text.size(); i += 1) {
    out[i] = static_cast<std::byte>(static_cast<unsigned char>(text[i]));
  }
  return out;
}

/// Pull-based body source used by the chunked response test.
class ChunkSource final : public http::BodySource {
public:
  ChunkSource() : chunks_{bytes_of("chunk-one\n"), bytes_of("chunk-two\n")} {}

  [[nodiscard]] dojio::Result<std::span<std::byte>> next() override {
    if (index_ >= chunks_.size()) {
      return std::span<std::byte>{};
    }
    const std::span<std::byte> chunk{chunks_[index_].data(), chunks_[index_].size()};
    index_ += 1;
    return chunk;
  }

private:
  std::vector<std::vector<std::byte>> chunks_;
  std::size_t index_ = 0;
};

} // namespace

TEST_CASE("server: simple GET over a raw socket") {
  RunningServer srv;
  srv.start(test_handler());
  REQUIRE(srv.port != 0);
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("GET /hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  const std::string l = lower(raw);
  CHECK(l.find("content-length: 11\r\n") != std::string::npos);
  CHECK(l.find("connection: close\r\n") != std::string::npos);
  CHECK(l.find("server: kiwaii/0.1\r\n") != std::string::npos);
  CHECK(l.find("date: ") != std::string::npos);
  CHECK(l.find("content-type: text/plain; charset=utf-8\r\n") != std::string::npos);
  // the fields the server writes itself use the canonical CamelCase spelling
  CHECK(raw.find("Content-Length: 11\r\n") != std::string::npos);
  CHECK(raw.find("Content-Type: text/plain; charset=utf-8\r\n") != std::string::npos);
  CHECK(raw.find("Connection: close\r\n") != std::string::npos);
  CHECK(raw.find("Server: kiwaii/0.1\r\n") != std::string::npos);
  CHECK(body_of(raw) == "hello world");
}

TEST_CASE("server: keep-alive serves two requests on one connection") {
  RunningServer srv;
  srv.start(test_handler());
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"));
  const std::string first = c.read_http_response();
  CHECK(first.find("HTTP/1.1 200 OK\r\n") == 0);
  CHECK(lower(first).find("connection:") == std::string::npos);
  CHECK(body_of(first) == "hello world");
  REQUIRE(c.send_all("GET /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
  const std::string second = c.read_until_eof();
  CHECK(lower(second).find("connection: close\r\n") != std::string::npos);
  CHECK(second.find("GET /echo\n") != std::string::npos);
}

TEST_CASE("server: pipelined requests are answered in order") {
  RunningServer srv;
  srv.start(test_handler());
  RawConn c{srv.port};
  REQUIRE(c.ok());
  const std::string req = "GET /echo?p=0 HTTP/1.1\r\nHost: x\r\n\r\n"
                          "GET /echo?p=1 HTTP/1.1\r\nHost: x\r\n\r\n"
                          "GET /echo?p=2 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
  REQUIRE(c.send_all(req));
  const std::string raw = c.read_until_eof();
  std::uint64_t count = 0;
  std::uint64_t pos = 0;
  while ((pos = raw.find("HTTP/1.1 200 OK", pos)) != std::string::npos) {
    count += 1;
    pos += 1;
  }
  CHECK(count == 3);
  const auto p0 = raw.find("GET /echo?p=0\n");
  const auto p1 = raw.find("GET /echo?p=1\n");
  const auto p2 = raw.find("GET /echo?p=2\n");
  REQUIRE(p0 != std::string::npos);
  REQUIRE(p1 != std::string::npos);
  REQUIRE(p2 != std::string::npos);
  CHECK(p0 < p1);
  CHECK(p1 < p2);
}

TEST_CASE("server: POST with Content-Length body is echoed") {
  RunningServer srv;
  srv.start(test_handler());
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("POST /echo HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: "
                     "close\r\n\r\nhello world"));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  CHECK(body_of(raw) == "POST /echo\nhello world");
}

TEST_CASE("server: chunked request body is decoded") {
  RunningServer srv;
  srv.start(test_handler());
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                     "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  CHECK(body_of(raw) == "POST /echo\nhello world");
}

TEST_CASE("server: multipart/form-data upload is parsed") {
  RunningServer srv;
  srv.start(test_handler());
  RawConn c{srv.port};
  REQUIRE(c.ok());
  auto text = http::make_multipart_part("comment");
  text.data = "hello upload";
  auto file = http::make_multipart_part("doc", "a.txt", "text/plain");
  file.data = "file\r\ncontent\r\n";
  const std::string boundary = "test-boundary-1";
  std::vector<http::MultipartPart> parts;
  parts.push_back(std::move(text));
  parts.push_back(std::move(file));
  const std::string body = http::build_multipart_body(boundary, parts);
  const std::string req =
      "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=" + boundary +
      "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
  REQUIRE(c.send_all(req));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  const std::string b = std::string{body_of(raw)};
  CHECK(b.find("parts=2\n") != std::string::npos);
  CHECK(b.find("name=comment filename=- size=12\n") != std::string::npos);
  CHECK(b.find("name=doc filename=a.txt size=15\n") != std::string::npos);
}

TEST_CASE("server: gzip/deflate response compression is negotiated") {
  RunningServer srv;
  srv.start(test_handler());
  SUBCASE("gzip") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET /big HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"));
    const std::string raw = c.read_until_eof();
    const std::string l = lower(raw);
    CHECK(l.find("content-encoding: gzip\r\n") != std::string::npos);
    CHECK(l.find("vary:") != std::string::npos);
    CHECK(l.find("accept-encoding") != std::string::npos);
    const auto dec = http::gzip_decompress(body_of(raw));
    REQUIRE(dec.has_value());
    CHECK(*dec == big_text());
  }
  SUBCASE("deflate") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET /big HTTP/1.1\r\nHost: x\r\nAccept-Encoding: deflate\r\nConnection: close\r\n\r\n"));
    const std::string raw = c.read_until_eof();
    CHECK(lower(raw).find("content-encoding: deflate\r\n") != std::string::npos);
    const auto dec = http::deflate_decompress(body_of(raw));
    REQUIRE(dec.has_value());
    CHECK(*dec == big_text());
  }
  SUBCASE("q=0 disables compression") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET /big HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip;q=0\r\nConnection: close\r\n\r\n"));
    const std::string raw = c.read_until_eof();
    CHECK(lower(raw).find("content-encoding:") == std::string::npos);
    CHECK(body_of(raw) == big_text());
  }
  SUBCASE("no Accept-Encoding: identity") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
    const std::string raw = c.read_until_eof();
    CHECK(lower(raw).find("content-encoding:") == std::string::npos);
    CHECK(body_of(raw) == big_text());
  }
  SUBCASE("small bodies are not compressed (below min size)") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET /hello HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"));
    const std::string raw = c.read_until_eof();
    CHECK(lower(raw).find("content-encoding:") == std::string::npos);
  }
}

TEST_CASE("server: compressed request body is decoded before the handler") {
  RunningServer srv;
  http::ServerOptions options;
  options.set_decompress_requests(true);
  srv.start(test_handler(), std::move(options));
  RawConn c{srv.port};
  REQUIRE(c.ok());
  const std::string payload = "compressed request payload, compressed request payload";
  const auto gz = http::gzip_compress(payload);
  REQUIRE(gz.has_value());
  const std::string req =
      "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Encoding: gzip\r\nContent-Length: " + std::to_string(gz->size()) +
      "\r\nConnection: close\r\n\r\n" + *gz;
  REQUIRE(c.send_all(req));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  CHECK(body_of(raw) == "POST /echo\n" + payload);
}

TEST_CASE("server: compressed request body is not decoded unless opted in") {
  RunningServer srv;
  srv.start(test_handler());
  RawConn c{srv.port};
  REQUIRE(c.ok());
  const std::string payload = "compressed request payload, compressed request payload";
  const auto gz = http::gzip_compress(payload);
  REQUIRE(gz.has_value());
  const std::string req =
      "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Encoding: gzip\r\nContent-Length: " + std::to_string(gz->size()) +
      "\r\nConnection: close\r\n\r\n" + *gz;
  REQUIRE(c.send_all(req));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  CHECK(body_of(raw) != "POST /echo\n" + payload);
  CHECK(body_of(raw) == "POST /echo\n" + *gz);
}

TEST_CASE("server: protocol errors get the right status and close the connection") {
  RunningServer srv;
  srv.start(test_handler());
  SUBCASE("400 on a malformed request-line") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GARBAGE\r\n\r\n"));
    const std::string raw = c.read_until_eof();
    CHECK(raw.find("HTTP/1.1 400 Bad Request\r\n") == 0);
    CHECK(lower(raw).find("connection: close\r\n") != std::string::npos);
  }
  SUBCASE("400 on missing Host in HTTP/1.1") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET / HTTP/1.1\r\n\r\n"));
    CHECK(c.read_until_eof().find("HTTP/1.1 400 Bad Request\r\n") == 0);
  }
  SUBCASE("400 on Transfer-Encoding + Content-Length") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(
        c.send_all("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"));
    CHECK(c.read_until_eof().find("HTTP/1.1 400 Bad Request\r\n") == 0);
  }
  SUBCASE("400 on obs-fold") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET / HTTP/1.1\r\nHost: x\r\nX-A: 1\r\n folded\r\n\r\n"));
    CHECK(c.read_until_eof().find("HTTP/1.1 400 Bad Request\r\n") == 0);
  }
  SUBCASE("505 on HTTP/2.0") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("PRI * HTTP/2.0\r\n\r\n"));
    CHECK(c.read_until_eof().find("HTTP/1.1 505 HTTP Version Not Supported\r\n") == 0);
  }
  SUBCASE("404 on unknown route") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET /nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
    CHECK(c.read_until_eof().find("HTTP/1.1 404 Not Found\r\n") == 0);
  }
}

TEST_CASE("server: default 64 KiB header limit answers 431 over the limit") {
  RunningServer srv;
  srv.start(test_handler());
  RawConn c{srv.port};
  REQUIRE(c.ok());
  const std::string req = "GET /hello HTTP/1.1\r\nHost: x\r\nX-Pad: " + std::string(70 * 1024, 'a') + "\r\n\r\n";
  REQUIRE(c.send_all(req));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 431 Request Header Fields Too Large\r\n") == 0);
}

TEST_CASE("server: max_header_size is tunable") {
  kiwaii::http::ServerOptions options;
  options.max_header_size = 1024;
  RunningServer srv;
  srv.start(test_handler(), std::move(options));
  SUBCASE("over the custom limit: 431") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    const std::string req = "GET /hello HTTP/1.1\r\nHost: x\r\nX-Pad: " + std::string(2048, 'a') + "\r\n\r\n";
    REQUIRE(c.send_all(req));
    CHECK(c.read_until_eof().find("HTTP/1.1 431") == 0);
  }
  SUBCASE("under the custom limit: 200") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    const std::string req =
        "GET /hello HTTP/1.1\r\nHost: x\r\nX-Pad: " + std::string(512, 'a') + "\r\nConnection: close\r\n\r\n";
    REQUIRE(c.send_all(req));
    const std::string raw = c.read_until_eof();
    CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  }
}

TEST_CASE("server: max_body_size answers 413") {
  kiwaii::http::ServerOptions options;
  options.max_body_size = 8;
  RunningServer srv;
  srv.start(test_handler(), std::move(options));
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"));
  CHECK(c.read_until_eof().find("HTTP/1.1 413 Content Too Large\r\n") == 0);
}

TEST_CASE("server: Expect: 100-continue gets an interim response before the final one") {
  RunningServer srv;
  srv.start(test_handler());
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("POST /echo HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 5\r\nConnection: "
                     "close\r\n\r\nhello"));
  const std::string raw = c.read_until_eof();
  const auto interim = raw.find("HTTP/1.1 100 Continue\r\n\r\n");
  const auto final = raw.find("HTTP/1.1 200 OK\r\n");
  REQUIRE(interim != std::string::npos);
  REQUIRE(final != std::string::npos);
  CHECK(interim < final);
}

TEST_CASE("server: HEAD returns the headers (incl. Content-Length) but no body") {
  RunningServer srv;
  srv.start(test_handler());
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("HEAD /hello HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  CHECK(lower(raw).find("content-length: 11\r\n") != std::string::npos);
  CHECK(body_of(raw).empty());
}

TEST_CASE("server: idle keep-alive connections are closed after the keep-alive timeout") {
  kiwaii::http::ServerOptions options;
  options.keep_alive_timeout = std::chrono::milliseconds{200};
  RunningServer srv;
  srv.start(test_handler(), std::move(options));
  RawConn c{srv.port};
  REQUIRE(c.ok());
  c.set_recv_timeout(3000);
  REQUIRE(c.send_all("GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"));
  const std::string first = c.read_http_response();
  CHECK(first.find("HTTP/1.1 200 OK\r\n") == 0);
  CHECK(body_of(first) == "hello world");
  const std::string rest = c.read_until_eof();
  CHECK(rest.empty());
}

TEST_CASE("server: HTTP/1.0 closes by default, keep-alive when asked") {
  RunningServer srv;
  srv.start(test_handler());
  SUBCASE("default: close") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET /hello HTTP/1.0\r\n\r\n"));
    const std::string raw = c.read_until_eof();
    CHECK(raw.find("HTTP/1.0 200 OK\r\n") == 0);
    CHECK(lower(raw).find("connection: close\r\n") != std::string::npos);
    CHECK(body_of(raw) == "hello world");
  }
  SUBCASE("keep-alive: connection stays usable") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET /hello HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"));
    const std::string first = c.read_http_response();
    CHECK(first.find("HTTP/1.0 200 OK\r\n") == 0);
    CHECK(lower(first).find("connection: keep-alive\r\n") != std::string::npos);
    REQUIRE(c.send_all("GET /hello HTTP/1.0\r\nConnection: close\r\n\r\n"));
    const std::string second = c.read_until_eof();
    CHECK(second.find("HTTP/1.0 200 OK\r\n") == 0);
  }
}

TEST_CASE("server: streamed response is delivered in full with the announced length") {
  std::string path;
  const std::int32_t source_fd = make_payload_file(path);
  REQUIRE(source_fd >= 0);
  const std::uint64_t size = static_cast<std::uint64_t>(stream_payload().size());
  RunningServer srv;
  srv.start([source_fd, size](const http::Request& req) -> http::ServerResponseBuilder {
    if (req.path() == "/echo") {
      return text_response(http::Status::Ok, "echo\n");
    }
    const std::uint64_t announced = req.path() == "/short" ? size + 1000 : size;
    const std::int32_t copy = static_cast<std::int32_t>(::dup(source_fd));
    http::ServerResponseBuilder response;
    response.headers.set(http::header_names::content_type, "text/plain; charset=utf-8");
    response.body.emplace<http::ServerResponseBuilder::FileBody>(
        http::ServerResponseBuilder::FileBody{dojio::FileDescriptor{copy}, 0, announced});
    return response;
  });
  REQUIRE(srv.port != 0);

  SUBCASE("full file") {
    const std::string payload = stream_payload();
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET /stream HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
    const std::string raw = c.read_until_eof();
    CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(lower(raw).find("content-length: " + std::to_string(payload.size()) + "\r\n") != std::string::npos);
    CHECK(body_of(raw) == payload);
  }
  SUBCASE("truncated stream closes before a pipelined response") {
    RawConn c{srv.port};
    REQUIRE(c.ok());
    REQUIRE(c.send_all("GET /short HTTP/1.1\r\nHost: x\r\n\r\n"
                       "GET /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
    const std::string raw = c.read_until_eof();
    CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(lower(raw).find("content-length: ") != std::string::npos);
    CHECK(raw.find("echo\n") == std::string::npos);
  }
  ::close(source_fd);
  std::error_code error;
  std::filesystem::remove(path, error);
}

TEST_CASE("server: a produced body is chunked when no Content-Length is set") {
  RunningServer srv;
  srv.start([](const http::Request&) -> http::ServerResponseBuilder {
    auto source = dojio::BoxPtr<ChunkSource>::make();
    http::ServerResponseBuilder response;
    response.headers.set(http::header_names::content_type, "text/plain; charset=utf-8");
    response.body.emplace<dojio::BoxPtr<http::BodySource>>(std::move(source));
    return response;
  });
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("GET /chunked HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  CHECK(lower(raw).find("transfer-encoding: chunked\r\n") != std::string::npos);
  CHECK(lower(raw).find("content-length:") == std::string::npos);
  CHECK(raw.find("chunk-one\n") != std::string::npos);
  CHECK(raw.find("chunk-two\n") != std::string::npos);
  CHECK(raw.find("0\r\n\r\n") != std::string::npos);
}

TEST_CASE("server: header injection in a handler response is dropped") {
  RunningServer srv;
  srv.start([](const http::Request&) -> http::ServerResponseBuilder {
    auto response = text_response(http::Status::Ok, "ok");
    response.headers.set("x-bad", "value\r\ninjected: 1");
    response.headers.set("x-good", "yes");
    return response;
  });
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("injected:") == std::string::npos);
  CHECK(lower(raw).find("x-good: yes\r\n") != std::string::npos);
}

TEST_CASE("server: stop cancels an in-flight suspended handler") {
  RunningServer srv;
  srv.start([](const http::Request&) -> dojio::Result<http::ServerResponseBuilder> {
    auto slept = dojio::effio::sleep(std::chrono::seconds{5});
    if (!slept.has_value()) {
      return tl::unexpected(slept.error());
    }
    return text_response(http::Status::Ok, "done");
  });
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n"));
  const auto start = std::chrono::steady_clock::now();
  srv.stop();
  const auto elapsed = std::chrono::steady_clock::now() - start;
  CHECK(elapsed < std::chrono::seconds{2});
}

TEST_CASE("server: error responses have a properly framed head with Content-Length and Connection: close") {
  RunningServer srv;
  srv.start(test_handler());
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("GARBAGE\r\n\r\n"));
  const std::string raw = c.read_until_eof();
  const auto head_end = raw.find("\r\n\r\n");
  REQUIRE(head_end != std::string::npos);
  const std::string head = raw.substr(0, head_end);
  CHECK(head.find("HTTP/1.1 400 Bad Request\r\n") == 0);
  CHECK(lower(head).find("content-type: text/plain; charset=utf-8\r\n") != std::string::npos);
  CHECK(lower(head).find("content-length: ") != std::string::npos);
  CHECK(lower(head).find("connection: close") != std::string::npos);
  const std::string body = raw.substr(head_end + 4);
  const auto cl_pos = lower(head).find("content-length: ");
  const std::uint64_t declared =
      std::strtoull(head.c_str() + cl_pos + std::string{"content-length: "}.size(), nullptr, 10);
  CHECK(body.size() == declared);
  CHECK(body.find("malformed request-line") != std::string::npos);
}

TEST_CASE("server: pipelined requests keep intact headers across arena reuse") {
  RunningServer srv;
  srv.start([](const http::Request& req) {
    const std::string value{req.header("x-test").value_or("missing")};
    return text_response(http::Status::Ok, value);
  });
  RawConn c{srv.port};
  REQUIRE(c.ok());
  std::string requests;
  for (int i = 0; i < 32; i += 1) {
    requests += "GET /echo HTTP/1.1\r\nHost: host-" + std::to_string(i) + "\r\nX-Test: long-header-value-" +
                std::to_string(i) + "\r\n\r\n";
  }
  requests += "GET /echo HTTP/1.1\r\nHost: last-host\r\nX-Test: long-header-value-last\r\nConnection: close\r\n\r\n";
  REQUIRE(c.send_all(requests));
  const std::string raw = c.read_until_eof();
  std::uint64_t pos = 0;
  for (int i = 0; i < 32; i += 1) {
    const auto found = raw.find("long-header-value-" + std::to_string(i), pos);
    REQUIRE(found != std::string::npos);
    pos = found + 1;
  }
  const auto last = raw.find("long-header-value-last", pos);
  REQUIRE(last != std::string::npos);
  CHECK(raw.find("missing") == std::string::npos);
}
