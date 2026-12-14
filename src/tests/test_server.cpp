#include <doctest/doctest.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <future>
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

namespace {

std::string big_text() {
  std::string out;
  for (std::uint64_t i = 0; i < 2000; i += 1) {
    out += "kiwaii http/1.1 over io_uring line of compressible text\n";
  }
  return out;
}

auto test_handler() {
  return [](const http::Request& req, http::ServerResponse& res) {
    const std::string_view path = req.path();
    if (path == "/hello") {
      res = http::ServerResponse::make(http::Status::Ok, "hello world");
    } else if (path == "/echo") {
      const std::string echo =
          std::string{http::to_string(req.method)} + " " + std::string{req.target} + "\n" + std::string{req.body};
      res = http::ServerResponse::make(http::Status::Ok, echo,
                                       req.header("content-type").value_or("text/plain; charset=utf-8"));
    } else if (path == "/big") {
      static const std::string body = big_text();
      res = http::ServerResponse::make(http::Status::Ok, body, "text/plain; charset=utf-8");
    } else if (path == "/upload" && req.method == http::Method::Post) {
      auto form = http::parse_multipart_body(req.header("content-type").value_or(""), req.body);
      if (!form.has_value()) {
        res = http::ServerResponse::make(http::Status::BadRequest, "multipart parse error\n");
        return;
      }
      std::string report = "parts=" + std::to_string(form->parts.size()) + "\n";
      for (const auto& part : form->parts) {
        report += "name=" + part.name().value_or("?") + " filename=" + part.filename().value_or("-") +
                  " size=" + std::to_string(part.data.size()) + "\n";
      }
      res = http::ServerResponse::make(http::Status::Ok, std::move(report));
    } else {
      res = http::ServerResponse::make(http::Status::NotFound, "nope\n");
    }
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
  CHECK(lower(first).find("connection:") == std::string::npos); // 1.1 default: no Connection header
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
  options.set_decompress_requests(true); // request decoding is opt-in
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
  srv.start(test_handler()); // default options: decompress_requests == false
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
  srv.start(test_handler()); // default options: max_header_size = 64 KiB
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

TEST_CASE("server: the body_limit policy refuses an oversized route") {
  kiwaii::http::ServerOptions options;
  options.body_limit =
      kiwaii::http::make_body_limit(options.resource, [](std::string_view, std::string_view target) -> std::uint64_t {
        return target == "/echo" ? 4 : 0;
      });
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
  // now the connection is idle: the server must close it after ~200 ms
  const std::string rest = c.read_until_eof();
  CHECK(rest.empty()); // clean EOF, no trailing bytes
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

namespace {

/// Deterministic payload for the streamed-response tests.
std::string stream_payload() {
  std::string out;
  out.reserve(300000);
  for (std::uint64_t i = 0; i < 300000; i += 1) {
    out.push_back(static_cast<char>('a' + (i % 26)));
  }
  return out;
}

/// Writes stream_payload() to a temporary file and returns its descriptor (or -1).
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

/// Minimal operation-API server whose handler streams a file through
/// prepare_stream_to_body: the server itself reads the descriptor.
struct StreamServer {
  struct Holder {
    using Ptr = dojio::SharedValue<Holder>;
    std::optional<http::HttpServer> server;
  };

  std::thread thread;
  std::uint16_t port = 0;
  std::string path;
  std::int32_t source_fd = -1;

  StreamServer() = default;
  ~StreamServer() { stop(); }
  StreamServer(const StreamServer&) = delete;
  StreamServer& operator=(const StreamServer&) = delete;

  void start() {
    source_fd = make_payload_file(path);
    REQUIRE(source_fd >= 0);
    const std::uint64_t size = static_cast<std::uint64_t>(stream_payload().size());
    auto promise = dojio::SharedValue<std::promise<std::uint16_t>>::make();
    auto future = promise->get_future();
    thread = std::thread([promise = std::move(promise), fd = source_fd, size]() mutable {
      // engine is declared before holder so the server (destroyed with holder)
      // outlives its use of the engine
      auto engine = dojio::RingEngine::create(dojio::RingEngineOptions{.entries = 256});
      if (!engine.has_value()) {
        promise->set_value(0);
        return;
      }
      auto holder = Holder::Ptr::make_with_allocator(std::pmr::new_delete_resource());
      holder->server.emplace(**engine, dojio::Ipv4Endpoint::loopback(0));
      if (!holder->server->start()) {
        promise->set_value(0);
        return;
      }
      submit(**engine, *holder->server,
             http::prepare_accept([fd, size](dojio::RingEngine& ring, http::ResponseWriter slot,
                                             const http::Request& req) {
               if (req.path() == "/__stop") {
                 submit(ring, slot, http::prepare_response(http::ServerResponse::make(http::Status::Ok, "bye")),
                        [](dojio::RingEngine&, dojio::Result<void>) {});
                 ring.request_stop();
                 return;
               }
               if (req.path() == "/echo") {
                 submit(ring, slot, http::prepare_response(http::ServerResponse::make(http::Status::Ok, "echo\n")),
                        [](dojio::RingEngine&, dojio::Result<void>) {});
                 return;
               }
               if (req.path() == "/chunked") {
                 // no Content-Length -> chunked; two buffers written in sequence
                 http::ServerResponse head{};
                 head.status = http::Status::Ok;
                 head.headers.set("content-type", "text/plain; charset=utf-8");
                 submit(ring, slot,
                        http::prepare_response(std::move(head),
                                               [](dojio::RingEngine& engine, http::BodyStream body) {
                                                 submit(
                                                     engine, body, http::prepare_body_write("chunk-one\n"),
                                                     [body](dojio::RingEngine& engine2, dojio::Result<void>) mutable {
                                                       submit(engine2, body, http::prepare_body_write("chunk-two\n"),
                                                              [](dojio::RingEngine&, dojio::Result<void>) {});
                                                     });
                                               }),
                        [](dojio::RingEngine&, dojio::Result<void>) {});
                 return;
               }
               // /short announces more bytes than the file holds (truncated stream)
               const std::uint64_t announced = req.path() == "/short" ? size + 1000 : size;
               http::ServerResponse head{};
               head.status = http::Status::Ok;
               head.headers.set("content-type", "text/plain; charset=utf-8");
               head.headers.set("content-length", std::to_string(announced));
               submit(ring, slot,
                      http::prepare_response(std::move(head),
                                             [fd, announced](dojio::RingEngine& engine, http::BodyStream body) {
                                               submit(engine, body,
                                                      http::prepare_body_file(dojio::FileDescriptor{fd}, announced, 0),
                                                      [](dojio::RingEngine&, dojio::Result<void>) {});
                                             }),
                      [](dojio::RingEngine&, dojio::Result<void>) {});
             }),
             [](dojio::RingEngine&, dojio::Result<void>) {});
      promise->set_value(holder->server->port());
      (**engine).process(dojio::RingEngine::ProcessMode::Forever);
    });
    port = future.get();
  }

  void stop() {
    if (thread.joinable()) {
      RawConn c{port};
      if (c.ok()) {
        c.send_all("GET /__stop HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
      }
      thread.join();
      port = 0;
    }
    if (source_fd >= 0) {
      ::close(source_fd); // C API boundary
      source_fd = -1;
    }
    if (!path.empty()) {
      std::error_code error;
      std::filesystem::remove(path, error);
      path.clear();
    }
  }
};

} // namespace

TEST_CASE("server: streamed response is delivered in full with the announced length") {
  StreamServer srv;
  srv.start();
  REQUIRE(srv.port != 0);
  const std::string payload = stream_payload();
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("GET /stream HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  CHECK(lower(raw).find("content-length: " + std::to_string(payload.size()) + "\r\n") != std::string::npos);
  CHECK(body_of(raw) == payload);
}

TEST_CASE("server: a truncated streamed body closes the connection without a later pipelined response") {
  StreamServer srv;
  srv.start();
  REQUIRE(srv.port != 0);
  RawConn c{srv.port};
  REQUIRE(c.ok());
  // the first request announces more bytes than the file holds; the second is
  // pipelined behind it and must never be written (framing desync otherwise)
  REQUIRE(c.send_all("GET /short HTTP/1.1\r\nHost: x\r\n\r\n"
                     "GET /echo HTTP/1.1\r\nHost: x\r\n\r\n"));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  CHECK(lower(raw).find("content-length: ") != std::string::npos);
  CHECK(raw.find("echo\n") == std::string::npos);
}

TEST_CASE("server: a produced body is chunked when no Content-Length is set") {
  StreamServer srv;
  srv.start();
  REQUIRE(srv.port != 0);
  RawConn c{srv.port};
  REQUIRE(c.ok());
  REQUIRE(c.send_all("GET /chunked HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
  const std::string raw = c.read_until_eof();
  CHECK(raw.find("HTTP/1.1 200 OK\r\n") == 0);
  CHECK(lower(raw).find("transfer-encoding: chunked\r\n") != std::string::npos);
  CHECK(lower(raw).find("content-length:") == std::string::npos);
  CHECK(raw.find("chunk-one\n") != std::string::npos);
  CHECK(raw.find("chunk-two\n") != std::string::npos);
  CHECK(raw.find("0\r\n\r\n") != std::string::npos); // chunked terminator
}
