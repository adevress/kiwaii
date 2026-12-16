#include <doctest/doctest.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <memory_resource>
#include <optional>
#include <string>
#include <vector>

#include <kiwaii/http/compression.hpp>

#include "test_util.hpp"

namespace http = kiwaii::http;
using kiwaii::test::RawConn;
using kiwaii::test::RawRequestReader;
using kiwaii::test::RawServer;
using kiwaii::test::run_fiber;
using kiwaii::test::RunningServer;
using kiwaii::test::text_response;

namespace {

http::Url loopback_url(std::uint16_t port, std::string target) {
  http::Url url;
  url.host = "127.0.0.1";
  url.port = port;
  url.target = std::move(target);
  return url;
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

std::vector<std::byte> bytes_of(std::string_view text) {
  std::vector<std::byte> out(text.size());
  for (std::size_t i = 0; i < text.size(); i += 1) {
    out[i] = static_cast<std::byte>(static_cast<unsigned char>(text[i]));
  }
  return out;
}

class RequestChunkSource final : public http::BodySource {
public:
  RequestChunkSource() : chunks_{bytes_of("streamed "), bytes_of("body")} {}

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

TEST_CASE("client: GET with a Content-Length response") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello");
    kiwaii::test::read_http_request_raw(cfd); // blocks until the client closes
  });
  const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->request(http::Method::Get, loopback_url(raw.port, "/hello"));
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(http::value(run->value().status) == 200);
  CHECK(run->value().body == "hello");
  CHECK(*run->value().header("content-type") == "text/plain");
}

TEST_CASE("client: chunked response is decoded") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(
        cfd, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
    kiwaii::test::read_http_request_raw(cfd);
  });
  const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(loopback_url(raw.port, "/"));
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(run->value().body == "hello world");
}

TEST_CASE("client: gzip response is transparently decoded") {
  const std::string payload(5000, 'x');
  const auto gz = http::gzip_compress(payload);
  REQUIRE(gz.has_value());
  RawServer raw;
  raw.start([&](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    const std::string head =
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: " + std::to_string(gz->size()) + "\r\n\r\n";
    kiwaii::test::send_all_fd(cfd, head + *gz);
    kiwaii::test::read_http_request_raw(cfd);
  });
  const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
    auto client = http::Client::create(); // compression on by default
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(loopback_url(raw.port, "/"));
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(std::string{run->value().body} == payload);
  CHECK_FALSE(run->value().headers.contains("content-encoding"));
}

TEST_CASE("client: read-until-close response completes at EOF") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nbody until close");
  });
  const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(loopback_url(raw.port, "/"));
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(http::value(run->value().status) == 200);
  CHECK(run->value().body == "body until close");
}

TEST_CASE("client: keep-alive requests are answered in order") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::RawRequestReader reader;
    std::string one;
    for (int i = 0; i < 3; i += 1) {
      if (!reader.read_one(cfd, one)) {
        break;
      }
      const std::string body = "resp" + std::to_string(i);
      kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
                                         body);
    }
    reader.read_one(cfd, one); // block until the client closes
  });
  const auto run = run_fiber([&]() -> dojio::Result<std::vector<std::string>> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    std::vector<std::string> bodies;
    for (std::uint64_t i = 0; i < 3; i += 1) {
      auto response = client->get(loopback_url(raw.port, "/r" + std::to_string(i)));
      if (!response.has_value()) {
        return tl::unexpected(response.error());
      }
      bodies.emplace_back(response->body.data(), response->body.size());
    }
    return bodies;
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  REQUIRE(run->value().size() == 3);
  CHECK(run->value()[0] == "resp0");
  CHECK(run->value()[1] == "resp1");
  CHECK(run->value()[2] == "resp2");
}

TEST_CASE("client: pipeline sends one coalesced write and returns ordered responses") {
  std::atomic<std::uint64_t> connections{0};
  RawServer raw;
  raw.start([&](std::int32_t cfd) {
    connections.fetch_add(1);
    kiwaii::test::RawRequestReader reader;
    std::string one;
    for (int i = 0; i < 4; i += 1) {
      if (!reader.read_one(cfd, one)) {
        break;
      }
      const std::string body = "pipeline" + std::to_string(i);
      kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
                                         body);
    }
    reader.read_one(cfd, one);
  });
  const auto run = run_fiber([&]() -> dojio::Result<std::vector<std::string>> {
    http::ClientOptions options;
    auto client = http::Client::create(options);
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    auto connection = client->open(loopback_url(raw.port, "/"));
    if (!connection.has_value()) {
      return tl::unexpected(connection.error());
    }
    std::vector<http::ClientRequestBuilder> requests;
    for (int i = 0; i < 4; i += 1) {
      http::ClientRequestBuilder request;
      request.method = http::Method::Get;
      request.url.target = "/" + std::to_string(i);
      requests.push_back(std::move(request));
    }
    auto responses = connection->pipeline(std::move(requests));
    if (!responses.has_value()) {
      return tl::unexpected(responses.error());
    }
    std::vector<std::string> bodies;
    for (const auto& response : *responses) {
      bodies.emplace_back(response.body.data(), response.body.size());
    }
    {
      auto closed = connection->close();
      if (!closed.has_value()) {
        return tl::unexpected(closed.error());
      }
    }
    return bodies;
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  REQUIRE(run->value().size() == 4);
  for (int i = 0; i < 4; i += 1) {
    CHECK(run->value()[static_cast<std::size_t>(i)] == "pipeline" + std::to_string(i));
  }
  CHECK(connections.load() == 1U);
}

TEST_CASE("client: request defaults are sent on the wire") {
  std::string captured;
  RawServer raw;
  raw.start([&](std::int32_t cfd) {
    captured = kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 204 No Content\r\n\r\n");
  });
  const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->request(http::Method::Post, loopback_url(raw.port, "/submit?x=1"),
                           http::RequestOptions{"data", "text/plain; charset=utf-8"});
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(http::value(run->value().status) == 204);
  CHECK(run->value().body.empty());
  const std::string l = lower(captured);
  CHECK(l.find("post /submit?x=1 http/1.1\r\n") == 0);
  CHECK(l.find("host: 127.0.0.1:") != std::string::npos);
  CHECK(l.find("user-agent: kiwaii-http-client/0.1\r\n") != std::string::npos);
  CHECK(l.find("accept-encoding: gzip, deflate\r\n") != std::string::npos);
  CHECK(l.find("content-length: 4\r\n") != std::string::npos);
  CHECK(l.find("connection: keep-alive\r\n") != std::string::npos);
  CHECK(l.substr(l.size() - 4) == "data");
}

TEST_CASE("client: HEAD response has no body") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
    kiwaii::test::read_http_request_raw(cfd);
  });
  const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->request(http::Method::Head, loopback_url(raw.port, "/hello"));
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(run->value().body.empty());
  CHECK(*run->value().header("content-length") == "100");
}

TEST_CASE("client: request fails with ETIMEDOUT when the server never responds") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::read_http_request_raw(cfd); // blocks until the client goes away
  });
  http::ClientOptions options;
  options.request_timeout = std::chrono::milliseconds{300};
  const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
    auto client = http::Client::create(options);
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(loopback_url(raw.port, "/slow"));
  });
  REQUIRE(run.has_value());
  CHECK_FALSE(run->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(run->error()));
  CHECK(std::get<dojio::IoError>(run->error()).value == -ETIMEDOUT);
}

TEST_CASE("client: connect failure is reported") {
  RawServer raw;
  raw.start([](std::int32_t) {});
  const std::uint16_t port = raw.port;
  raw.stop(); // listener closed: connect should fail
  const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(loopback_url(port, "/"));
  });
  REQUIRE(run.has_value());
  CHECK_FALSE(run->has_value());
}

TEST_CASE("pmr: parse_url allocates from the supplied resource") {
  std::array<std::byte, 8192> arena{};
  std::pmr::monotonic_buffer_resource resource{arena.data(), arena.size()};
  auto url = http::parse_url("https://example.com:8443/path?q=1", &resource);
  REQUIRE(url.has_value());
  CHECK(url->host == "example.com");
  CHECK(url->is_tls());
  CHECK(url->port == 8443);
  CHECK(url->target == "/path?q=1");
  CHECK(url->scheme.get_allocator().resource() == &resource);
  CHECK(url->host.get_allocator().resource() == &resource);
  CHECK(url->target.get_allocator().resource() == &resource);
}

TEST_CASE("client: end-to-end against the kiwaii server") {
  RunningServer srv;
  srv.start([](const http::Request& req) -> http::ServerResponseBuilder {
    if (req.path() == "/echo") {
      const std::string echo =
          std::string{http::to_string(req.method)} + " " + std::string{req.target} + "\n" + std::string{req.body};
      return text_response(http::Status::Ok, echo);
    }
    if (req.path() == "/big") {
      static const std::string body(20000, 'y');
      return text_response(http::Status::Ok, body, "text/plain");
    }
    return text_response(http::Status::NotFound, "nope\n");
  });
  REQUIRE(srv.port != 0);

  const auto run = run_fiber([&]() -> dojio::Result<std::vector<std::string>> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    std::vector<std::string> bodies;
    auto get = client->get(loopback_url(srv.port, "/echo?a=1"));
    if (!get.has_value()) {
      return tl::unexpected(get.error());
    }
    bodies.emplace_back(get->body.data(), get->body.size());
    auto post = client->request(http::Method::Post, loopback_url(srv.port, "/echo"),
                                http::RequestOptions{"payload body", "text/plain"});
    if (!post.has_value()) {
      return tl::unexpected(post.error());
    }
    bodies.emplace_back(post->body.data(), post->body.size());
    auto big = client->get(loopback_url(srv.port, "/big"));
    if (!big.has_value()) {
      return tl::unexpected(big.error());
    }
    bodies.emplace_back(big->body.data(), big->body.size());
    return bodies;
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  REQUIRE(run->value().size() == 3);
  CHECK(run->value()[0] == "GET /echo?a=1\n");
  CHECK(run->value()[1] == "POST /echo\npayload body");
  CHECK(run->value()[2] == std::string(20000, 'y'));
}

TEST_CASE("client: streams a BodySource request body with chunked framing") {
  RunningServer srv;
  srv.start([](const http::Request& req) -> http::ServerResponseBuilder {
    if (req.path() == "/echo") {
      return text_response(http::Status::Ok, req.body);
    }
    return text_response(http::Status::NotFound, "nope\n");
  });
  REQUIRE(srv.port != 0);

  const auto run = run_fiber([&]() -> dojio::Result<std::string> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    http::ClientRequestBuilder request;
    request.method = http::Method::Put;
    request.url = loopback_url(srv.port, "/echo");
    auto source = dojio::BoxPtr<RequestChunkSource>::make();
    request.body.emplace<dojio::BoxPtr<http::BodySource>>(std::move(source));
    auto response = client->send(std::move(request));
    if (!response.has_value()) {
      return tl::unexpected(response.error());
    }
    return std::string{response->body.data(), response->body.size()};
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(run->value() == "streamed body");
}

TEST_CASE("client: a closed pooled connection is replaced by a fresh one") {
  std::atomic<std::uint64_t> connections{0};
  RawServer raw;
  raw.start([&](std::int32_t cfd) {
    connections.fetch_add(1);
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");
  });
  const auto run = run_fiber([&]() -> dojio::Result<std::string> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    auto first = client->get(loopback_url(raw.port, "/first"));
    if (!first.has_value()) {
      return tl::unexpected(first.error());
    }
    auto second = client->get(loopback_url(raw.port, "/second"));
    if (!second.has_value()) {
      return tl::unexpected(second.error());
    }
    return std::string{second->body.data(), second->body.size()};
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(*run == "ok");
  CHECK(connections.load() >= 2U);
}

TEST_CASE("client: an invalid request target is rejected without any I/O") {
  auto run = run_fiber([]() -> dojio::Result<http::Response> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    http::Url url;
    url.host = "127.0.0.1";
    url.port = 1;
    url.target = "/bad\r\ninjected: 1";
    return client->get(url);
  });
  REQUIRE(run.has_value());
  CHECK_FALSE(run->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(run->error()));
  CHECK(std::get<dojio::IoError>(run->error()).value == -EINVAL);
}

TEST_CASE("url: parse_url rejects a control byte in the target or host") {
  CHECK_FALSE(http::parse_url("http://example.com/a b").has_value());
  CHECK_FALSE(http::parse_url("http://example.com/a\r\nb").has_value());
  CHECK_FALSE(http::parse_url("http://exa mple.com/").has_value());
}
