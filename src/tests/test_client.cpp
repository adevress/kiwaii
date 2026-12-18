// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <kiwaii/http/compression.hpp>

#include "kiwaii/http/transport.hpp"
#include "test_util.hpp"

namespace http = kiwaii::http;
using kiwaii::test::bytes_of;
using kiwaii::test::loopback_url;
using kiwaii::test::lower;
using kiwaii::test::RawConn;
using kiwaii::test::RawRequestReader;
using kiwaii::test::RawServer;
using kiwaii::test::run_fiber;
using kiwaii::test::RunningServer;
using kiwaii::test::text_response;

namespace {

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
  options.total_request_timeout = std::chrono::milliseconds{0};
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

TEST_CASE("client: total request timeout bounds a slow-drip response") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    const std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest";
    for (const char c : response) {
      if (!kiwaii::test::send_all_fd(cfd, std::string_view{&c, 1U})) {
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
  });

  http::ClientOptions options;
  options.request_timeout = std::chrono::milliseconds{2000};
  options.total_request_timeout = std::chrono::milliseconds{120};
  const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
    auto client = http::Client::create(options);
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(loopback_url(raw.port, "/slow-drip"));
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

TEST_CASE("client: multi-fiber concurrent requests share one Client across origins and reuse pooled connections") {
  RunningServer srv_a;
  srv_a.start([](const http::Request& req) -> http::ServerResponseBuilder {
    static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
    return text_response(http::Status::Ok, "A:" + std::string{req.path()});
  });
  RunningServer srv_b;
  srv_b.start([](const http::Request& req) -> http::ServerResponseBuilder {
    return text_response(http::Status::Ok, "B:" + std::string{req.path()});
  });
  REQUIRE(srv_a.port != 0);
  REQUIRE(srv_b.port != 0);

  constexpr std::uint64_t k_fibers = 12;
  std::array<std::string, k_fibers> results_a{};
  std::array<std::string, k_fibers> results_b{};
  std::atomic<std::uint64_t> failures{0};

  const auto run = run_fiber([&]() -> bool {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return false;
    }
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      for (std::uint64_t i = 0; i < k_fibers; i += 1) {
        sw.fork([&, i]() {
          auto ra = client->get(loopback_url(srv_a.port, "/item/" + std::to_string(i)));
          if (!ra.has_value() || http::value(ra->status) != 200) {
            failures.fetch_add(1);
            return;
          }
          results_a[static_cast<std::size_t>(i)] = std::string{ra->body.data(), ra->body.size()};

          auto rb = client->get(loopback_url(srv_b.port, "/other/" + std::to_string(i)));
          if (!rb.has_value() || http::value(rb->status) != 200) {
            failures.fetch_add(1);
            return;
          }
          results_b[static_cast<std::size_t>(i)] = std::string{rb->body.data(), rb->body.size()};
        });
      }
    });
    return true;
  });

  REQUIRE(run.has_value());
  CHECK(*run);
  CHECK(failures.load() == 0U);
  for (std::uint64_t i = 0; i < k_fibers; i += 1) {
    CHECK(results_a[static_cast<std::size_t>(i)] == "A:/item/" + std::to_string(i));
    CHECK(results_b[static_cast<std::size_t>(i)] == "B:/other/" + std::to_string(i));
  }
}

TEST_CASE("client: connection pool reuses existing connection per (host, port)") {
  std::atomic<std::uint64_t> connections{0};
  RawServer raw;
  raw.start([&](std::int32_t cfd) {
    connections.fetch_add(1);
    kiwaii::test::RawRequestReader reader;
    std::string one;
    while (reader.read_one(cfd, one)) {
      kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    }
  });

  const auto run = run_fiber([&]() -> bool {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return false;
    }
    for (std::uint64_t i = 0; i < 6; i += 1) {
      auto resp = client->get(loopback_url(raw.port, "/reuse/" + std::to_string(i)));
      if (!resp.has_value() || resp->body != "ok") {
        return false;
      }
    }
    return true;
  });

  REQUIRE(run.has_value());
  CHECK(*run);
  CHECK(connections.load() == 1U);
}

TEST_CASE("client: buffered extra responses are not reused from the pool") {
  std::atomic<std::uint64_t> connections{0};
  RawServer raw;
  raw.start([&](std::int32_t cfd) {
    const std::uint64_t connection_id = connections.fetch_add(1) + 1;
    kiwaii::test::RawRequestReader reader;
    std::string request;
    if (!reader.read_one(cfd, request)) {
      return;
    }
    if (connection_id == 1) {
      kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"
                                     "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nB");
      // The fixed client closes this connection instead of reusing it. The old
      // client sent the second request here and consumed B as its response.
      if (reader.read_one(cfd, request)) {
        kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nC");
      }
      return;
    }
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nC");
  });

  const auto run = run_fiber([&]() -> dojio::Result<std::pair<std::string, std::string>> {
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
    return std::pair<std::string, std::string>{std::string{first->body}, std::string{second->body}};
  });
  raw.stop();

  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(run->value().first == "A");
  CHECK(run->value().second == "C");
  CHECK(connections.load() == 2U);
}

TEST_CASE("client: transparently retries on a new connection when server arbitrarily closes pooled connection") {
  SUBCASE("server closes idle connection before client reuses it") {
    std::atomic<std::uint64_t> connections{0};
    RawServer raw;
    raw.start([&](std::int32_t cfd) {
      const std::uint64_t conn_id = connections.fetch_add(1) + 1;
      kiwaii::test::RawRequestReader reader;
      std::string one;
      if (!reader.read_one(cfd, one)) {
        return;
      }
      // Reply with keep-alive (no Connection: close), then immediately drop the socket.
      const std::string body = "conn" + std::to_string(conn_id);
      kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
                                         body);
      if (conn_id == 2) {
        reader.read_one(cfd, one); // keep second connection open until client finishes
      }
    });

    const auto run = run_fiber([&]() -> dojio::Result<std::pair<std::string, std::string>> {
      auto client = http::Client::create();
      if (!client.has_value()) {
        return tl::unexpected(client.error());
      }
      auto r1 = client->get(loopback_url(raw.port, "/one"));
      if (!r1.has_value()) {
        return tl::unexpected(r1.error());
      }
      // Give the TCP FIN from server connection #1 time to arrive on the idle socket.
      static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{30}));
      auto r2 = client->get(loopback_url(raw.port, "/two"));
      if (!r2.has_value()) {
        return tl::unexpected(r2.error());
      }
      return std::pair<std::string, std::string>{std::string{r1->body}, std::string{r2->body}};
    });

    REQUIRE(run.has_value());
    REQUIRE(run->has_value());
    CHECK(run->value().first == "conn1");
    CHECK(run->value().second == "conn2");
    CHECK(connections.load() == 2U);
  }

  SUBCASE("server closes pooled connection right after receiving reused request without responding") {
    std::atomic<std::uint64_t> connections{0};
    RawServer raw;
    raw.start([&](std::int32_t cfd) {
      const std::uint64_t conn_id = connections.fetch_add(1) + 1;
      kiwaii::test::RawRequestReader reader;
      std::string one;
      if (!reader.read_one(cfd, one)) {
        return;
      }
      const std::string body = "conn" + std::to_string(conn_id);
      kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
                                         body);
      if (conn_id == 1) {
        // Wait for the reused request so MSG_PEEK succeeds, then close with zero response bytes.
        static_cast<void>(reader.read_one(cfd, one));
        return;
      }
      static_cast<void>(reader.read_one(cfd, one));
    });

    const auto run = run_fiber([&]() -> dojio::Result<std::pair<std::string, std::string>> {
      auto client = http::Client::create();
      if (!client.has_value()) {
        return tl::unexpected(client.error());
      }
      auto r1 = client->get(loopback_url(raw.port, "/one"));
      if (!r1.has_value()) {
        return tl::unexpected(r1.error());
      }
      auto r2 = client->get(loopback_url(raw.port, "/two"));
      if (!r2.has_value()) {
        return tl::unexpected(r2.error());
      }
      return std::pair<std::string, std::string>{std::string{r1->body}, std::string{r2->body}};
    });

    REQUIRE(run.has_value());
    REQUIRE(run->has_value());
    CHECK(run->value().first == "conn1");
    CHECK(run->value().second == "conn2");
    CHECK(connections.load() == 2U);
  }

  SUBCASE("server closing mid-response on pooled connection is not retried") {
    std::atomic<std::uint64_t> connections{0};
    RawServer raw;
    raw.start([&](std::int32_t cfd) {
      connections.fetch_add(1);
      kiwaii::test::RawRequestReader reader;
      std::string one;
      if (!reader.read_one(cfd, one)) {
        return;
      }
      kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
      if (!reader.read_one(cfd, one)) {
        return;
      }
      // Send a partial response then drop: must fail without retrying.
      kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial");
    });

    const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
      auto client = http::Client::create();
      if (!client.has_value()) {
        return tl::unexpected(client.error());
      }
      auto r1 = client->get(loopback_url(raw.port, "/one"));
      if (!r1.has_value()) {
        return tl::unexpected(r1.error());
      }
      return client->get(loopback_url(raw.port, "/two"));
    });

    REQUIRE(run.has_value());
    CHECK_FALSE(run->has_value());
    CHECK(connections.load() == 1U);
  }

  SUBCASE("fresh non-pooled connection closed without response is not retried") {
    std::atomic<std::uint64_t> connections{0};
    RawServer raw;
    raw.start([&](std::int32_t cfd) {
      connections.fetch_add(1);
      kiwaii::test::RawRequestReader reader;
      std::string one;
      static_cast<void>(reader.read_one(cfd, one));
    });

    const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
      auto client = http::Client::create();
      if (!client.has_value()) {
        return tl::unexpected(client.error());
      }
      return client->get(loopback_url(raw.port, "/one"));
    });

    REQUIRE(run.has_value());
    CHECK_FALSE(run->has_value());
    CHECK(connections.load() == 1U);
  }
}

TEST_CASE("client: non-idempotent pooled request is not retried") {
  std::atomic<std::uint64_t> connections{0};
  std::atomic<std::uint64_t> posts{0};
  RawServer raw;
  raw.start([&](std::int32_t cfd) {
    const std::uint64_t connection_id = connections.fetch_add(1) + 1;
    kiwaii::test::RawRequestReader reader;
    std::string request;
    if (!reader.read_one(cfd, request)) {
      return;
    }
    if (connection_id == 1) {
      kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nP");
      if (!reader.read_one(cfd, request)) {
        return;
      }
      if (request.starts_with("POST")) {
        posts.fetch_add(1);
      }
      return; // Close after receiving the POST, without a response.
    }
    if (request.starts_with("POST")) {
      posts.fetch_add(1);
    }
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
  });

  const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    auto prime = client->get(loopback_url(raw.port, "/prime"));
    if (!prime.has_value()) {
      return tl::unexpected(prime.error());
    }
    return client->post(loopback_url(raw.port, "/pay"), "secret");
  });
  raw.stop();

  REQUIRE(run.has_value());
  CHECK_FALSE(run->has_value());
  CHECK(connections.load() == 1U);
  CHECK(posts.load() == 1U);
}

TEST_CASE("client: cancelling an in-flight fiber on a shared Client leaves sibling fibers healthy") {
  RunningServer srv;
  srv.start([](const http::Request& req) -> http::ServerResponseBuilder {
    if (req.path() == "/hang") {
      static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5000}));
      return text_response(http::Status::Ok, "late");
    }
    return text_response(http::Status::Ok, "fast:" + std::string{req.path()});
  });
  REQUIRE(srv.port != 0);

  std::atomic<std::uint64_t> fast_ok{0};
  bool hang_cancelled = false;

  const auto run = run_fiber([&]() -> bool {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return false;
    }
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      sw.fork([&]() {
        auto timed = dojio::effio::with_timeout(std::chrono::milliseconds{80}, [&]() -> int {
          static_cast<void>(client->get(loopback_url(srv.port, "/hang")));
          return 0;
        });
        hang_cancelled = !timed.has_value();
      });
      for (std::uint64_t i = 0; i < 8; i += 1) {
        sw.fork([&, i]() {
          auto r = client->get(loopback_url(srv.port, "/f" + std::to_string(i)));
          if (r.has_value() && std::string_view{r->body} == "fast:/f" + std::to_string(i)) {
            fast_ok.fetch_add(1);
          }
        });
      }
    });
    // Client remains healthy after sibling cancellation.
    auto after = client->get(loopback_url(srv.port, "/after"));
    return after.has_value() && after->body == "fast:/after";
  });

  REQUIRE(run.has_value());
  CHECK(*run);
  CHECK(hang_cancelled);
  CHECK(fast_ok.load() == 8U);
}

TEST_CASE("client: multi-fiber concurrent hostname DNS resolution on a shared Client") {
  // Minimal local UDP DNS responder returning 127.0.0.1 for any A query.
  const std::int32_t dns_fd = static_cast<std::int32_t>(::socket(AF_INET, SOCK_DGRAM, 0)); // C API boundary
  REQUIRE(dns_fd >= 0);
  const std::int32_t one = 1;
  ::setsockopt(dns_fd, SOL_SOCKET, SO_REUSEADDR, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
  timeval tv{};
  tv.tv_sec = 0;
  tv.tv_usec = 50 * 1000;
  ::setsockopt(dns_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, static_cast<socklen_t>(sizeof(tv))); // C API boundary
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // C API boundary
  addr.sin_port = 0;                             // C API boundary
  REQUIRE(::bind(dns_fd, reinterpret_cast<const sockaddr*>(&addr), static_cast<socklen_t>(sizeof(addr))) == 0);
  socklen_t len = static_cast<socklen_t>(sizeof(addr));
  ::getsockname(dns_fd, reinterpret_cast<sockaddr*>(&addr), &len); // C API boundary
  const std::uint16_t dns_port = static_cast<std::uint16_t>(ntohs(addr.sin_port));

  std::atomic<bool> dns_stopping{false};
  std::thread dns_thread([&]() {
    std::array<std::uint8_t, 512> buf{};
    while (!dns_stopping.load()) {
      sockaddr_in from{};
      socklen_t from_len = static_cast<socklen_t>(sizeof(from));
      const ssize_t n = ::recvfrom(dns_fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&from),
                                   &from_len); // C API boundary
      if (n < 12) {
        continue;
      }
      std::vector<std::uint8_t> reply;
      reply.push_back(buf[0]);
      reply.push_back(buf[1]);
      reply.push_back(0x81);
      reply.push_back(0x80);
      reply.push_back(0x00);
      reply.push_back(0x01); // QDCOUNT = 1
      reply.push_back(0x00);
      reply.push_back(0x01); // ANCOUNT = 1
      reply.push_back(0x00);
      reply.push_back(0x00);
      reply.push_back(0x00);
      reply.push_back(0x00);
      reply.insert(reply.end(), buf.begin() + 12, buf.begin() + n);
      // Answer: pointer to name at offset 12, type A, class IN, TTL 60, 127.0.0.1
      const std::array<std::uint8_t, 16> ans = {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
                                                0x00, 0x3C, 0x00, 0x04, 127,  0,    0,    1};
      reply.insert(reply.end(), ans.begin(), ans.end());
      static_cast<void>(::sendto(dns_fd, reply.data(), reply.size(), 0, reinterpret_cast<const sockaddr*>(&from),
                                 from_len)); // C API boundary
    }
  });

  RunningServer srv;
  srv.start([](const http::Request& req) -> http::ServerResponseBuilder {
    return text_response(http::Status::Ok, "dns:" + std::string{req.path()});
  });
  REQUIRE(srv.port != 0);

  constexpr std::uint64_t k_hosts = 8;
  std::atomic<std::uint64_t> ok_count{0};

  const auto run = run_fiber([&]() -> bool {
    http::ClientOptions opts;
    opts.resolver.client.nameservers.push_back(dojio::Ipv4Endpoint::loopback(dns_port));
    auto client = http::Client::create(opts);
    if (!client.has_value()) {
      return false;
    }
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      for (std::uint64_t i = 0; i < k_hosts; i += 1) {
        sw.fork([&, i]() {
          http::Url url;
          url.scheme = "http";
          url.host = "svc" + std::to_string(i) + ".local.";
          url.port = srv.port;
          url.target = "/h" + std::to_string(i);
          auto r = client->get(url);
          if (r.has_value() && std::string_view{r->body} == "dns:/h" + std::to_string(i)) {
            ok_count.fetch_add(1);
          }
        });
      }
    });
    return true;
  });

  dns_stopping.store(true);
  dns_thread.join();
  ::close(dns_fd); // C API boundary

  REQUIRE(run.has_value());
  CHECK(*run);
  CHECK(ok_count.load() == k_hosts);
}

TEST_CASE("transport: TcpTransport move semantics, peer_alive and static dispatch via Transport variant") {
  const auto run = run_fiber([]() -> bool {
    int fds[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds) != 0) { // C API boundary
      return false;
    }
    http::detail::Transport a{std::in_place_type<http::detail::TcpTransport>, dojio::FileDescriptor{fds[0]}, 4096U};
    http::detail::Transport b{std::in_place_type<http::detail::TcpTransport>, dojio::FileDescriptor{fds[1]}, 4096U};

    if (!std::holds_alternative<http::detail::TcpTransport>(a) || !http::detail::transport_is_open(a)) {
      return false;
    }
    // Idle open socket reports alive.
    if (!http::detail::transport_peer_alive(a) || !http::detail::transport_peer_alive(b)) {
      return false;
    }
    // Move transfers ownership cleanly; moved-from transport reports closed.
    http::detail::Transport moved = std::move(a);
    if (http::detail::transport_is_open(a) || !http::detail::transport_is_open(moved)) {
      return false;
    }
    // Send from moved -> recv on b.
    if (!http::detail::transport_send(moved, "ping-transport", std::chrono::milliseconds{1000}).has_value()) {
      return false;
    }
    // On plain TCP, unread bytes sitting on b make peer_alive() return false.
    if (http::detail::transport_peer_alive(b)) {
      return false;
    }
    std::string received;
    auto r = http::detail::transport_recv_into(b, received, std::chrono::milliseconds{1000},
                                               std::chrono::milliseconds{1000});
    if (!r.has_value() || *r != 1 || received != "ping-transport") {
      return false;
    }
    // Closing moved causes b's peer_alive() to detect EOF and recv_into() to return 0.
    if (!http::detail::transport_close(moved).has_value() || http::detail::transport_is_open(moved)) {
      return false;
    }
    if (http::detail::transport_peer_alive(b)) {
      return false;
    }
    auto eof = http::detail::transport_recv_into(b, received, std::chrono::milliseconds{1000},
                                                 std::chrono::milliseconds{1000});
    if (!eof.has_value() || *eof != 0) {
      return false;
    }
    return http::detail::transport_close(b).has_value() && !http::detail::transport_is_open(b);
  });
  REQUIRE(run.has_value());
  CHECK(*run);
}

TEST_CASE("client: connection pool respects max_idle_connections under multi-fiber load") {
  RunningServer srv;
  srv.start([](const http::Request& req) -> http::ServerResponseBuilder {
    static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{3}));
    return text_response(http::Status::Ok, "cap:" + std::string{req.path()});
  });
  REQUIRE(srv.port != 0);

  constexpr std::uint64_t k_fibers = 16;
  constexpr std::uint64_t k_rounds = 3;
  std::atomic<std::uint64_t> ok_count{0};

  const auto run = run_fiber([&]() -> bool {
    http::ClientOptions opts;
    opts.max_idle_connections = 4; // intentionally smaller than k_fibers
    auto client = http::Client::create(opts);
    if (!client.has_value()) {
      return false;
    }
    for (std::uint64_t round = 0; round < k_rounds; round += 1) {
      dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
        for (std::uint64_t i = 0; i < k_fibers; i += 1) {
          sw.fork([&, round, i]() {
            const std::string target = "/r" + std::to_string(round) + "/f" + std::to_string(i);
            auto r = client->get(loopback_url(srv.port, target));
            if (r.has_value() && std::string_view{r->body} == "cap:" + target) {
              ok_count.fetch_add(1);
            }
          });
        }
      });
    }
    return true;
  });

  REQUIRE(run.has_value());
  CHECK(*run);
  CHECK(ok_count.load() == k_fibers * k_rounds);
}

TEST_CASE("client: IPv6 loopback URL sends bracketed Host header and reuses pooled connection") {
  std::string observed_host;
  std::uint64_t requests_served = 0;

  const auto run = run_fiber([&]() -> bool {
    auto server = http::HttpServer::listen(dojio::Ipv6Endpoint::loopback(0));
    if (!server.has_value()) {
      // Allow environments where IPv6 loopback is unavailable.
      if (std::holds_alternative<dojio::IoError>(server.error())) {
        const std::int32_t err = std::get<dojio::IoError>(server.error()).value;
        if (err == -EAFNOSUPPORT || err == -EADDRNOTAVAIL) {
          return true;
        }
      }
      return false;
    }
    const std::uint16_t port = server->port();
    bool client_ok = false;
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      sw.fork([&]() {
        static_cast<void>(server->serve([&](const http::Request& req) -> http::ServerResponseBuilder {
          requests_served += 1;
          if (const auto h = req.headers.get("Host"); h.has_value()) {
            observed_host = std::string{*h};
          }
          return text_response(http::Status::Ok, "ipv6:" + std::string{req.path()});
        }));
      });
      sw.fork([&]() {
        auto client = http::Client::create();
        if (!client.has_value()) {
          server->stop();
          return;
        }
        const std::string base = "http://[::1]:" + std::to_string(port);
        auto r1 = client->get(base + "/one");
        auto r2 = client->get(base + "/two");
        client_ok = r1.has_value() && r2.has_value() && std::string_view{r1->body} == "ipv6:/one" &&
                    std::string_view{r2->body} == "ipv6:/two" && observed_host == "[::1]:" + std::to_string(port) &&
                    requests_served == 2;
        server->stop();
      });
    });
    return client_ok;
  });

  REQUIRE(run.has_value());
  CHECK(*run);
}
