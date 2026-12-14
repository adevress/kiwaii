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
namespace client = kiwaii::client;
using kiwaii::test::RawServer;
using kiwaii::test::RunningServer;

namespace {

http::Url loopback_url(std::uint16_t port, std::string target) {
  http::Url url;
  url.host = "127.0.0.1";
  url.port = port;
  url.target = std::move(target);
  return url;
}

/// Runs client requests against a raw/real server on one engine.
struct ClientRun {
  std::unique_ptr<dojio::RingEngine> reactor;
  client::HttpSessionCache cache = client::HttpSessionCache::make();
  std::optional<dojio::Result<http::Response>> result;

  ClientRun()
      : reactor(dojio::result_or_fail(dojio::RingEngine::create(dojio::RingEngineOptions{.entries = 64}),
                                      "test: ring engine")) {}
};

/// Submits a GET and stores the result, stopping the engine on completion.
void run_request(ClientRun& run, http::Method method, http::Url url, std::string body = {}) {
  client::HttpRequestOptions options;
  options.body = body;
  options.content_type = "text/plain; charset=utf-8";
  submit(*run.reactor, client::prepare_http_request(method, std::move(url), options), run.cache,
         [run_ptr = &run](dojio::RingEngine& engine, dojio::Result<http::Response> r, client::HttpSessionCache) {
           run_ptr->result = std::move(r);
           engine.request_stop();
         });
}

} // namespace

TEST_CASE("client: GET with a Content-Length response") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello");
    kiwaii::test::read_http_request_raw(cfd); // blocks until the client closes
  });
  ClientRun run;
  run_request(run, http::Method::Get, loopback_url(raw.port, "/hello"));
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  REQUIRE(run.result->has_value());
  CHECK(http::value(run.result->value().status) == 200);
  CHECK(run.result->value().body == "hello");
  CHECK(*run.result->value().header("content-type") == "text/plain");
}

TEST_CASE("client: chunked response is decoded") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(
        cfd, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
    kiwaii::test::read_http_request_raw(cfd);
  });
  ClientRun run;
  run_request(run, http::Method::Get, loopback_url(raw.port, "/"));
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  REQUIRE(run.result->has_value());
  CHECK(run.result->value().body == "hello world");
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
  ClientRun run; // compression on by default
  run_request(run, http::Method::Get, loopback_url(raw.port, "/"));
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  REQUIRE(run.result->has_value());
  CHECK(std::string{run.result->value().body} == payload);
  CHECK_FALSE(run.result->value().headers.contains("content-encoding")); // decoded: header rewritten
}

TEST_CASE("client: read-until-close response completes at EOF") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nbody until close");
  });
  ClientRun run;
  run_request(run, http::Method::Get, loopback_url(raw.port, "/"));
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  REQUIRE(run.result->has_value());
  CHECK(http::value(run.result->value().status) == 200);
  CHECK(run.result->value().body == "body until close");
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
  ClientRun run;
  std::vector<std::string> bodies;
  // one request in flight at a time: the next is submitted from the previous
  // response callback, reusing the keep-alive connection
  struct Driver {
    ClientRun* run;
    std::uint16_t port;
    std::vector<std::string>* bodies;
    std::uint64_t index = 0;
    std::uint64_t total = 3;
    void next() {
      if (index >= total) {
        run->reactor->request_stop();
        return;
      }
      const std::uint64_t i = index;
      index += 1;
      submit(*run->reactor,
             client::prepare_http_request(http::Method::Get, loopback_url(port, "/r" + std::to_string(i))), run->cache,
             [this](dojio::RingEngine&, dojio::Result<http::Response> r, client::HttpSessionCache) {
               if (r.has_value()) {
                 bodies->push_back(std::string{r->body});
               }
               next();
             });
    }
  };
  Driver driver{&run, raw.port, &bodies};
  driver.next();
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(bodies.size() == 3);
  CHECK(bodies[0] == "resp0");
  CHECK(bodies[1] == "resp1");
  CHECK(bodies[2] == "resp2");
}

TEST_CASE("client: request defaults are sent on the wire") {
  std::string captured;
  RawServer raw;
  raw.start([&](std::int32_t cfd) {
    captured = kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 204 No Content\r\n\r\n");
  });
  ClientRun run;
  run_request(run, http::Method::Post, loopback_url(raw.port, "/submit?x=1"), "data");
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  REQUIRE(run.result->has_value());
  CHECK(http::value(run.result->value().status) == 204);
  CHECK(run.result->value().body.empty());
  const std::string l = [&] {
    std::string s = captured;
    for (auto& c : s) {
      if (c >= 'A' && c <= 'Z') {
        c = static_cast<char>(c + ('a' - 'A'));
      }
    }
    return s;
  }();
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
  ClientRun run;
  run_request(run, http::Method::Head, loopback_url(raw.port, "/hello"));
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  REQUIRE(run.result->has_value());
  CHECK(run.result->value().body.empty());
  CHECK(*run.result->value().header("content-length") == "100");
}

TEST_CASE("client: request fails with ETIMEDOUT when the server never responds") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::read_http_request_raw(cfd); // blocks until the client goes away
  });
  client::SessionCacheOptions options;
  options.timeout = std::chrono::milliseconds{300};
  ClientRun run;
  run.cache = client::HttpSessionCache::make(options);
  run_request(run, http::Method::Get, loopback_url(raw.port, "/slow"));
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  CHECK_FALSE(run.result->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(run.result->error()));
  CHECK(std::get<dojio::IoError>(run.result->error()).value == -ETIMEDOUT);
}

TEST_CASE("client: connect failure is reported") {
  RawServer raw;
  raw.start([](std::int32_t) {});
  const std::uint16_t port = raw.port;
  raw.stop(); // listener closed: connect should fail
  ClientRun run;
  run_request(run, http::Method::Get, loopback_url(port, "/"));
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  CHECK_FALSE(run.result->has_value());
}

TEST_CASE("pmr: parse_url and prepare_http_request allocate from the supplied resource") {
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

  client::HttpRequestOptions options;
  options.body = "payload";
  options.content_type = "text/plain";
  options.resource = &resource;
  auto req = client::prepare_http_request(http::Method::Post, *url, options);
  CHECK(req.method == http::Method::Post);
  CHECK(req.body == "payload");
  CHECK(req.headers.resource() == &resource);
  CHECK(req.body.get_allocator().resource() == &resource);
  REQUIRE(req.header("host").has_value());
  CHECK(*req.header("host") == "example.com:8443");
  REQUIRE(req.header("content-type").has_value());
  CHECK(*req.header("content-type") == "text/plain");
}

TEST_CASE("client: end-to-end against the kiwaii server") {
  RunningServer srv;
  srv.start([](const http::Request& req, http::ServerResponse& res) {
    if (req.path() == "/echo") {
      const std::string echo =
          std::string{http::to_string(req.method)} + " " + std::string{req.target} + "\n" + std::string{req.body};
      res = http::ServerResponse::make(http::Status::Ok, echo);
    } else if (req.path() == "/big") {
      static const std::string body(20000, 'y');
      res = http::ServerResponse::make(http::Status::Ok, body, "text/plain");
    } else {
      res = http::ServerResponse::make(http::Status::NotFound, "nope\n");
    }
  });
  ClientRun run;

  std::optional<dojio::Result<http::Response>> get_result;
  std::optional<dojio::Result<http::Response>> post_result;
  std::optional<dojio::Result<http::Response>> big_result;
  std::uint64_t done = 0;
  auto on_resp = [done_ptr = &done](std::optional<dojio::Result<http::Response>>& slot) {
    return [slot_ptr = &slot, done_ptr](dojio::RingEngine& engine, dojio::Result<http::Response> r,
                                        client::HttpSessionCache) {
      *slot_ptr = std::move(r);
      *done_ptr += 1;
      if (*done_ptr == 3) {
        engine.request_stop();
      }
    };
  };
  client::HttpRequestOptions post_options;
  post_options.body = "payload body";
  submit(*run.reactor, client::prepare_http_request(http::Method::Get, loopback_url(srv.port, "/echo?a=1")), run.cache,
         on_resp(get_result));
  submit(*run.reactor, client::prepare_http_request(http::Method::Post, loopback_url(srv.port, "/echo"), post_options),
         run.cache, on_resp(post_result));
  submit(*run.reactor, client::prepare_http_request(http::Method::Get, loopback_url(srv.port, "/big")), run.cache,
         on_resp(big_result)); // exercises gzip decode
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);

  REQUIRE(get_result.has_value());
  REQUIRE(get_result->has_value());
  CHECK(get_result->value().body == "GET /echo?a=1\n");
  REQUIRE(post_result.has_value());
  REQUIRE(post_result->has_value());
  CHECK(post_result->value().body == "POST /echo\npayload body");
  REQUIRE(big_result.has_value());
  REQUIRE(big_result->has_value());
  CHECK(std::string{big_result->value().body} == std::string(20000, 'y'));
  CHECK_FALSE(big_result->value().headers.contains("content-encoding"));
}

TEST_CASE("client: a closed pooled connection is replaced by a fresh one") {
  std::atomic<std::uint64_t> connections{0};
  RawServer raw;
  raw.start([&](std::int32_t cfd) {
    connections.fetch_add(1);
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");
  });
  ClientRun run;
  bool first_ok = false;
  std::string second_body;
  submit(*run.reactor, client::prepare_http_request(http::Method::Get, loopback_url(raw.port, "/first")), run.cache,
         [&](dojio::RingEngine& engine, dojio::Result<http::Response> first, client::HttpSessionCache cache) {
           first_ok = first.has_value();
           // the first response carried Connection: close: the second request
           // must be sent on a fresh connection for the same origin
           submit(engine, client::prepare_http_request(http::Method::Get, loopback_url(raw.port, "/second")), cache,
                  [&](dojio::RingEngine& inner, dojio::Result<http::Response> second, client::HttpSessionCache) {
                    if (second.has_value()) {
                      second_body = std::string{second->body};
                    }
                    inner.request_stop();
                  });
         });
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  CHECK(first_ok);
  CHECK(second_body == "ok");
  CHECK(connections.load() >= 2);
}

TEST_CASE("client: an invalid request target is rejected without any I/O") {
  ClientRun run;
  auto request = client::prepare_http_request(http::Method::Get, loopback_url(1, "/ok"));
  request.url.target = "/bad\r\ninjected: 1";
  bool called = false;
  bool ok = true;
  submit(*run.reactor, std::move(request), run.cache,
         [&](dojio::RingEngine&, dojio::Result<http::Response> r, client::HttpSessionCache) {
           called = true;
           ok = r.has_value();
         });
  CHECK(called);
  CHECK_FALSE(ok);
}

TEST_CASE("url: parse_url rejects a control byte in the target or host") {
  CHECK_FALSE(http::parse_url("http://example.com/a b").has_value());
  CHECK_FALSE(http::parse_url("http://example.com/a\r\nb").has_value());
  CHECK_FALSE(http::parse_url("http://exa mple.com/").has_value());
}
