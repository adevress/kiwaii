#include <doctest/doctest.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <memory_resource>
#include <optional>
#include <string>

#include <kiwaii/http/compression.hpp>

#include "test_util.hpp"

namespace http = kiwaii::http;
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

/// Runs one client request against a raw server and returns the response result.
struct ClientRun {
  std::unique_ptr<dojio::RingEngine> reactor;
  std::optional<dojio::Result<http::Response>> result;
  bool connected = false;

  ClientRun()
      : reactor(dojio::result_or_fail(dojio::RingEngine::create(dojio::RingEngineOptions{.entries = 64}),
                                      "test: ring engine")) {}
};

} // namespace

TEST_CASE("client: GET with a Content-Length response") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello");
    // keep the connection open briefly; the test closes it
    kiwaii::test::read_http_request_raw(cfd); // will fail/EOF when the client closes
  });
  ClientRun run;
  http::HttpClient client{*run.reactor};
  kiwaii::test::connect(client, dojio::Ipv4Endpoint::loopback(raw.port),
                        [run_ptr = &run](dojio::Result<void> r) { run_ptr->connected = r.has_value(); });
  kiwaii::test::request(client, http::make_request(http::Method::Get, loopback_url(raw.port, "/hello")),
                        [run_ptr = &run](dojio::Result<http::Response> r) {
                          run_ptr->result = std::move(r);
                          run_ptr->reactor->request_stop();
                        });
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.connected);
  REQUIRE(run.result.has_value());
  REQUIRE(run.result->has_value());
  CHECK(http::value(run.result->value().status) == 200);
  CHECK(run.result->value().body == "hello");
  CHECK(*run.result->value().header("content-type") == "text/plain");
  client.close();
  run.reactor->process(dojio::RingEngine::ProcessMode::Batch);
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
  http::HttpClient client{*run.reactor};
  kiwaii::test::connect(client, dojio::Ipv4Endpoint::loopback(raw.port),
                        [run_ptr = &run](dojio::Result<void> r) { run_ptr->connected = r.has_value(); });
  kiwaii::test::request(client, http::make_request(http::Method::Get, loopback_url(raw.port, "/")),
                        [run_ptr = &run](dojio::Result<http::Response> r) {
                          run_ptr->result = std::move(r);
                          run_ptr->reactor->request_stop();
                        });
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  REQUIRE(run.result->has_value());
  CHECK(run.result->value().body == "hello world");
  client.close();
  run.reactor->process(dojio::RingEngine::ProcessMode::Batch);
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
  ClientRun run;
  http::HttpClient client{*run.reactor}; // compression on by default
  kiwaii::test::connect(client, dojio::Ipv4Endpoint::loopback(raw.port),
                        [run_ptr = &run](dojio::Result<void> r) { run_ptr->connected = r.has_value(); });
  kiwaii::test::request(client, http::make_request(http::Method::Get, loopback_url(raw.port, "/")),
                        [run_ptr = &run](dojio::Result<http::Response> r) {
                          run_ptr->result = std::move(r);
                          run_ptr->reactor->request_stop();
                        });
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  REQUIRE(run.result->has_value());
  // the body is a std::pmr::string: convert it explicitly, C++20 does not
  // define operator== between strings with different allocators
  CHECK(std::string{run.result->value().body} == payload);
  CHECK_FALSE(run.result->value().headers.contains("content-encoding")); // decoded: header rewritten
  client.close();
  run.reactor->process(dojio::RingEngine::ProcessMode::Batch);
}

TEST_CASE("client: read-until-close response completes at EOF") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nbody until close");
    // handler returns -> raw server closes the fd
  });
  ClientRun run;
  http::HttpClient client{*run.reactor};
  kiwaii::test::connect(client, dojio::Ipv4Endpoint::loopback(raw.port),
                        [run_ptr = &run](dojio::Result<void> r) { run_ptr->connected = r.has_value(); });
  kiwaii::test::request(client, http::make_request(http::Method::Get, loopback_url(raw.port, "/")),
                        [run_ptr = &run](dojio::Result<http::Response> r) {
                          run_ptr->result = std::move(r);
                          run_ptr->reactor->request_stop();
                        });
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  REQUIRE(run.result->has_value());
  CHECK(http::value(run.result->value().status) == 200);
  CHECK(run.result->value().body == "body until close");
  client.close();
  run.reactor->process(dojio::RingEngine::ProcessMode::Batch);
}

TEST_CASE("client: pipelined requests are answered in order") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    // read the three pipelined requests (one at a time), then answer in order
    kiwaii::test::RawRequestReader reader;
    std::string reqs;
    std::string one;
    for (int i = 0; i < 3; i += 1) {
      if (!reader.read_one(cfd, one)) {
        break;
      }
      reqs += one;
    }
    CHECK(reqs.find("/r0") != std::string::npos);
    CHECK(reqs.find("/r1") != std::string::npos);
    CHECK(reqs.find("/r2") != std::string::npos);
    for (int i = 0; i < 3; i += 1) {
      const std::string body = "resp" + std::to_string(i);
      kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
                                         body);
    }
    reader.read_one(cfd, one); // block until the client closes
  });
  ClientRun run;
  http::HttpClient client{*run.reactor};
  std::vector<std::string> bodies;
  kiwaii::test::connect(client, dojio::Ipv4Endpoint::loopback(raw.port),
                        [run_ptr = &run](dojio::Result<void> r) { run_ptr->connected = r.has_value(); });
  for (int i = 0; i < 3; i += 1) {
    kiwaii::test::request(client,
                          http::make_request(http::Method::Get, loopback_url(raw.port, "/r" + std::to_string(i))),
                          [bodies_ptr = &bodies, run_ptr = &run](dojio::Result<http::Response> r) {
                            if (r.has_value()) {
                              bodies_ptr->push_back(std::string{r->body});
                            }
                            if (bodies_ptr->size() == 3) {
                              run_ptr->reactor->request_stop();
                            }
                          });
  }
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.connected);
  REQUIRE(bodies.size() == 3);
  CHECK(bodies[0] == "resp0");
  CHECK(bodies[1] == "resp1");
  CHECK(bodies[2] == "resp2");
  client.close();
  run.reactor->process(dojio::RingEngine::ProcessMode::Batch);
}

TEST_CASE("client: request defaults are sent on the wire") {
  std::string captured;
  RawServer raw;
  raw.start([&](std::int32_t cfd) {
    captured = kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 204 No Content\r\n\r\n");
  });
  ClientRun run;
  http::HttpClient client{*run.reactor};
  kiwaii::test::connect(client, dojio::Ipv4Endpoint::loopback(raw.port),
                        [run_ptr = &run](dojio::Result<void> r) { run_ptr->connected = r.has_value(); });
  http::Request req = http::make_request(http::Method::Post, loopback_url(raw.port, "/submit?x=1"), "data");
  kiwaii::test::request(client, std::move(req), [run_ptr = &run](dojio::Result<http::Response> r) {
    run_ptr->result = std::move(r);
    run_ptr->reactor->request_stop();
  });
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
  client.close();
  run.reactor->process(dojio::RingEngine::ProcessMode::Batch);
}

TEST_CASE("client: HEAD response has no body") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::send_all_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
    kiwaii::test::read_http_request_raw(cfd);
  });
  ClientRun run;
  http::HttpClient client{*run.reactor};
  kiwaii::test::connect(client, dojio::Ipv4Endpoint::loopback(raw.port),
                        [run_ptr = &run](dojio::Result<void> r) { run_ptr->connected = r.has_value(); });
  kiwaii::test::request(client, http::make_request(http::Method::Head, loopback_url(raw.port, "/hello")),
                        [run_ptr = &run](dojio::Result<http::Response> r) {
                          run_ptr->result = std::move(r);
                          run_ptr->reactor->request_stop();
                        });
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.result.has_value());
  REQUIRE(run.result->has_value());
  CHECK(run.result->value().body.empty());
  CHECK(*run.result->value().header("content-length") == "100");
  client.close();
  run.reactor->process(dojio::RingEngine::ProcessMode::Batch);
}

TEST_CASE("client: request fails with ETIMEDOUT when the server never responds") {
  RawServer raw;
  raw.start([](std::int32_t cfd) {
    kiwaii::test::read_http_request_raw(cfd);
    kiwaii::test::read_http_request_raw(cfd); // blocks until the client goes away
  });
  ClientRun run;
  kiwaii::http::ClientOptions options;
  options.timeout = std::chrono::milliseconds{300};
  http::HttpClient client{*run.reactor, options};
  kiwaii::test::connect(client, dojio::Ipv4Endpoint::loopback(raw.port),
                        [run_ptr = &run](dojio::Result<void> r) { run_ptr->connected = r.has_value(); });
  kiwaii::test::request(client, http::make_request(http::Method::Get, loopback_url(raw.port, "/slow")),
                        [run_ptr = &run](dojio::Result<http::Response> r) {
                          run_ptr->result = std::move(r);
                          run_ptr->reactor->request_stop();
                        });
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  REQUIRE(run.connected);
  REQUIRE(run.result.has_value());
  CHECK_FALSE(run.result->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(run.result->error()));
  CHECK(std::get<dojio::IoError>(run.result->error()).value == -ETIMEDOUT);
  client.close();
  run.reactor->process(dojio::RingEngine::ProcessMode::Batch);
}

TEST_CASE("client: connect failure is reported") {
  // nothing listens on this port (hopefully): use a RawServer then close its listener
  RawServer raw;
  raw.start([](std::int32_t) {});
  const std::uint16_t port = raw.port;
  raw.stop(); // listener closed: connect should fail
  ClientRun run;
  http::HttpClient client{*run.reactor};
  kiwaii::test::connect(client, dojio::Ipv4Endpoint::loopback(port), [run_ptr = &run](dojio::Result<void> r) {
    run_ptr->connected = r.has_value();
    if (!r.has_value()) {
      run_ptr->result = dojio::Result<http::Response>{tl::unexpected(r.error())};
    }
    run_ptr->reactor->request_stop();
  });
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);
  CHECK_FALSE(run.connected);
}

TEST_CASE("pmr: parse_url and make_request allocate from the supplied resource") {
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

  http::Request req = http::make_request(http::Method::Post, *url, "payload", "text/plain", &resource);
  CHECK(req.method == http::Method::Post);
  CHECK(req.target == "/path?q=1");
  CHECK(req.body == "payload");
  CHECK(req.headers.resource() == &resource);
  CHECK(req.target.get_allocator().resource() == &resource);
  CHECK(req.body.get_allocator().resource() == &resource);
  REQUIRE(req.header("host").has_value());
  CHECK(*req.header("host") == "example.com:8443");
  REQUIRE(req.header("content-type").has_value());
  CHECK(*req.header("content-type") == "text/plain");
}

TEST_CASE("client: end-to-end against the kiwaii server") {
  RunningServer srv;
  srv.start([](const http::Request& req, http::Response& res) {
    if (req.path() == "/echo") {
      const std::string echo =
          std::string{http::to_string(req.method)} + " " + std::string{req.target} + "\n" + std::string{req.body};
      res = http::Response::make(http::Status::Ok, echo);
    } else if (req.path() == "/big") {
      static const std::string body(20000, 'y');
      res = http::Response::make(http::Status::Ok, body, "text/plain");
    } else {
      res = http::Response::make(http::Status::NotFound, "nope\n");
    }
  });
  ClientRun run;
  http::HttpClient client{*run.reactor};
  kiwaii::test::connect(client, dojio::Ipv4Endpoint::loopback(srv.port),
                        [run_ptr = &run](dojio::Result<void> r) { run_ptr->connected = r.has_value(); });

  std::optional<dojio::Result<http::Response>> get_result;
  std::optional<dojio::Result<http::Response>> post_result;
  std::optional<dojio::Result<http::Response>> big_result;
  std::uint64_t done = 0;
  auto on_resp = [run_ptr = &run, done_ptr = &done](std::optional<dojio::Result<http::Response>>& slot) {
    return [slot_ptr = &slot, run_ptr, done_ptr](dojio::Result<http::Response> r) {
      *slot_ptr = std::move(r);
      *done_ptr += 1;
      if (*done_ptr == 3) {
        run_ptr->reactor->request_stop();
      }
    };
  };
  kiwaii::test::request(client, http::make_request(http::Method::Get, loopback_url(srv.port, "/echo?a=1")),
                        on_resp(get_result));
  kiwaii::test::request(client, http::make_request(http::Method::Post, loopback_url(srv.port, "/echo"), "payload body"),
                        on_resp(post_result));
  kiwaii::test::request(client, http::make_request(http::Method::Get, loopback_url(srv.port, "/big")),
                        on_resp(big_result)); // exercises gzip decode
  run.reactor->process(dojio::RingEngine::ProcessMode::Forever);

  REQUIRE(run.connected);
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
  client.close();
  run.reactor->process(dojio::RingEngine::ProcessMode::Batch);
}
