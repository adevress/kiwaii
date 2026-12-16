#include <doctest/doctest.h>

#include <chrono>
#include <cstdint>
#include <future>
#include <memory>
#include <memory_resource>
#include <optional>
#include <string>
#include <thread>
#include <utility>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

#include "test_util.hpp"

namespace http = kiwaii::http;
using kiwaii::test::RawConn;
using kiwaii::test::run_fiber;

namespace {

/// Runs a Router-backed direct-style HttpServer in its own thread and effio
/// scheduler on an ephemeral loopback port. GET /__stop stops it.
struct RouterServer {
  std::thread thread;
  std::uint16_t port = 0;

  RouterServer() = default;
  ~RouterServer() { stop(); }
  RouterServer(const RouterServer&) = delete;
  RouterServer& operator=(const RouterServer&) = delete;

  template <class Configure> void start(Configure configure, http::ServerOptions options = {}) {
    auto promise = dojio::SharedValue<std::promise<std::uint16_t>>::make();
    auto future = promise->get_future();
    thread = std::thread([configure = std::move(configure), options = std::move(options),
                          promise = std::move(promise)]() mutable {
      auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 256}}, [&]() -> std::uint16_t {
        http::Router router;
        configure(router);
        auto server = http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(0), std::move(options));
        if (!server.has_value()) {
          promise->set_value(0);
          return 0;
        }
        const std::uint16_t bound_port = server->port();
        promise->set_value(bound_port);
        auto* server_ptr = &*server;
        auto served = server->serve([&](const http::Request& request) -> dojio::Result<http::ServerResponse> {
          if (request.path() == "/__stop") {
            server_ptr->stop();
            return http::ServerResponse::make(http::Status::Ok, "bye\n");
          }
          return router.dispatch(request);
        });
        (void)served;
        return bound_port;
      });
      (void)run;
    });
    port = future.get();
  }

  void stop() {
    if (!thread.joinable()) {
      return;
    }
    RawConn conn{port};
    if (conn.ok()) {
      conn.send_all("GET /__stop HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    }
    thread.join();
    port = 0;
  }
};

} // namespace

TEST_CASE("router: static, parameter, catch-all, 404 and 405") {
  RouterServer server;
  server.start([](http::Router& router) {
    router.get("/hello", [](const http::Request&) { return http::ServerResponse::make(http::Status::Ok, "hello"); });
    router.get("/users/{{id}}", [](const http::Request&, const http::RouteParams& params) {
      return http::ServerResponse::make(http::Status::Ok, std::string{"user:"} + std::string{params.get("id")});
    });
    router.post("/users/{{id}}", [](const http::Request&, const http::RouteParams& params) {
      return http::ServerResponse::make(http::Status::Ok, std::string{"post:"} + std::string{params.get("id")});
    });
    router.get("/static/{{path...}}", [](const http::Request&, const http::RouteParams& params) {
      return http::ServerResponse::make(http::Status::Ok, std::string{"asset:"} + std::string{params.get("path")});
    });
    // backtracking: the static /a/b/d must not shadow the parameter route /a/{{x}}/c
    router.get("/a/{{x}}/c", [](const http::Request&, const http::RouteParams& params) {
      return http::ServerResponse::make(http::Status::Ok, std::string{"param:"} + std::string{params.get("x")});
    });
    router.get("/a/b/d", [](const http::Request&) { return http::ServerResponse::make(http::Status::Ok, "static"); });
    // direct-style asynchronous handler: suspends the connection fiber before replying
    router.get("/slow", [](const http::Request&) -> dojio::Result<http::ServerResponse> {
      auto slept = dojio::effio::sleep(std::chrono::milliseconds{5});
      if (!slept.has_value()) {
        return tl::unexpected(slept.error());
      }
      return http::ServerResponse::make(http::Status::Ok, "after sleep");
    });
  });
  REQUIRE(server.port != 0);

  auto get = [&](std::string_view target) {
    RawConn conn{server.port};
    REQUIRE(conn.ok());
    REQUIRE(conn.send_all("GET " + std::string{target} + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
    return conn.read_http_response();
  };

  const std::string hello = get("/hello");
  CHECK(hello.find("200 OK") != std::string::npos);
  CHECK(hello.find("hello") != std::string::npos);

  const std::string user = get("/users/42?x=1");
  CHECK(user.find("200 OK") != std::string::npos);
  CHECK(user.find("user:42") != std::string::npos);

  const std::string asset = get("/static/css/site.css");
  CHECK(asset.find("200 OK") != std::string::npos);
  CHECK(asset.find("asset:css/site.css") != std::string::npos);

  const std::string missing = get("/nope");
  CHECK(missing.find("404") != std::string::npos);

  const std::string backtrack = get("/a/b/c");
  CHECK(backtrack.find("200 OK") != std::string::npos);
  CHECK(backtrack.find("param:b") != std::string::npos);
  const std::string static_route = get("/a/b/d");
  CHECK(static_route.find("static") != std::string::npos);

  const std::string slow = get("/slow");
  CHECK(slow.find("200 OK") != std::string::npos);
  CHECK(slow.find("after sleep") != std::string::npos);

  RawConn conn{server.port};
  REQUIRE(conn.ok());
  REQUIRE(conn.send_all("DELETE /users/1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
  const std::string not_allowed = conn.read_http_response();
  CHECK(not_allowed.find("405") != std::string::npos);
  CHECK(not_allowed.find("Allow: GET, POST") != std::string::npos);
}

TEST_CASE("router: pattern validation rejects malformed routes") {
  http::Router router;
  const auto any = [](const http::Request&, const http::RouteParams&) {
    return http::ServerResponse::make(http::Status::Ok, "ok");
  };
  CHECK(router.add(http::Method::Get, "/a/{{x}}", any));
  CHECK_FALSE(router.add(http::Method::Get, "/a/{{}}", any));
  CHECK_FALSE(router.add(http::Method::Get, "/a/{{...}}", any));
  CHECK_FALSE(router.add(http::Method::Get, "/a/{{x...}}/b", any));
  CHECK(router.add(http::Method::Get, "/b/{{y}}/c/{{z}}", any));
  CHECK(router.add(http::Method::Get, "/u/{{id}}/c", any));
  CHECK_FALSE(router.add(http::Method::Get, "/u/{{other}}/d", any));
  CHECK_FALSE(router.add(http::Method::Get, "/p/{{a}}/{{b}}/{{c}}/{{d}}/{{e}}/{{f}}/{{g}}/{{h}}/{{i}}", any));
  const std::uint64_t before = router.size();
  CHECK(router.add(http::Method::Get, "/a/{{x}}", any));
  CHECK(router.size() == before);
}

TEST_CASE("client + server: direct-style client request through the pool") {
  RouterServer server;
  server.start([](http::Router& router) {
    router.get("/hello",
               [](const http::Request&) { return http::ServerResponse::make(http::Status::Ok, "hello world"); });
  });
  REQUIRE(server.port != 0);

  http::Url url;
  url.host = "127.0.0.1";
  url.port = server.port;
  url.target = "/hello";
  const auto run = run_fiber([&]() -> dojio::Result<std::string> {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    auto response = client->get(url);
    if (!response.has_value()) {
      return tl::unexpected(response.error());
    }
    return std::string{response->body.data(), response->body.size()};
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(*run == "hello world");
}
