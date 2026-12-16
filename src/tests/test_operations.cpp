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
using kiwaii::test::text_response;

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
        auto served = server->serve([&](const http::Request& request) -> dojio::Result<http::ServerResponseBuilder> {
          if (request.path() == "/__stop") {
            server_ptr->stop();
            return text_response(http::Status::Ok, "bye\n");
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
    router.get("/hello", [](const http::Request&) { return text_response(http::Status::Ok, "hello"); });
    router.get("/users/{{id}}", [](const http::Request&, const http::RouteParams& params) {
      return text_response(http::Status::Ok, std::string{"user:"} + std::string{params.get("id")});
    });
    router.post("/users/{{id}}", [](const http::Request&, const http::RouteParams& params) {
      return text_response(http::Status::Ok, std::string{"post:"} + std::string{params.get("id")});
    });
    router.get("/static/{{path...}}", [](const http::Request&, const http::RouteParams& params) {
      return text_response(http::Status::Ok, std::string{"asset:"} + std::string{params.get("path")});
    });
    // backtracking: the static /a/b/d must not shadow the parameter route /a/{{x}}/c
    router.get("/a/{{x}}/c", [](const http::Request&, const http::RouteParams& params) {
      return text_response(http::Status::Ok, std::string{"param:"} + std::string{params.get("x")});
    });
    router.get("/a/b/d", [](const http::Request&) { return text_response(http::Status::Ok, "static"); });
    // direct-style asynchronous handler: suspends the connection fiber before replying
    router.get("/slow", [](const http::Request&) -> dojio::Result<http::ServerResponseBuilder> {
      auto slept = dojio::effio::sleep(std::chrono::milliseconds{5});
      if (!slept.has_value()) {
        return tl::unexpected(slept.error());
      }
      return text_response(http::Status::Ok, "after sleep");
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
  const auto any = [](const http::Request&, const http::RouteParams&) { return text_response(http::Status::Ok, "ok"); };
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
    router.get("/hello", [](const http::Request&) { return text_response(http::Status::Ok, "hello world"); });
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

TEST_CASE("router: RouteGroup, HTTP verb helpers, typed RouteParams, HEAD fallback and custom 404") {
  RouterServer server;
  server.start([](http::Router& router) {
    auto api = router.group("/api/v1/");
    auto cats = api.group("/cats");
    CHECK(api.prefix() == "/api/v1");
    CHECK(cats.prefix() == "/api/v1/cats");

    CHECK(cats.get("/{{name}}/{{age}}", [](const http::Request&, const http::RouteParams& params) {
      const auto age = params.get_uint<std::uint32_t>("age");
      if (!age.has_value()) {
        return http::ServerResponseBuilder::json(http::Status::BadRequest, "{\"error\":\"bad age\"}");
      }
      auto resp = http::ServerResponseBuilder::json(http::Status::Ok, std::string{"{\"name\":\""} +
                                                                          std::string{params.get_or("name", "?")} +
                                                                          "\",\"age\":" + std::to_string(*age) + "}");
      resp.headers.set("x-cat-age", std::to_string(*age));
      return resp;
    }));
    CHECK(cats.put("/{{name}}", [](const http::Request& req, const http::RouteParams& params) {
      return http::ServerResponseBuilder::text(http::Status::Created,
                                               "put:" + std::string{params.get("name")} + ":" + std::string{req.body});
    }));
    CHECK(cats.patch("/{{name}}", [](const http::Request&, const http::RouteParams& params) {
      return http::ServerResponseBuilder::text(http::Status::Ok, "patch:" + std::string{params.get("name")});
    }));
    CHECK(cats.del("/{{name}}", [](const http::Request&, const http::RouteParams&) {
      return http::ServerResponseBuilder::empty(http::Status::NoContent);
    }));
    CHECK(cats.head("/explicit", [](const http::Request&) {
      auto resp = http::ServerResponseBuilder::empty(http::Status::Ok);
      resp.headers.set("x-explicit-head", "yes");
      return resp;
    }));
    CHECK(cats.options("/{{name}}", [](const http::Request&) {
      auto resp = http::ServerResponseBuilder::empty(http::Status::NoContent);
      resp.headers.set(http::header_names::allow, "GET, PUT, PATCH, DELETE, OPTIONS");
      return resp;
    }));

    router.set_not_found([](const http::Request& req) {
      return http::ServerResponseBuilder::json(http::Status::NotFound,
                                               std::string{"{\"missing\":\""} + std::string{req.path()} + "\"}");
    });
  });
  REQUIRE(server.port != 0);

  auto send_raw = [&](std::string_view raw) {
    RawConn conn{server.port};
    REQUIRE(conn.ok());
    REQUIRE(conn.send_all(raw));
    return conn.read_http_response();
  };

  // Typed uint param parsing (valid & invalid).
  const std::string ok_cat = send_raw("GET /api/v1/cats/Mittens/7 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  CHECK(ok_cat.find("200 OK") != std::string::npos);
  CHECK(ok_cat.find("\"age\":7") != std::string::npos);

  const std::string bad_age = send_raw("GET /api/v1/cats/Mittens/abc HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  CHECK(bad_age.find("400 Bad Request") != std::string::npos);

  // Automatic HEAD fallback to GET: headers preserved, empty body.
  const std::string head_fallback =
      send_raw("HEAD /api/v1/cats/Mittens/7 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  CHECK(head_fallback.find("200 OK") != std::string::npos);
  CHECK(head_fallback.find("x-cat-age: 7") != std::string::npos);
  const auto body_pos = head_fallback.find("\r\n\r\n");
  REQUIRE(body_pos != std::string::npos);
  CHECK(head_fallback.substr(body_pos + 4).empty());

  // Explicit HEAD handler takes precedence.
  const std::string head_explicit =
      send_raw("HEAD /api/v1/cats/explicit HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  CHECK(head_explicit.find("200 OK") != std::string::npos);
  CHECK(head_explicit.find("x-explicit-head: yes") != std::string::npos);

  // PUT, PATCH, DELETE, OPTIONS verb helpers.
  const std::string put_resp =
      send_raw("PUT /api/v1/cats/Luna HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nage=2");
  CHECK(put_resp.find("201 Created") != std::string::npos);
  CHECK(put_resp.find("put:Luna:age=2") != std::string::npos);

  const std::string patch_resp = send_raw("PATCH /api/v1/cats/Luna HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  CHECK(patch_resp.find("200 OK") != std::string::npos);
  CHECK(patch_resp.find("patch:Luna") != std::string::npos);

  auto send_raw_eof = [&](std::string_view raw) {
    RawConn conn{server.port};
    REQUIRE(conn.ok());
    REQUIRE(conn.send_all(raw));
    return conn.read_until_eof();
  };

  const std::string del_resp =
      send_raw_eof("DELETE /api/v1/cats/Luna HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  CHECK(del_resp.find("204 No Content") != std::string::npos);

  const std::string opt_resp =
      send_raw_eof("OPTIONS /api/v1/cats/Luna HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  CHECK(opt_resp.find("204 No Content") != std::string::npos);

  // Custom 404 handler.
  const std::string nf_resp = send_raw("GET /api/v1/nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  CHECK(nf_resp.find("404 Not Found") != std::string::npos);
  CHECK(nf_resp.find("{\"missing\":\"/api/v1/nope\"}") != std::string::npos);

  // RouteParams get_opt / get_int checks.
  http::RouteParams params;
  CHECK_FALSE(params.get_opt("x").has_value());
  CHECK(params.get_or("x", "def") == "def");
  REQUIRE(params.push("neg", "-42"));
  CHECK(params.get_opt("neg") == "-42");
  CHECK(params.get_int<std::int32_t>("neg") == -42);
  CHECK_FALSE(params.get_uint<std::uint32_t>("neg").has_value());
}
