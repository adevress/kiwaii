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

namespace {

/// Runs an operation-API HttpServer (with a Router) in its own thread and its
/// own dojio::RingEngine, on an ephemeral loopback port. The engine and the
/// server handle live in a dojio::SharedValue session captured by value by the
/// listen callback (dojio rule #1: no `this`, no reference capture); the accept
/// handler captures only the router, so no reference cycle forms with the
/// server core that owns it.
struct OperationServer {
  struct ServerSession {
    using Ptr = dojio::SharedValue<ServerSession>;
    std::unique_ptr<dojio::RingEngine> engine;
    std::optional<http::HttpServer> server;
  };

  std::thread thread;
  std::uint16_t port = 0;

  OperationServer() = default;
  ~OperationServer() { stop(); }
  OperationServer(const OperationServer&) = delete;
  OperationServer& operator=(const OperationServer&) = delete;

  template <class Configure> void start(Configure configure, http::ServerOptions options = {}) {
    auto promise = dojio::SharedValue<std::promise<std::uint16_t>>::make();
    auto future = promise->get_future();
    thread = std::thread([configure = std::move(configure), options = std::move(options),
                          promise = std::move(promise)]() mutable {
      auto session = ServerSession::Ptr::make_with_allocator(std::pmr::new_delete_resource());
      auto created = dojio::RingEngine::create(dojio::RingEngineOptions{.entries = 256});
      if (!created.has_value()) {
        promise->set_value(0);
        return;
      }
      session->engine = std::move(*created);
      http::Router router;
      configure(router);
      // the stop route runs on the engine thread, so stopping the ring there is safe
      router.add(http::Method::Get, "/__stop",
                 [](dojio::RingEngine& ring, http::ResponseSlot slot, const http::Request&, const http::RouteParams&) {
                   submit(ring, slot, http::prepare_reply(http::Response::make(http::Status::Ok, "bye\n")),
                          [](dojio::RingEngine&, dojio::Result<void>) {});
                   ring.request_stop();
                 });
      submit(*session->engine, http::prepare_listen(dojio::Ipv4Endpoint::loopback(0), std::move(options)),
             [session, promise, router = std::move(router)](dojio::RingEngine& ring,
                                                            dojio::Result<http::HttpServer> result) mutable {
               if (!result.has_value()) {
                 promise->set_value(0);
                 return;
               }
               session->server.emplace(std::move(*result));
               promise->set_value(session->server->port());
               submit(
                   ring, *session->server,
                   http::prepare_accept([router = std::move(router)](dojio::RingEngine& inner, http::ResponseSlot slot,
                                                                     const http::Request& request) mutable {
                     router.dispatch(inner, std::move(slot), request);
                   }),
                   [](dojio::RingEngine&, dojio::Result<void>) {});
             });
      session->engine->process(dojio::RingEngine::ProcessMode::Forever);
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

/// Minimal JSON-free echo of one path parameter.
void reply_ok(dojio::RingEngine& ring, http::ResponseSlot slot, std::string body) {
  submit(ring, slot, http::prepare_reply(http::Response::make(http::Status::Ok, body)),
         [](dojio::RingEngine&, dojio::Result<void>) {});
}

} // namespace

TEST_CASE("router: static, parameter, catch-all, 404 and 405") {
  OperationServer server;
  server.start([](http::Router& router) {
    router.add(http::Method::Get, "/hello",
               [](dojio::RingEngine& ring, http::ResponseSlot slot, const http::Request&, const http::RouteParams&) {
                 reply_ok(ring, std::move(slot), "hello");
               });
    router.add(http::Method::Get, "/users/{{id}}",
               [](dojio::RingEngine& ring, http::ResponseSlot slot, const http::Request&, const http::RouteParams& p) {
                 reply_ok(ring, std::move(slot), std::string{"user:"} + std::string{p.get("id")});
               });
    router.add(http::Method::Post, "/users/{{id}}",
               [](dojio::RingEngine& ring, http::ResponseSlot slot, const http::Request&, const http::RouteParams& p) {
                 reply_ok(ring, std::move(slot), std::string{"post:"} + std::string{p.get("id")});
               });
    router.add(http::Method::Get, "/static/{{path...}}",
               [](dojio::RingEngine& ring, http::ResponseSlot slot, const http::Request&, const http::RouteParams& p) {
                 reply_ok(ring, std::move(slot), std::string{"asset:"} + std::string{p.get("path")});
               });
    // backtracking: the static /a/b/d must not shadow the parameter route /a/{{x}}/c
    router.add(http::Method::Get, "/a/{{x}}/c",
               [](dojio::RingEngine& ring, http::ResponseSlot slot, const http::Request&, const http::RouteParams& p) {
                 reply_ok(ring, std::move(slot), std::string{"param:"} + std::string{p.get("x")});
               });
    router.add(http::Method::Get, "/a/b/d",
               [](dojio::RingEngine& ring, http::ResponseSlot slot, const http::Request&, const http::RouteParams&) {
                 reply_ok(ring, std::move(slot), "static");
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

  // backtracking: /a/b/c is not a static route but matches /a/{{x}}/c with x=b
  const std::string backtrack = get("/a/b/c");
  CHECK(backtrack.find("200 OK") != std::string::npos);
  CHECK(backtrack.find("param:b") != std::string::npos);
  const std::string static_route = get("/a/b/d");
  CHECK(static_route.find("static") != std::string::npos);

  // POST /hello matches no route; GET /users/1 exists, so /users/1 with DELETE is 405
  RawConn conn{server.port};
  REQUIRE(conn.ok());
  REQUIRE(conn.send_all("DELETE /users/1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
  const std::string not_allowed = conn.read_http_response();
  CHECK(not_allowed.find("405") != std::string::npos);
  CHECK(not_allowed.find("allow: GET, POST") != std::string::npos);
}

TEST_CASE("router: pattern validation rejects malformed routes") {
  http::Router router;
  const auto any = [](dojio::RingEngine&, http::ResponseSlot, const http::Request&, const http::RouteParams&) {};
  CHECK(router.add(http::Method::Get, "/a/{{x}}", any));
  CHECK_FALSE(router.add(http::Method::Get, "/a/{{}}", any));       // empty parameter name
  CHECK_FALSE(router.add(http::Method::Get, "/a/{{...}}", any));    // empty catch-all name
  CHECK_FALSE(router.add(http::Method::Get, "/a/{{x...}}/b", any)); // catch-all not last
  CHECK(router.add(http::Method::Get, "/b/{{y}}/c/{{z}}", any));    // a valid two-parameter route
  // a shared parameter position must use a consistent name
  CHECK(router.add(http::Method::Get, "/u/{{id}}/c", any));
  CHECK_FALSE(router.add(http::Method::Get, "/u/{{other}}/d", any));
  // more than RouteParams::capacity parameters
  CHECK_FALSE(router.add(http::Method::Get, "/p/{{a}}/{{b}}/{{c}}/{{d}}/{{e}}/{{f}}/{{g}}/{{h}}/{{i}}", any));
  // duplicate registration must not double-count size()
  const std::uint64_t before = router.size();
  CHECK(router.add(http::Method::Get, "/a/{{x}}", any));
  CHECK(router.size() == before);
}

TEST_CASE("operations: client prepare_tcp_stream + prepare_request") {
  OperationServer server;
  server.start([](http::Router& router) {
    router.add(http::Method::Get, "/hello",
               [](dojio::RingEngine& ring, http::ResponseSlot slot, const http::Request&, const http::RouteParams&) {
                 reply_ok(ring, std::move(slot), "hello world");
               });
  });
  REQUIRE(server.port != 0);

  auto engine = dojio::RingEngine::create(dojio::RingEngineOptions{.entries = 64});
  REQUIRE(engine.has_value());

  std::optional<dojio::Result<http::Response>> response;
  std::optional<http::ClientConnection> connection;
  http::Url url;
  url.host = "127.0.0.1";
  url.port = server.port;
  url.target = "/hello";

  submit(**engine, http::prepare_tcp_stream(dojio::Ipv4Endpoint::loopback(server.port)),
         [&](dojio::RingEngine& ring, dojio::Result<http::ClientConnection> connected) {
           REQUIRE(connected.has_value());
           connection = std::move(*connected);
           submit(ring, *connection, http::prepare_request(http::make_request(http::Method::Get, url)),
                  [&](dojio::RingEngine& inner, dojio::Result<http::Response> result) {
                    response = std::move(result);
                    inner.request_stop();
                  });
         });
  (**engine).process(dojio::RingEngine::ProcessMode::Forever);

  REQUIRE(response.has_value());
  REQUIRE(response->has_value());
  CHECK((*response)->body == "hello world");
  connection->close();
  (**engine).process(dojio::RingEngine::ProcessMode::Batch);
}
