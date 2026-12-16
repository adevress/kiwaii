#include <doctest/doctest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/jsonrpc/jsonrpc.hpp>
#include <kiwaii/kiwaii.hpp>

#include "test_util.hpp"

namespace http = kiwaii::http;
namespace rpc = kiwaii::jsonrpc;

namespace {

http::Url make_http_url(std::uint16_t port, std::string_view target) {
  http::Url url;
  url.scheme = "http";
  url.host = "127.0.0.1";
  url.port = port;
  url.target = std::pmr::string{target};
  return url;
}

/// Runs an HttpServer + Router with a mounted rpc::Server on a loopback port.
struct RunningRpcServer {
  std::thread thread;
  std::uint16_t port = 0;
  std::atomic<bool> stop_requested{false};

  RunningRpcServer() = default;
  ~RunningRpcServer() { stop(); }
  RunningRpcServer(const RunningRpcServer&) = delete;
  RunningRpcServer& operator=(const RunningRpcServer&) = delete;

  template <class Setup> bool start(Setup setup, rpc::ServerOptions rpc_opts = {}) {
    stop_requested.store(false);
    auto promise = dojio::SharedValue<std::promise<std::uint16_t>>::make();
    auto future = promise->get_future();
    thread = std::thread([this, setup = std::move(setup), rpc_opts = std::move(rpc_opts),
                          promise = std::move(promise)]() mutable {
      auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&]() -> std::uint16_t {
        rpc::Server rpc_server{rpc_opts};
        http::Router router;
        setup(rpc_server, router);
        auto server = http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(0));
        if (!server.has_value()) {
          promise->set_value(0);
          return 0;
        }
        const std::uint16_t bound = server->port();
        promise->set_value(bound);
        auto* server_ptr = &*server;
        auto served = dojio::effio::Switch::run([&](dojio::effio::Switch& sw) -> dojio::Result<void> {
          sw.fork([this, server_ptr]() {
            while (!stop_requested.load() && !dojio::effio::check_cancelled()) {
              static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
            }
            server_ptr->stop();
          });
          auto res = server_ptr->serve(router);
          sw.cancel();
          return res;
        });
        static_cast<void>(served);
        return bound;
      });
      static_cast<void>(run);
    });
    port = future.get();
    return port != 0;
  }

  void stop() {
    stop_requested.store(true);
    if (thread.joinable()) {
      thread.join();
    }
    port = 0;
  }
};

} // namespace

TEST_CASE("jsonrpc server: JSON-RPC 2.0 specification compliance") {
  rpc::Server server;
  std::uint64_t notified = 0;

  server.register_method("echo", [](const rpc::RpcRequest& req) -> std::string {
    return req.params_json.empty() ? "null" : req.params_json;
  });
  server.register_method("add", [](const rpc::RpcRequest& req) -> tl::expected<std::string, rpc::RpcError> {
    const auto a = rpc::extract_json_int(req.params_json, "a");
    const auto b = rpc::extract_json_int(req.params_json, "b");
    if (!a.has_value() || !b.has_value()) {
      return tl::unexpected(rpc::RpcError::make(rpc::ErrorCode::InvalidParams, "expected integers a and b"));
    }
    return std::to_string(*a + *b);
  });
  server.register_method("notify_counter", [&notified](const rpc::RpcRequest&) -> std::string {
    notified += 1;
    return "true";
  });
  server.register_method("custom_err", [](const rpc::RpcRequest&) -> tl::expected<std::string, rpc::RpcError> {
    return tl::unexpected(rpc::RpcError::custom(-32001, "domain failure", "{\"detail\":\"bad input\"}"));
  });
  server.register_method("bad_json_result", [](const rpc::RpcRequest&) -> std::string { return "{not json"; });

  CHECK(server.has_method("echo"));
  CHECK_FALSE(server.has_method("nope"));
  CHECK(server.method_count() == 5);

  SUBCASE("integer, string and null ids") {
    const auto r_int =
        server.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"add\",\"params\":{\"a\":2,\"b\":3},\"id\":7}");
    REQUIRE(r_int.has_value());
    CHECK(*r_int == "{\"jsonrpc\":\"2.0\",\"result\":5,\"id\":7}");

    const auto r_str =
        server.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[1,2],\"id\":\"req-1\"}");
    REQUIRE(r_str.has_value());
    CHECK(*r_str == "{\"jsonrpc\":\"2.0\",\"result\":[1,2],\"id\":\"req-1\"}");

    const auto r_null = server.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"id\":null}");
    REQUIRE(r_null.has_value());
    CHECK(*r_null == "{\"jsonrpc\":\"2.0\",\"result\":null,\"id\":null}");
  }

  SUBCASE("notifications produce no response") {
    const auto r1 = server.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"notify_counter\"}");
    CHECK_FALSE(r1.has_value());
    CHECK(notified == 1);

    // Notification for unknown method also produces no response per JSON-RPC 2.0 Section 4.1.
    const auto r2 = server.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"does_not_exist\"}");
    CHECK_FALSE(r2.has_value());
  }

  SUBCASE("parse error and invalid request edge cases") {
    const auto parse_err = server.handle_json("{invalid json");
    REQUIRE(parse_err.has_value());
    CHECK(parse_err->find("-32700") != std::string::npos);

    const auto empty_err = server.handle_json("");
    REQUIRE(empty_err.has_value());
    CHECK(empty_err->find("-32700") != std::string::npos);

    const auto wrong_ver = server.handle_json("{\"jsonrpc\":\"1.0\",\"method\":\"echo\",\"id\":1}");
    REQUIRE(wrong_ver.has_value());
    CHECK(wrong_ver->find("-32600") != std::string::npos);
    CHECK(wrong_ver->find("\"id\":1") != std::string::npos);

    const auto missing_method = server.handle_json("{\"jsonrpc\":\"2.0\",\"id\":2}");
    REQUIRE(missing_method.has_value());
    CHECK(missing_method->find("-32600") != std::string::npos);

    const auto bad_params = server.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":123,\"id\":3}");
    REQUIRE(bad_params.has_value());
    CHECK(bad_params->find("-32602") != std::string::npos);

    const auto bad_id = server.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"id\":3.14}");
    REQUIRE(bad_id.has_value());
    CHECK(bad_id->find("-32600") != std::string::npos);
    CHECK(bad_id->find("\"id\":null") != std::string::npos);

    const auto not_found = server.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"unknown\",\"id\":4}");
    REQUIRE(not_found.has_value());
    CHECK(not_found->find("-32601") != std::string::npos);

    const auto custom = server.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"custom_err\",\"id\":5}");
    REQUIRE(custom.has_value());
    CHECK(custom->find("-32001") != std::string::npos);
    CHECK(custom->find("\"detail\":\"bad input\"") != std::string::npos);

    const auto bad_res = server.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"bad_json_result\",\"id\":6}");
    REQUIRE(bad_res.has_value());
    CHECK(bad_res->find("-32603") != std::string::npos);
  }

  SUBCASE("batch requests, mixed notifications and empty batch") {
    const auto empty_batch = server.handle_json("[]");
    REQUIRE(empty_batch.has_value());
    CHECK(empty_batch->find("-32600") != std::string::npos);

    const auto all_notif = server.handle_json(
        "[{\"jsonrpc\":\"2.0\",\"method\":\"notify_counter\"},{\"jsonrpc\":\"2.0\",\"method\":\"notify_counter\"}]");
    CHECK_FALSE(all_notif.has_value());
    CHECK(notified == 2);

    const auto mixed =
        server.handle_json("[{\"jsonrpc\":\"2.0\",\"method\":\"add\",\"params\":{\"a\":10,\"b\":5},\"id\":1},"
                           "{\"jsonrpc\":\"2.0\",\"method\":\"notify_counter\"},"
                           "{\"jsonrpc\":\"2.0\",\"method\":\"missing\",\"id\":2},"
                           "123]");
    REQUIRE(mixed.has_value());
    CHECK(notified == 3);
    CHECK(mixed->find("\"result\":15") != std::string::npos);
    CHECK(mixed->find("-32601") != std::string::npos);
    CHECK(mixed->find("-32600") != std::string::npos);
  }

  SUBCASE("max_batch_size limit is enforced") {
    rpc::ServerOptions opts;
    opts.max_batch_size = 2;
    rpc::Server limited{opts};
    limited.register_method("ping", [](const rpc::RpcRequest&) -> std::string { return "\"pong\""; });
    const auto too_big = limited.handle_json("[{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1},"
                                             "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":2},"
                                             "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":3}]");
    REQUIRE(too_big.has_value());
    CHECK(too_big->find("-32600") != std::string::npos);
  }
}

TEST_CASE("jsonrpc client + server: co-living with Router, async effio handler, batch and HTTP error codes") {
  std::atomic<std::uint64_t> notif_count{0};
  RunningRpcServer server;
  REQUIRE(server.start([&notif_count](rpc::Server& rpc_srv, http::Router& router) {
    rpc_srv.register_method("greet", [](const rpc::RpcRequest& req) -> std::string {
      const auto who = rpc::extract_json_string(req.params_json, "who").value_or("world");
      return rpc::quote_json("hi " + who);
    });
    // Direct-style async handler suspending on dojio::effio::sleep!
    rpc_srv.register_method("slow_add", [](const rpc::RpcRequest& req) -> tl::expected<std::string, rpc::RpcError> {
      static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
      const auto a = rpc::extract_json_int(req.params_json, "a");
      const auto b = rpc::extract_json_int(req.params_json, "b");
      if (!a.has_value() || !b.has_value()) {
        return tl::unexpected(rpc::RpcError::make(rpc::ErrorCode::InvalidParams, "need a and b"));
      }
      return std::to_string(*a + *b);
    });
    rpc_srv.register_method("ping_event", [&notif_count](const rpc::RpcRequest&) -> std::string {
      notif_count.fetch_add(1, std::memory_order_relaxed);
      return "null";
    });

    // Co-living REST route + mounted JSON-RPC endpoint on the same Router.
    router.get("/status",
               [](const http::Request&) { return http::ServerResponseBuilder::text(http::Status::Ok, "alive"); });
    REQUIRE(rpc_srv.mount(router, "/rpc"));
  }));

  const auto run = kiwaii::test::run_fiber([&]() -> bool {
    // 1. Plain HTTP route co-lives cleanly on the same server.
    auto http_client = http::Client::create();
    if (!http_client.has_value()) {
      return false;
    }
    auto status_resp = http_client->get(make_http_url(server.port, "/status"));
    if (!status_resp.has_value() || status_resp->status != http::Status::Ok ||
        std::string_view{status_resp->body} != "alive") {
      return false;
    }

    // 2. Unsupported Content-Type on /rpc returns 415.
    auto bad_ct = http_client->post(make_http_url(server.port, "/rpc"), "hello", "text/plain");
    if (!bad_ct.has_value() || bad_ct->status != http::Status::UnsupportedMediaType) {
      return false;
    }

    // 3. JSON-RPC client single calls, async handler, errors, notifications, and batch.
    auto rpc_client = rpc::Client::create(make_http_url(server.port, "/rpc"));
    if (!rpc_client.has_value()) {
      return false;
    }

    auto r1 = rpc_client->call("greet", "{\"who\":\"kiwaii\"}");
    if (!r1.has_value() || !r1->ok() || *r1->result != "\"hi kiwaii\"") {
      return false;
    }

    auto r2 = rpc_client->call("slow_add", "{\"a\":20,\"b\":22}");
    if (!r2.has_value() || !r2->ok() || *r2->result != "42") {
      return false;
    }

    auto r_err = rpc_client->call("slow_add", "{\"a\":1}");
    if (!r_err.has_value() || r_err->ok() ||
        r_err->result.error().code != static_cast<std::int32_t>(rpc::ErrorCode::InvalidParams)) {
      return false;
    }

    auto r_nf = rpc_client->call("no_such_method", "{}");
    if (!r_nf.has_value() || r_nf->ok() ||
        r_nf->result.error().code != static_cast<std::int32_t>(rpc::ErrorCode::MethodNotFound)) {
      return false;
    }

    auto n1 = rpc_client->notify("ping_event", "{}");
    if (!n1.has_value()) {
      return false;
    }

    const std::vector<rpc::BatchCall> batch{
        rpc::BatchCall{"greet", "{\"who\":\"batch1\"}", false},
        rpc::BatchCall{"ping_event", "{}", true},
        rpc::BatchCall{"slow_add", "{\"a\":7,\"b\":8}", false},
    };
    auto br = rpc_client->call_batch(batch);
    if (!br.has_value() || br->size() != 2 || !(*br)[0].ok() || *(*br)[0].result != "\"hi batch1\"" || !(*br)[1].ok() ||
        *(*br)[1].result != "15") {
      return false;
    }
    return true;
  });

  REQUIRE(run.has_value());
  CHECK(*run);
  CHECK(notif_count.load() == 2);
  server.stop();
}

TEST_CASE("jsonrpc: direct HttpServer::serve(rpc_server) without Router") {
  std::atomic<bool> stop_flag{false};
  auto port_promise = dojio::SharedValue<std::promise<std::uint16_t>>::make();
  auto port_future = port_promise->get_future();

  std::thread server_thread([&stop_flag, port_promise = std::move(port_promise)]() mutable {
    auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 256}}, [&]() -> std::uint16_t {
      rpc::Server rpc_server;
      rpc_server.register_method("ping", [](const rpc::RpcRequest&) -> std::string { return "\"pong\""; });
      auto server = http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(0));
      if (!server.has_value()) {
        port_promise->set_value(0);
        return 0;
      }
      const std::uint16_t bound = server->port();
      port_promise->set_value(bound);
      auto* server_ptr = &*server;
      auto served = dojio::effio::Switch::run([&](dojio::effio::Switch& sw) -> dojio::Result<void> {
        sw.fork([&stop_flag, server_ptr]() {
          while (!stop_flag.load() && !dojio::effio::check_cancelled()) {
            static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
          }
          server_ptr->stop();
        });
        // Pass rpc_server directly as an HttpServer request handler!
        auto res = server_ptr->serve([&rpc_server](const http::Request& req) { return rpc_server(req); });
        sw.cancel();
        return res;
      });
      static_cast<void>(served);
      return bound;
    });
    static_cast<void>(run);
  });

  const std::uint16_t port = port_future.get();
  REQUIRE(port != 0);

  const auto ok = kiwaii::test::run_fiber([port]() -> bool {
    auto client = rpc::Client::create(make_http_url(port, "/"));
    if (!client.has_value()) {
      return false;
    }
    auto res = client->call("ping");
    return res.has_value() && res->ok() && *res->result == "\"pong\"";
  });

  stop_flag.store(true);
  server_thread.join();

  REQUIRE(ok.has_value());
  CHECK(*ok);
}
