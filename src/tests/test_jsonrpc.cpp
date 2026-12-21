// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/jsonrpc/jsonrpc.hpp>
#include <kiwaii/kiwaii.hpp>

#include "test_util.hpp"

namespace http = kiwaii::http;
namespace rpc = kiwaii::jsonrpc;

namespace {

using kiwaii::test::loopback_url;
using kiwaii::test::run_fiber;
using kiwaii::test::RunningServer;

} // namespace

TEST_CASE("jsonrpc dispatcher: JSON-RPC 2.0 specification compliance") {
  rpc::JSONRpc2Dispatcher dispatcher{"/rpc"};
  std::uint64_t notified = 0;

  dispatcher.register_method("echo", [](const rpc::RpcRequest& req) -> std::string {
    return req.params_json.empty() ? "null" : req.params_json;
  });
  dispatcher.register_method("add", [](const rpc::RpcRequest& req) -> tl::expected<std::string, rpc::RpcError> {
    const auto a = rpc::extract_json_int(req.params_json, "a");
    const auto b = rpc::extract_json_int(req.params_json, "b");
    if (!a.has_value() || !b.has_value()) {
      return tl::unexpected(rpc::RpcError::make(rpc::ErrorCode::InvalidParams, "expected integers a and b"));
    }
    return std::to_string(*a + *b);
  });
  dispatcher.register_method("notify_counter", [&notified](const rpc::RpcRequest&) -> std::string {
    notified += 1;
    return "true";
  });
  dispatcher.register_method("custom_err", [](const rpc::RpcRequest&) -> tl::expected<std::string, rpc::RpcError> {
    return tl::unexpected(rpc::RpcError::custom(-32001, "domain failure", "{\"detail\":\"bad input\"}"));
  });
  dispatcher.register_method("bad_json_result", [](const rpc::RpcRequest&) -> std::string { return "{not json"; });

  CHECK(dispatcher.has_method("echo"));
  CHECK_FALSE(dispatcher.has_method("nope"));
  CHECK(dispatcher.method_count() == 5);
  CHECK(dispatcher.prefix() == "/rpc");
  CHECK(dispatcher.serves(http::Method::Post));
  CHECK_FALSE(dispatcher.serves(http::Method::Get));

  SUBCASE("integer, string and null ids") {
    const auto r_int =
        dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"add\",\"params\":{\"a\":2,\"b\":3},\"id\":7}");
    REQUIRE(r_int.has_value());
    CHECK(*r_int == "{\"jsonrpc\":\"2.0\",\"result\":5,\"id\":7}");

    const auto r_str =
        dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[1,2],\"id\":\"req-1\"}");
    REQUIRE(r_str.has_value());
    CHECK(*r_str == "{\"jsonrpc\":\"2.0\",\"result\":[1,2],\"id\":\"req-1\"}");

    const auto r_null = dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"id\":null}");
    REQUIRE(r_null.has_value());
    CHECK(*r_null == "{\"jsonrpc\":\"2.0\",\"result\":null,\"id\":null}");
  }

  SUBCASE("notifications produce no response") {
    const auto r1 = dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"notify_counter\"}");
    CHECK_FALSE(r1.has_value());
    CHECK(notified == 1);

    // Notification for unknown method also produces no response per JSON-RPC 2.0 Section 4.1.
    const auto r2 = dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"does_not_exist\"}");
    CHECK_FALSE(r2.has_value());
  }

  SUBCASE("parse error and invalid request edge cases") {
    const auto parse_err = dispatcher.handle_json("{invalid json");
    REQUIRE(parse_err.has_value());
    CHECK(parse_err->find("-32700") != std::string::npos);

    const auto empty_err = dispatcher.handle_json("");
    REQUIRE(empty_err.has_value());
    CHECK(empty_err->find("-32700") != std::string::npos);

    const auto wrong_ver = dispatcher.handle_json("{\"jsonrpc\":\"1.0\",\"method\":\"echo\",\"id\":1}");
    REQUIRE(wrong_ver.has_value());
    CHECK(wrong_ver->find("-32600") != std::string::npos);
    CHECK(wrong_ver->find("\"id\":1") != std::string::npos);

    const auto missing_method = dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"id\":2}");
    REQUIRE(missing_method.has_value());
    CHECK(missing_method->find("-32600") != std::string::npos);

    const auto bad_params = dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":123,\"id\":3}");
    REQUIRE(bad_params.has_value());
    CHECK(bad_params->find("-32602") != std::string::npos);

    const auto bad_id = dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"id\":3.14}");
    REQUIRE(bad_id.has_value());
    CHECK(bad_id->find("-32600") != std::string::npos);
    CHECK(bad_id->find("\"id\":null") != std::string::npos);

    const auto not_found = dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"unknown\",\"id\":4}");
    REQUIRE(not_found.has_value());
    CHECK(not_found->find("-32601") != std::string::npos);

    const auto custom = dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"custom_err\",\"id\":5}");
    REQUIRE(custom.has_value());
    CHECK(custom->find("-32001") != std::string::npos);
    CHECK(custom->find("\"detail\":\"bad input\"") != std::string::npos);

    const auto bad_res = dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"bad_json_result\",\"id\":6}");
    REQUIRE(bad_res.has_value());
    CHECK(bad_res->find("-32603") != std::string::npos);
  }

  SUBCASE("batch requests, mixed notifications and empty batch") {
    const auto empty_batch = dispatcher.handle_json("[]");
    REQUIRE(empty_batch.has_value());
    CHECK(empty_batch->find("-32600") != std::string::npos);

    const auto all_notif = dispatcher.handle_json(
        "[{\"jsonrpc\":\"2.0\",\"method\":\"notify_counter\"},{\"jsonrpc\":\"2.0\",\"method\":\"notify_counter\"}]");
    CHECK_FALSE(all_notif.has_value());
    CHECK(notified == 2);

    const auto mixed =
        dispatcher.handle_json("[{\"jsonrpc\":\"2.0\",\"method\":\"add\",\"params\":{\"a\":10,\"b\":5},\"id\":1},"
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
    rpc::JSONRpc2Dispatcher limited{"/rpc", opts};
    limited.register_method("ping", [](const rpc::RpcRequest&) -> std::string { return "\"pong\""; });
    const auto too_big = limited.handle_json("[{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1},"
                                             "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":2},"
                                             "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":3}]");
    REQUIRE(too_big.has_value());
    CHECK(too_big->find("-32600") != std::string::npos);
  }
}

TEST_CASE("jsonrpc dispatcher: MCP-strict mode rejects null request ids") {
  rpc::ServerOptions options;
  options.reject_null_request_id = true;
  rpc::JSONRpc2Dispatcher dispatcher{"/mcp", options};
  dispatcher.register_method("ping", [](const rpc::RpcRequest&) -> std::string { return "\"pong\""; });

  // MCP forbids a null request id: it must be reported as an invalid request
  // instead of being dispatched.
  const auto null_call = dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":null}");
  REQUIRE(null_call.has_value());
  CHECK(null_call->find("-32600") != std::string::npos);
  CHECK(null_call->find("\"id\":null") != std::string::npos);

  // Non-null ids keep working.
  const auto int_call = dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}");
  REQUIRE(int_call.has_value());
  CHECK(*int_call == "{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":1}");

  // A missing id is still a notification (no response).
  CHECK_FALSE(dispatcher.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}").has_value());

  // The default (generic JSON-RPC) dispatcher keeps JSON-RPC 2.0's null-id tolerance.
  rpc::JSONRpc2Dispatcher lenient{"/rpc"};
  lenient.register_method("ping", [](const rpc::RpcRequest&) -> std::string { return "\"pong\""; });
  const auto lenient_null = lenient.handle_json("{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":null}");
  REQUIRE(lenient_null.has_value());
  CHECK(*lenient_null == "{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":null}");
}

TEST_CASE("jsonrpc dispatcher + client: mounted on a Router, co-living with HTTP routes") {
  std::atomic<std::uint64_t> notif_count{0};
  rpc::JSONRpc2Dispatcher rpc_dispatcher{"/rpc"};
  rpc_dispatcher.register_method("greet", [](const rpc::RpcRequest& req) -> std::string {
    const auto who = rpc::extract_json_string(req.params_json, "who").value_or("world");
    return rpc::quote_json("hi " + who);
  });
  // Direct-style async handler suspending on dojio::effio::sleep!
  rpc_dispatcher.register_method(
      "slow_add", [](const rpc::RpcRequest& req) -> tl::expected<std::string, rpc::RpcError> {
        static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
        const auto a = rpc::extract_json_int(req.params_json, "a");
        const auto b = rpc::extract_json_int(req.params_json, "b");
        if (!a.has_value() || !b.has_value()) {
          return tl::unexpected(rpc::RpcError::make(rpc::ErrorCode::InvalidParams, "need a and b"));
        }
        return std::to_string(*a + *b);
      });
  rpc_dispatcher.register_method("ping_event", [&notif_count](const rpc::RpcRequest&) -> std::string {
    notif_count.fetch_add(1, std::memory_order_relaxed);
    return "null";
  });

  // Co-living REST route + mounted JSON-RPC endpoint on the same Router.
  http::Router router;
  router.get("/status",
             [](const http::Request&) { return http::ServerResponseBuilder::text(http::Status::Ok, "alive"); });
  REQUIRE(router.mount(std::move(rpc_dispatcher)));

  RunningServer server;
  server.start([&router](const http::Request& req) { return router.dispatch(req); });
  REQUIRE(server.port != 0);

  const auto run = run_fiber([&]() -> bool {
    // 1. Plain HTTP route co-lives cleanly on the same server.
    auto http_client = http::Client::create();
    if (!http_client.has_value()) {
      return false;
    }
    auto status_resp = http_client->get(loopback_url(server.port, "/status"));
    if (!status_resp.has_value() || status_resp->status != http::Status::Ok ||
        std::string_view{status_resp->body} != "alive") {
      return false;
    }

    // 2. Unsupported Content-Type on /rpc returns 415.
    auto bad_ct = http_client->post(loopback_url(server.port, "/rpc"), "hello", "text/plain");
    if (!bad_ct.has_value() || bad_ct->status != http::Status::UnsupportedMediaType) {
      return false;
    }

    // 3. GET on the mounted endpoint is answered 405 by the router.
    auto wrong_method = http_client->get(loopback_url(server.port, "/rpc"));
    if (!wrong_method.has_value() || wrong_method->status != http::Status::MethodNotAllowed) {
      return false;
    }

    // 4. A request beneath the mount prefix is answered 404 by the dispatcher.
    auto beneath = http_client->post(loopback_url(server.port, "/rpc/other"), "{}", "application/json");
    if (!beneath.has_value() || beneath->status != http::Status::NotFound) {
      return false;
    }

    // 5. JSON-RPC client single calls, async handler, errors, notifications, and batch.
    auto rpc_client = rpc::Client::create(loopback_url(server.port, "/rpc"));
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

TEST_CASE("jsonrpc dispatcher: mounted at the root prefix") {
  http::Router router;
  rpc::JSONRpc2Dispatcher rpc_dispatcher{"/"};
  rpc_dispatcher.register_method("ping", [](const rpc::RpcRequest&) -> std::string { return "\"pong\""; });
  REQUIRE(router.mount(std::move(rpc_dispatcher)));

  RunningServer server;
  server.start([&router](const http::Request& req) { return router.dispatch(req); });
  REQUIRE(server.port != 0);

  const auto ok = run_fiber([port = server.port]() -> bool {
    auto client = rpc::Client::create(loopback_url(port, "/"));
    if (!client.has_value()) {
      return false;
    }
    auto res = client->call("ping");
    return res.has_value() && res->ok() && *res->result == "\"pong\"";
  });

  server.stop();
  REQUIRE(ok.has_value());
  CHECK(*ok);
}
