// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// kiwaii MCP (Model Context Protocol) hello world server demo.
//
// Exposes an MCP Streamable HTTP endpoint (POST /mcp) powered by
// kiwaii::jsonrpc::JSONRpc2Dispatcher co-living with ordinary HTTP endpoints
// (GET /health and GET /) on a single kiwaii::http::HttpServer + Router. The
// /mcp route wraps the dispatcher's ServerDispatcher handle() interface to
// validate the Origin header before the JSON-RPC dispatch.
//
// Supported MCP JSON-RPC 2.0 methods:
//   - initialize                : protocol handshake + capabilities
//   - notifications/initialized : client ready notification (HTTP 202)
//   - ping                      : liveness probe
//   - tools/list                : advertises "hello", "add", and "server_stats"
//   - tools/call                : invokes one of the registered tools
//   - resources/list            : advertises "hello://greeting"
//   - resources/read            : reads "hello://greeting"
//
// Usage:
//   demo_mcp_hello_server --port 8088
//   demo_mcp_hello_server --self-test

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

#include "demo_common.hpp"

namespace http = kiwaii::http;
namespace rpc = kiwaii::jsonrpc;
namespace demo = kiwaii::demo;

namespace {

inline constexpr std::string_view k_mcp_protocol_version = "2025-03-26";
/// Protocol revisions this server implements, newest first. The first entry is
/// also the fallback advertised when a client requests a revision we do not
/// support (MCP lifecycle version negotiation).
inline constexpr std::array<std::string_view, 1> k_mcp_supported_protocol_versions{k_mcp_protocol_version};

/// Returns requested when it is a supported protocol revision, otherwise the
/// newest revision this server implements.
std::string negotiate_protocol_version(std::string_view requested) {
  for (const std::string_view supported : k_mcp_supported_protocol_versions) {
    if (requested == supported) {
      return std::string{supported};
    }
  }
  return std::string{k_mcp_supported_protocol_versions.front()};
}

struct Options {
  std::string bind = "127.0.0.1";
  std::uint16_t port = 8088;
  /// Origin header values accepted on the MCP endpoint. Empty means every
  /// request that carries an Origin header is rejected (no browser front-end).
  std::vector<std::string> allowed_origins;
  bool self_test = false;
};

struct McpState {
  std::chrono::steady_clock::time_point started_at = std::chrono::steady_clock::now();
  std::uint64_t tool_calls = 0;
  std::uint64_t initialized_notifications = 0;
};

bool parse_options(int argc, char** argv, Options& options) {
  for (int i = 1; i < argc; i += 1) {
    const std::string_view arg = argv[i];
    const bool has_value = (i + 1) < argc;
    if (arg == "-h" || arg == "--help") {
      fmt::print("usage: demo_mcp_hello_server [options]\n"
                 "  -b, --bind ADDR           address to bind (default \"127.0.0.1\")\n"
                 "  -p, --port PORT           port to listen on (default 8088)\n"
                 "  -o, --allow-origin ORIGIN allow a browser Origin on /mcp (repeatable);\n"
                 "                            requests with any other Origin get 403\n"
                 "      --self-test           run an end-to-end MCP client/server check and exit\n");
      std::exit(0);
    }
    if (arg == "--self-test") {
      options.self_test = true;
    } else if ((arg == "-b" || arg == "--bind") && has_value) {
      i += 1;
      options.bind = argv[i];
    } else if ((arg == "-p" || arg == "--port") && has_value) {
      i += 1;
      options.port = static_cast<std::uint16_t>(std::strtoul(argv[i], nullptr, 10)); // C API boundary
    } else if ((arg == "-o" || arg == "--allow-origin") && has_value) {
      i += 1;
      options.allowed_origins.emplace_back(argv[i]);
    } else {
      fmt::print(stderr, "demo_mcp_hello_server: unknown argument '{}'\n", arg);
      return false;
    }
  }
  return true;
}

std::string mcp_text_tool_result(std::string_view text, bool is_error = false) {
  return fmt::format("{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":{}}}", rpc::quote_json(text),
                     is_error ? "true" : "false");
}

void register_mcp_methods(rpc::JSONRpc2Dispatcher& server, McpState& state) {
  server.register_method("initialize", [](const rpc::RpcRequest& req) -> std::string {
    const std::string requested = rpc::extract_json_string(req.params_json, "protocolVersion").value_or(std::string{});
    // MCP lifecycle: echo the requested revision only when it is supported,
    // otherwise answer with the newest revision this server implements.
    const std::string negotiated = negotiate_protocol_version(requested);
    return fmt::format("{{\"protocolVersion\":{},\"capabilities\":{{\"tools\":{{\"listChanged\":false}},"
                       "\"resources\":{{\"subscribe\":false,\"listChanged\":false}}}},"
                       "\"serverInfo\":{{\"name\":\"kiwaii-mcp-hello\",\"version\":\"0.1.0\"}}}}",
                       rpc::quote_json(negotiated));
  });

  server.register_method("notifications/initialized", [&state](const rpc::RpcRequest&) -> std::string {
    state.initialized_notifications += 1;
    return "{}";
  });

  server.register_method("ping", [](const rpc::RpcRequest&) -> std::string { return "{}"; });

  server.register_method("tools/list", [](const rpc::RpcRequest&) -> std::string {
    return "{\"tools\":["
           "{\"name\":\"hello\",\"description\":\"Return a friendly hello world greeting from kiwaii\","
           "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\","
           "\"description\":\"Name to greet (default: world)\"}}},"
           "\"annotations\":{\"readOnlyHint\":true}},"
           "{\"name\":\"add\",\"description\":\"Add two 64-bit integers a and b\","
           "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
           "\"a\":{\"type\":\"integer\"},\"b\":{\"type\":\"integer\"}},\"required\":[\"a\",\"b\"]}},"
           "{\"name\":\"server_stats\",\"description\":\"Return live MCP server counters and uptime\","
           "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}"
           "]}";
  });

  server.register_method(
      "tools/call", [&state](const rpc::RpcRequest& req) -> tl::expected<std::string, rpc::RpcError> {
        const auto tool_name = rpc::extract_json_string(req.params_json, "name");
        if (!tool_name.has_value() || tool_name->empty()) {
          return tl::unexpected(rpc::RpcError::make(rpc::ErrorCode::InvalidParams, "missing tool 'name'"));
        }
        const std::string args = rpc::extract_json_raw(req.params_json, "arguments").value_or("{}");
        state.tool_calls += 1;

        if (*tool_name == "hello") {
          const std::string name = rpc::extract_json_string(args, "name").value_or("world");
          return mcp_text_tool_result(fmt::format("Hello, {}! Welcome to the kiwaii MCP server.", name));
        }
        if (*tool_name == "add") {
          const auto a = rpc::extract_json_int(args, "a");
          const auto b = rpc::extract_json_int(args, "b");
          if (!a.has_value() || !b.has_value()) {
            return mcp_text_tool_result("Tool 'add' requires integer arguments 'a' and 'b'.", true);
          }
          const std::int64_t sum = *a + *b;
          return mcp_text_tool_result(fmt::format("{} + {} = {}", *a, *b, sum));
        }
        if (*tool_name == "server_stats") {
          const auto uptime_ms =
              std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - state.started_at)
                  .count();
          return mcp_text_tool_result(fmt::format("tool_calls={}, initialized_notifications={}, uptime_ms={}",
                                                  state.tool_calls, state.initialized_notifications, uptime_ms));
        }
        return tl::unexpected(rpc::RpcError::make(rpc::ErrorCode::InvalidParams, "unknown tool: " + *tool_name));
      });

  server.register_method("resources/list", [](const rpc::RpcRequest&) -> std::string {
    return "{\"resources\":[{\"uri\":\"hello://greeting\",\"name\":\"Kiwaii Hello Greeting\","
           "\"description\":\"A static hello-world greeting resource\",\"mimeType\":\"text/plain\"}]}";
  });

  server.register_method("resources/read", [](const rpc::RpcRequest& req) -> tl::expected<std::string, rpc::RpcError> {
    const auto uri = rpc::extract_json_string(req.params_json, "uri");
    if (!uri.has_value()) {
      return tl::unexpected(rpc::RpcError::make(rpc::ErrorCode::InvalidParams, "missing resource 'uri'"));
    }
    if (*uri != "hello://greeting") {
      return tl::unexpected(rpc::RpcError::custom(-32002, "resource not found: " + *uri));
    }
    return "{\"contents\":[{\"uri\":\"hello://greeting\",\"mimeType\":\"text/plain\","
           "\"text\":\"Hello from kiwaii MCP server over dojio effio!\"}]}";
  });
}

/// True when a request Origin may reach the MCP endpoint. An absent Origin
/// (curl, the self-test, non-browser MCP clients) is accepted; a present Origin
/// must match one of the configured values exactly (case-insensitive).
bool origin_allowed(std::string_view origin, const std::vector<std::string>& allowed_origins) {
  if (origin.empty()) {
    return true;
  }
  for (const std::string& allowed : allowed_origins) {
    if (http::header_name_equals(origin, allowed)) {
      return true;
    }
  }
  return false;
}

void mount_mcp_routes(http::Router& router, const rpc::JSONRpc2Dispatcher& mcp_rpc,
                      std::vector<std::string> allowed_origins) {
  router.get("/health", [](const http::Request&) {
    return http::ServerResponseBuilder::json(http::Status::Ok, "{\"status\":\"ok\"}");
  });
  router.get("/", [](const http::Request&) {
    return http::ServerResponseBuilder::json(
        http::Status::Ok,
        "{\"server\":\"kiwaii-mcp-hello\",\"mcp_endpoint\":\"/mcp\",\"transport\":\"streamable-http\"}");
  });
  // The MCP Streamable HTTP transport requires the Origin header to be
  // validated to mitigate DNS rebinding: a page served from another origin must
  // not be able to drive a local MCP server through the browser. The check
  // wraps the dispatcher's ServerDispatcher handle() entry point.
  router.post("/mcp",
              [&mcp_rpc, allowed_origins = std::move(allowed_origins)](
                  const http::Request& request) -> dojio::Result<http::ServerResponseBuilder> {
                if (!origin_allowed(request.header(http::header_names::origin).value_or(""), allowed_origins)) {
                  return http::ServerResponseBuilder::json(
                      http::Status::Forbidden,
                      "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"forbidden origin\"},\"id\":null}");
                }
                return mcp_rpc.handle(request, "");
              });
}

int run_self_test() {
  demo::BackgroundServer server;
  const bool started = server.start([](http::HttpServer& http_server, const std::atomic<bool>& stop) {
    McpState state;
    rpc::JSONRpc2Dispatcher mcp_rpc{"/mcp", rpc::ServerOptions{.reject_null_request_id = true}};
    register_mcp_methods(mcp_rpc, state);
    http::Router router;
    mount_mcp_routes(router, mcp_rpc, {});
    static_cast<void>(demo::serve_until_stopped(http_server, router, stop, std::chrono::milliseconds{5}));
  });
  const std::uint16_t port = server.port();
  if (!started) {
    return 1;
  }

  auto test_ok = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 256}}, [port]() -> bool {
    http::Url url;
    url.scheme = "http";
    url.host = "127.0.0.1";
    url.port = port;
    url.target = "/mcp";
    auto client = rpc::Client::create(url);
    if (!client.has_value()) {
      return false;
    }
    auto http_client = http::Client::create();
    if (!http_client.has_value()) {
      return false;
    }
    // Issues a raw POST /mcp, optionally with an Origin header, to exercise the
    // transport-level behaviour that rpc::Client cannot produce.
    auto raw_post = [&](std::string_view payload, std::string_view origin) -> dojio::Result<http::Response> {
      http::ClientRequestBuilder request{http_client->options().resource};
      request.method = http::Method::Post;
      request.url = url;
      request.headers.set(http::header_names::content_type, "application/json");
      if (!origin.empty()) {
        request.headers.set(http::header_names::origin, origin);
      }
      request.body.emplace<std::pmr::string>().assign(payload.data(), payload.size());
      return http_client->send(std::move(request));
    };

    auto init = client->call("initialize", "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},"
                                           "\"clientInfo\":{\"name\":\"self-test\",\"version\":\"1.0\"}}");
    if (!init.has_value() || !init->ok() || init->result->find("kiwaii-mcp-hello") == std::string::npos) {
      fmt::print(stderr, "mcp self-test: initialize failed\n");
      return false;
    }
    auto notif = client->notify("notifications/initialized", "{}");
    if (!notif.has_value()) {
      fmt::print(stderr, "mcp self-test: notifications/initialized failed\n");
      return false;
    }
    auto ping = client->call("ping", "{}");
    if (!ping.has_value() || !ping->ok()) {
      fmt::print(stderr, "mcp self-test: ping failed\n");
      return false;
    }
    auto list = client->call("tools/list", "{}");
    if (!list.has_value() || !list->ok() || list->result->find("\"hello\"") == std::string::npos ||
        list->result->find("\"add\"") == std::string::npos) {
      fmt::print(stderr, "mcp self-test: tools/list failed\n");
      return false;
    }
    auto hello = client->call("tools/call", "{\"name\":\"hello\",\"arguments\":{\"name\":\"Agent\"}}");
    if (!hello.has_value() || !hello->ok() || hello->result->find("Hello, Agent!") == std::string::npos) {
      fmt::print(stderr, "mcp self-test: tools/call(hello) failed\n");
      return false;
    }
    auto add = client->call("tools/call", "{\"name\":\"add\",\"arguments\":{\"a\":19,\"b\":23}}");
    if (!add.has_value() || !add->ok() || add->result->find("19 + 23 = 42") == std::string::npos) {
      fmt::print(stderr, "mcp self-test: tools/call(add) failed\n");
      return false;
    }
    auto res_list = client->call("resources/list", "{}");
    if (!res_list.has_value() || !res_list->ok() || res_list->result->find("hello://greeting") == std::string::npos) {
      fmt::print(stderr, "mcp self-test: resources/list failed\n");
      return false;
    }
    auto res_read = client->call("resources/read", "{\"uri\":\"hello://greeting\"}");
    if (!res_read.has_value() || !res_read->ok() ||
        res_read->result->find("Hello from kiwaii MCP server") == std::string::npos) {
      fmt::print(stderr, "mcp self-test: resources/read failed\n");
      return false;
    }
    // Transport hardening (MCP transports): a foreign Origin is rejected.
    auto evil_origin = raw_post("{\"jsonrpc\":\"2.0\",\"id\":90,\"method\":\"ping\"}", "https://evil.example");
    if (!evil_origin.has_value() || evil_origin->status != http::Status::Forbidden) {
      fmt::print(stderr, "mcp self-test: origin validation failed\n");
      return false;
    }
    // MCP base protocol forbids null request ids.
    auto null_id = raw_post("{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}", "");
    if (!null_id.has_value() || std::string_view{null_id->body}.find("-32600") == std::string_view::npos) {
      fmt::print(stderr, "mcp self-test: null id rejection failed\n");
      return false;
    }
    // Lifecycle: an unsupported protocol revision falls back to the supported one.
    auto bad_version = raw_post(
        "{\"jsonrpc\":\"2.0\",\"id\":91,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"9999-01-01\"}}",
        "");
    if (!bad_version.has_value() ||
        std::string_view{bad_version->body}.find("\"protocolVersion\":\"2025-03-26\"") == std::string_view::npos) {
      fmt::print(stderr, "mcp self-test: protocol version negotiation failed\n");
      return false;
    }
    return true;
  });

  server.stop();

  if (!test_ok.has_value() || !*test_ok) {
    return 1;
  }
  fmt::print("demo_mcp_hello_server self-test: all 11 MCP checks passed\n");
  return 0;
}

} // namespace

int main(int argc, char** argv) {
  Options options;
  if (!parse_options(argc, argv, options)) {
    return 2;
  }
  if (options.self_test) {
    return run_self_test();
  }

  demo::install_stop_handlers();

  const auto endpoint = dojio::Ipv4Endpoint::parse(options.bind, options.port);
  if (!endpoint.has_value()) {
    fmt::print(stderr, "demo_mcp_hello_server: invalid bind address '{}'\n", options.bind);
    return 2;
  }

  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&]() -> int {
    McpState state;
    rpc::JSONRpc2Dispatcher mcp_rpc{"/mcp", rpc::ServerOptions{.reject_null_request_id = true}};
    register_mcp_methods(mcp_rpc, state);
    http::Router router;
    mount_mcp_routes(router, mcp_rpc, options.allowed_origins);

    auto server = http::HttpServer::listen(*endpoint);
    if (!server.has_value()) {
      fmt::print(stderr, "demo_mcp_hello_server: failed to bind {}:{}\n", options.bind, options.port);
      return 1;
    }
    fmt::print("kiwaii MCP hello server listening on http://{}:{}/mcp\n", options.bind, server->port());
    std::fflush(stdout); // C API boundary

    return demo::serve_until_stopped(*server, router).has_value() ? 0 : 1;
  });

  return (run.has_value() && *run == 0) ? 0 : 1;
}
