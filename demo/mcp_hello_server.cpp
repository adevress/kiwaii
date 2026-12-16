// kiwaii MCP (Model Context Protocol) hello world server demo.
//
// Exposes an MCP Streamable HTTP endpoint (POST /mcp) powered by
// kiwaii::jsonrpc::Server co-living with ordinary HTTP endpoints (GET /health
// and GET /) on a single kiwaii::http::HttpServer + Router.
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

#include <signal.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

namespace http = kiwaii::http;
namespace rpc = kiwaii::jsonrpc;

namespace {

inline constexpr std::string_view k_mcp_protocol_version = "2025-03-26";

struct Options {
  std::string bind = "127.0.0.1";
  std::uint16_t port = 8088;
  bool self_test = false;
};

struct McpState {
  std::chrono::steady_clock::time_point started_at = std::chrono::steady_clock::now();
  std::uint64_t tool_calls = 0;
  std::uint64_t initialized_notifications = 0;
};

std::atomic<bool> g_stop_requested{false};
void handle_sigint(int) { g_stop_requested.store(true); }

bool parse_options(int argc, char** argv, Options& options) {
  for (int i = 1; i < argc; i += 1) {
    const std::string_view arg = argv[i];
    const bool has_value = (i + 1) < argc;
    if (arg == "-h" || arg == "--help") {
      fmt::print("usage: demo_mcp_hello_server [options]\n"
                 "  -b, --bind ADDR   address to bind (default \"127.0.0.1\")\n"
                 "  -p, --port PORT   port to listen on (default 8088)\n"
                 "      --self-test   run an end-to-end MCP client/server check and exit\n");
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

void register_mcp_methods(rpc::Server& server, McpState& state) {
  server.register_method("initialize", [](const rpc::RpcRequest& req) -> std::string {
    const std::string client_ver =
        rpc::extract_json_string(req.params_json, "protocolVersion").value_or(std::string{k_mcp_protocol_version});
    const std::string negotiated = client_ver.empty() ? std::string{k_mcp_protocol_version} : client_ver;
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

void mount_mcp_routes(http::Router& router, const rpc::Server& mcp_rpc) {
  router.get("/health", [](const http::Request&) {
    return http::ServerResponseBuilder::json(http::Status::Ok, "{\"status\":\"ok\"}");
  });
  router.get("/", [](const http::Request&) {
    return http::ServerResponseBuilder::json(
        http::Status::Ok,
        "{\"server\":\"kiwaii-mcp-hello\",\"mcp_endpoint\":\"/mcp\",\"transport\":\"streamable-http\"}");
  });
  mcp_rpc.mount(router, "/mcp");
}

int run_self_test() {
  std::atomic<bool> stop_server{false};
  auto port_promise = dojio::SharedValue<std::promise<std::uint16_t>>::make();
  auto port_future = port_promise->get_future();

  std::thread server_thread([&stop_server, port_promise = std::move(port_promise)]() mutable {
    auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&]() -> std::uint16_t {
      McpState state;
      rpc::Server mcp_rpc;
      register_mcp_methods(mcp_rpc, state);
      http::Router router;
      mount_mcp_routes(router, mcp_rpc);

      auto server = http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(0));
      if (!server.has_value()) {
        port_promise->set_value(0);
        return 0;
      }
      const std::uint16_t bound_port = server->port();
      port_promise->set_value(bound_port);

      auto* server_ptr = &*server;
      auto served = dojio::effio::Switch::run([&](dojio::effio::Switch& sw) -> dojio::Result<void> {
        sw.fork([&stop_server, server_ptr]() {
          while (!stop_server.load() && !dojio::effio::check_cancelled()) {
            static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
          }
          server_ptr->stop();
        });
        auto res = server_ptr->serve(router);
        sw.cancel();
        return res;
      });
      static_cast<void>(served);
      return bound_port;
    });
    static_cast<void>(run);
  });

  const std::uint16_t port = port_future.get();
  if (port == 0) {
    stop_server.store(true);
    server_thread.join();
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
    return true;
  });

  stop_server.store(true);
  server_thread.join();

  if (!test_ok.has_value() || !*test_ok) {
    return 1;
  }
  fmt::print("demo_mcp_hello_server self-test: all 8 MCP checks passed\n");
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

  ::signal(SIGINT, handle_sigint);  // C API boundary
  ::signal(SIGTERM, handle_sigint); // C API boundary

  const auto endpoint = dojio::Ipv4Endpoint::parse(options.bind, options.port);
  if (!endpoint.has_value()) {
    fmt::print(stderr, "demo_mcp_hello_server: invalid bind address '{}'\n", options.bind);
    return 2;
  }

  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&]() -> int {
    McpState state;
    rpc::Server mcp_rpc;
    register_mcp_methods(mcp_rpc, state);
    http::Router router;
    mount_mcp_routes(router, mcp_rpc);

    auto server = http::HttpServer::listen(*endpoint);
    if (!server.has_value()) {
      fmt::print(stderr, "demo_mcp_hello_server: failed to bind {}:{}\n", options.bind, options.port);
      return 1;
    }
    fmt::print("kiwaii MCP hello server listening on http://{}:{}/mcp\n", options.bind, server->port());
    std::fflush(stdout); // C API boundary

    auto* server_ptr = &*server;
    auto served = dojio::effio::Switch::run([&](dojio::effio::Switch& sw) -> dojio::Result<void> {
      sw.fork([server_ptr]() {
        while (!g_stop_requested.load() && !dojio::effio::check_cancelled()) {
          static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{50}));
        }
        server_ptr->stop();
      });
      auto res = server_ptr->serve(router);
      sw.cancel();
      return res;
    });
    return served.has_value() ? 0 : 1;
  });

  return (run.has_value() && *run == 0) ? 0 : 1;
}
