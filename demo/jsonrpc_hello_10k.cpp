// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// kiwaii JSON-RPC 2.0 hello world demo: 10,000 requests across two threads.
//
// Thread 1 runs a dojio::effio scheduler with an HttpServer + Router that
// serves both an ordinary HTTP /health route and a jsonrpc::JSONRpc2Dispatcher
// mounted at /rpc. Thread 2 runs a separate dojio::effio scheduler with
// jsonrpc::Client and dispatches 10,000 "hello" JSON-RPC 2.0 calls over
// keep-alive connections (optionally across multiple concurrent fibers on the
// client thread).
//
// Usage:
//   demo_jsonrpc_hello_10k [--requests 10000] [--concurrency 16]

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

#include "demo_common.hpp"

namespace http = kiwaii::http;
namespace rpc = kiwaii::jsonrpc;
namespace demo = kiwaii::demo;

namespace {

struct Options {
  std::uint64_t requests = 10000;
  std::uint32_t concurrency = 16;
};

bool parse_options(int argc, char** argv, Options& options) {
  for (int i = 1; i < argc; i += 1) {
    const std::string_view arg = argv[i];
    const bool has_value = (i + 1) < argc;
    if (arg == "-h" || arg == "--help") {
      fmt::print("usage: demo_jsonrpc_hello_10k [--requests N] [--concurrency N]\n");
      std::exit(0);
    }
    if (arg == "--requests" && has_value) {
      i += 1;
      options.requests = std::strtoull(argv[i], nullptr, 10); // C API boundary
    } else if (arg == "--concurrency" && has_value) {
      i += 1;
      options.concurrency = static_cast<std::uint32_t>(std::strtoul(argv[i], nullptr, 10)); // C API boundary
    } else {
      fmt::print(stderr, "demo_jsonrpc_hello_10k: unknown argument '{}'\n", arg);
      return false;
    }
  }
  return options.requests > 0 && options.concurrency > 0;
}

http::Url make_rpc_url(std::uint16_t port) {
  http::Url url;
  url.scheme = "http";
  url.host = "127.0.0.1";
  url.port = port;
  url.target = "/rpc";
  return url;
}

} // namespace

int main(int argc, char** argv) {
  Options options;
  if (!parse_options(argc, argv, options)) {
    return 2;
  }

  std::atomic<std::uint64_t> server_handled{0};

  // Thread 1: HTTP + JSON-RPC 2.0 server running on its own effio scheduler.
  http::ServerOptions srv_opts;
  srv_opts.set_compression(false);
  demo::BackgroundServer server;
  const bool started = server.start(
      [&server_handled](http::HttpServer& http_server, const std::atomic<bool>& stop) {
        rpc::JSONRpc2Dispatcher rpc_dispatcher{"/rpc"};
        rpc_dispatcher.register_method("hello", [&server_handled](const rpc::RpcRequest& req) -> std::string {
          server_handled.fetch_add(1, std::memory_order_relaxed);
          const auto name = rpc::extract_json_string(req.params_json, "name").value_or("world");
          return fmt::format("{{\"greeting\":\"hello, {}!\"}}", rpc::escape_json_string(name));
        });

        http::Router router;
        // Co-living plain HTTP route on the same server & router.
        router.get("/health",
                   [](const http::Request&) { return http::ServerResponseBuilder::text(http::Status::Ok, "ok"); });
        if (!router.mount(std::move(rpc_dispatcher))) {
          fmt::print(stderr, "demo_jsonrpc_hello_10k: failed to mount the JSON-RPC dispatcher\n");
          return;
        }
        static_cast<void>(demo::serve_until_stopped(http_server, router, stop, std::chrono::milliseconds{5}));
      },
      std::move(srv_opts), 2048);

  const std::uint16_t port = server.port();
  if (!started) {
    fmt::print(stderr, "demo_jsonrpc_hello_10k: server failed to bind\n");
    return 1;
  }

  // Thread 2: JSON-RPC 2.0 client running on its own effio scheduler.
  std::atomic<std::uint64_t> completed{0};
  std::atomic<std::uint64_t> failures{0};
  const auto start_time = std::chrono::steady_clock::now();

  std::thread client_thread([port, &options, &completed, &failures]() {
    auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&]() -> int {
      const std::uint32_t fibers = static_cast<std::uint32_t>(
          std::min<std::uint64_t>(options.requests, static_cast<std::uint64_t>(options.concurrency)));
      const std::uint64_t base_quota = options.requests / fibers;
      const std::uint64_t remainder = options.requests % fibers;

      auto ran = dojio::effio::Switch::run([&](dojio::effio::Switch& sw) -> dojio::Result<void> {
        for (std::uint32_t f = 0; f < fibers; f += 1) {
          const std::uint64_t count = base_quota + (f < remainder ? 1ULL : 0ULL);
          sw.fork([port, f, count, &completed, &failures]() {
            rpc::ClientOptions copts;
            copts.http.compression = false;
            auto client = rpc::Client::create(make_rpc_url(port), std::move(copts));
            if (!client.has_value()) {
              failures.fetch_add(count, std::memory_order_relaxed);
              return;
            }
            const std::string params = fmt::format("{{\"name\":\"fiber-{}\"}}", f);
            const std::string expected = fmt::format("{{\"greeting\":\"hello, fiber-{}!\"}}", f);
            for (std::uint64_t i = 0; i < count; i += 1) {
              auto reply = client->call("hello", params);
              if (!reply.has_value() || !reply->ok() || reply->result.value() != expected) {
                failures.fetch_add(1, std::memory_order_relaxed);
              } else {
                completed.fetch_add(1, std::memory_order_relaxed);
              }
            }
          });
        }
        return {};
      });
      static_cast<void>(ran);
      return 0;
    });
    static_cast<void>(run);
  });

  client_thread.join();
  const auto end_time = std::chrono::steady_clock::now();

  server.stop();

  const double elapsed_s = std::chrono::duration<double>(end_time - start_time).count();
  const std::uint64_t done = completed.load();
  const std::uint64_t failed = failures.load();
  const double rps = elapsed_s > 0.0 ? static_cast<double>(done) / elapsed_s : 0.0;

  fmt::print("kiwaii JSON-RPC 2.0 hello demo (2 threads, {} client fibers):\n"
             "  completed: {} / {} requests (server handled: {}, failures: {})\n"
             "  wall time: {:.3f} s, throughput: {:.0f} req/s\n",
             options.concurrency, done, options.requests, server_handled.load(), failed, elapsed_s, rps);

  return (done == options.requests && failed == 0) ? 0 : 1;
}
