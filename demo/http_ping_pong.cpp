// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// kiwaii direct-style HTTP ping/pong throughput demo.
//
// A single-threaded direct-style HTTP/1.1 server runs on one core and one or
// more client threads drive pipelined GET /ping requests over dedicated
// keep-alive connections. Every request is a valid HTTP/1.1 exchange: the
// client serializes and parses the protocol, the server parses requests and
// returns 200 "pong" responses. Both sides are written as plain sequential code
// inside dojio::effio fibers (no callbacks) and suspend directly on socket I/O.
//
// The demo reports both wall-clock throughput and throughput attributable to
// one server CPU second (the target is >= 2,000,000 HTTP ping/pong requests per
// second on a single server core).
//
// Usage: demo_http_ping_pong [options]

#include <time.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory_resource>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

namespace http = kiwaii::http;

namespace {

struct Options {
  std::uint64_t requests = 4'000'000;
  std::uint64_t pipeline = 512;
  std::uint32_t clients = 8;
  std::uint32_t entries = 4096;
  bool sqpoll = false;
};

void print_usage() {
  fmt::print("usage: demo_http_ping_pong [--requests N] [--pipeline P] [--clients C] [--entries E] [--sqpoll]\n"
             "  --requests N   total ping requests to send (default 4000000)\n"
             "  --pipeline P   requests kept in flight per batch (default 512)\n"
             "  --clients C    client threads / connections (default 8)\n"
             "  --entries E    io_uring ring entries (default 4096)\n"
             "  --sqpoll       enable io_uring SQPOLL on both engines\n");
}

bool parse_options(int argc, char** argv, Options& options) {
  for (int i = 1; i < argc; i += 1) {
    const std::string_view arg = argv[i];
    if (arg == "--sqpoll") {
      options.sqpoll = true;
    } else if (arg == "--help" || arg == "-h") {
      print_usage();
      std::exit(0);
    } else if ((arg == "--requests" || arg == "--pipeline" || arg == "--batch" || arg == "--clients" ||
                arg == "--entries") &&
               i + 1 < argc) {
      i += 1;
      const auto value = std::strtoull(argv[i], nullptr, 10); // C API boundary
      if (arg == "--requests") {
        options.requests = value;
      } else if (arg == "--pipeline" || arg == "--batch") {
        options.pipeline = value;
      } else if (arg == "--clients") {
        options.clients = static_cast<std::uint32_t>(value);
      } else {
        options.entries = static_cast<std::uint32_t>(value);
      }
    } else {
      fmt::print(stderr, "unknown argument: {}\n", arg);
      print_usage();
      return false;
    }
  }
  return options.requests > 0 && options.pipeline > 0 && options.clients > 0 && options.entries > 0;
}

double thread_cpu_seconds() {
  struct timespec ts{};
  ::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts); // C API boundary
  return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

std::atomic<std::uint16_t> g_server_port{0};
std::atomic<bool> g_server_ready{false};
std::atomic<bool> g_failed{false};
std::atomic<double> g_server_cpu{0.0};

http::Url ping_url(std::uint16_t port, std::string_view target) {
  http::Url url;
  url.scheme = "http";
  url.host = "127.0.0.1";
  url.port = port;
  url.target.assign(target.data(), target.size());
  return url;
}

void run_server(const Options& options) {
  const dojio::effio::SchedulerOptions scheduler{.ring = {.entries = options.entries, .sqpoll = options.sqpoll}};
  auto run = dojio::effio::run(scheduler, [&] {
    http::ServerOptions server_options;
    server_options.keep_alive_timeout = std::chrono::milliseconds{0};
    server_options.header_read_timeout = std::chrono::milliseconds{0};
    server_options.body_read_timeout = std::chrono::milliseconds{0};
    server_options.write_timeout = std::chrono::milliseconds{0};
    server_options.set_compression(false);
    server_options.set_auto_date(false);
    server_options.max_connections = options.clients + 4U;
    server_options.read_buffer_size = 64 * 1024;
    server_options.max_output_buffer_size = 8 * 1024 * 1024;
    server_options.server_name = "";
    auto server = http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(0), std::move(server_options));
    if (!server.has_value()) {
      g_failed.store(true);
      g_server_ready.store(true);
      return;
    }
    g_server_port.store(server->port());
    g_server_ready.store(true);
    auto* server_ptr = &*server;
    const double cpu_start = thread_cpu_seconds();
    auto served = server->serve([server_ptr](const http::Request& request) -> http::ServerResponseBuilder {
      if (request.path() == "/quit") {
        server_ptr->stop();
        http::ServerResponseBuilder response;
        response.status = http::Status::Ok;
        response.headers.set(http::header_names::content_type, "text/plain; charset=utf-8");
        response.body = "bye";
        return response;
      }
      http::ServerResponseBuilder response;
      response.status = http::Status::Ok;
      response.body = "pong";
      return response;
    });
    g_server_cpu.store(thread_cpu_seconds() - cpu_start);
    if (!served.has_value()) {
      g_failed.store(true);
    }
  });
  if (!run.has_value()) {
    g_failed.store(true);
    g_server_ready.store(true);
  }
}

void run_client(const Options& options, std::uint16_t port, std::uint64_t request_count,
                std::atomic<std::uint64_t>& completed, std::atomic<double>& max_elapsed) {
  const dojio::effio::SchedulerOptions scheduler{.ring = {.entries = options.entries, .sqpoll = options.sqpoll}};
  std::array<std::byte, 512 * 1024> client_arena_storage{};
  std::pmr::monotonic_buffer_resource client_arena{client_arena_storage.data(), client_arena_storage.size(),
                                                   std::pmr::get_default_resource()};
  const auto start = std::chrono::steady_clock::now();
  auto run = dojio::effio::run(scheduler, [&]() -> bool {
    http::ClientOptions client_options;
    client_options.resource = &client_arena;
    client_options.request_timeout = std::chrono::milliseconds{0};
    client_options.connect_timeout = std::chrono::milliseconds{0};
    client_options.total_request_timeout = std::chrono::milliseconds{0};
    client_options.compression = false;
    client_options.user_agent = "kiwaii-demo";
    client_options.max_idle_connections = 1;
    auto client = http::Client::create(client_options);
    if (!client.has_value()) {
      return false;
    }
    auto connection = client->open(ping_url(port, "/"));
    if (!connection.has_value()) {
      return false;
    }
    std::vector<http::ClientRequestBuilder> batch;
    batch.reserve(static_cast<std::size_t>(options.pipeline));
    for (std::uint64_t i = 0; i < options.pipeline; i += 1) {
      http::ClientRequestBuilder request;
      request.method = http::Method::Get;
      request.url.target = "/ping";
      batch.push_back(std::move(request));
    }
    std::uint64_t remaining = request_count;
    std::uint64_t local_completed = 0;
    while (remaining > 0) {
      {
        auto responses = connection->pipeline(batch);
        if (!responses.has_value()) {
          return false;
        }
        for (const auto& response : *responses) {
          if (http::value(response.status) != 200 || response.body != "pong") {
            return false;
          }
          local_completed += 1;
        }
      }
      client_arena.release();
      remaining -= options.pipeline;
    }
    completed.fetch_add(local_completed);
    auto closed = connection->close();
    return closed.has_value();
  });
  const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
  double current = max_elapsed.load();
  while (elapsed > current && !max_elapsed.compare_exchange_weak(current, elapsed)) {
  }
  if (!run.has_value() || !*run) {
    g_failed.store(true);
  }
}

} // namespace

int main(int argc, char** argv) {
  Options options;
  if (!parse_options(argc, argv, options)) {
    return 2;
  }

  std::thread server_thread([&options] { run_server(options); });
  while (!g_server_ready.load()) {
    std::this_thread::yield();
  }
  const std::uint16_t port = g_server_port.load();
  if (port == 0) {
    fmt::print(stderr, "server failed to start\n");
    server_thread.join();
    return 1;
  }

  // Split the requested count across clients, rounding each share up to a full
  // pipeline batch so every connection always sends full batches.
  const std::uint64_t per_client_base = options.requests / options.clients;
  const std::uint64_t remainder = options.requests % options.clients;
  std::vector<std::uint64_t> client_counts(options.clients, 0);
  std::uint64_t total_requests = 0;
  for (std::uint32_t i = 0; i < options.clients; i += 1) {
    std::uint64_t count = per_client_base + (i < remainder ? 1U : 0U);
    if (count == 0) {
      count = options.pipeline;
    }
    count = ((count + options.pipeline - 1) / options.pipeline) * options.pipeline;
    client_counts[i] = count;
    total_requests += count;
  }

  std::atomic<std::uint64_t> completed{0};
  std::atomic<double> max_elapsed{0.0};
  std::vector<std::thread> clients;
  clients.reserve(options.clients);
  for (std::uint32_t i = 0; i < options.clients; i += 1) {
    clients.emplace_back([&, i] { run_client(options, port, client_counts[i], completed, max_elapsed); });
  }
  for (auto& client_thread : clients) {
    client_thread.join();
  }

  // Ask the server to stop through the same direct-style client API.
  auto stop_run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 64}}, [&]() -> bool {
    http::ClientOptions client_options;
    client_options.compression = false;
    auto client = http::Client::create(client_options);
    if (!client.has_value()) {
      return false;
    }
    auto response = client->get(ping_url(port, "/quit"));
    return response.has_value();
  });
  (void)stop_run;
  server_thread.join();

  const double cpu = g_server_cpu.load();
  const double wall = max_elapsed.load();
  const bool ok = !g_failed.load() && completed.load() == total_requests && total_requests > 0;
  const double wall_rps = wall > 0.0 ? static_cast<double>(completed.load()) / wall : 0.0;
  const double cpu_rps = cpu > 0.0 ? static_cast<double>(completed.load()) / cpu : 0.0;
  fmt::print("kiwaii HTTP ping/pong: {} server thread + {} client thread(s), pipeline {} (entries {}{})\n", 1,
             options.clients, options.pipeline, options.entries, options.sqpoll ? ", sqpoll" : "");
  fmt::print("  completed: {} / {} requests\n", completed.load(), total_requests);
  fmt::print("  wall time: {:.3f} s, throughput: {:.0f} requests/s\n", wall, wall_rps);
  fmt::print("  server CPU: {:.3f} s, server throughput per CPU second: {:.0f} requests/s\n", cpu, cpu_rps);
  if (!ok) {
    fmt::print(stderr, "ping/pong demo failed\n");
    return 1;
  }
  return 0;
}
