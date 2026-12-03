// kiwaii ping/pong throughput demo.
//
// A single process runs an HTTP/1.1 server and an HTTP/1.1 client on two
// separate threads (each with its own dojio::RingEngine) and measures the
// request/response throughput of a trivial exchange:
//
//   client: GET /ping  ->  server: 200 "pong"
//
// The client keeps --pipeline requests in flight at all times (HTTP/1.1
// pipelining on a single keep-alive connection) so both engines stay busy and
// the round-trip latency is hidden behind the pipeline depth. Everything is
// asynchronous and single threaded per side: no blocking I/O, no per-request
// syscall beyond the batched io_uring submissions.
//
// Usage: demo_http_ping_pong [--requests N] [--pipeline D] [--entries E] [--sqpoll]

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <memory_resource>
#include <string>
#include <thread>
#include <utility>

#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

namespace http = kiwaii::http;

namespace {

struct Options {
  std::uint64_t requests = 1'000'000;
  std::uint64_t pipeline = 256;
  std::uint32_t entries = 4096;
  bool sqpoll = false;
};

/// The ping URL for a given port (the client rewrites the target to /quit).
http::Url ping_url(std::uint16_t port) {
  http::Url url;
  url.scheme = "http";
  url.host = "127.0.0.1";
  url.port = port;
  url.target = "/ping";
  return url;
}

void print_usage() {
  fmt::print("usage: demo_http_ping_pong [--requests N] [--pipeline D] [--entries E] [--sqpoll]\n"
             "  --requests N   number of ping requests to send (default 1000000)\n"
             "  --pipeline D   requests kept in flight (default 256)\n"
             "  --entries E    io_uring ring entries (default 8192)\n"
             "  --sqpoll       enable io_uring SQPOLL on both engines\n");
}

bool parse_options(int argc, char** argv, Options& options) {
  for (int i = 1; i < argc; i += 1) {
    const std::string arg = argv[i];
    if (arg == "--sqpoll") {
      options.sqpoll = true;
    } else if (arg == "--help" || arg == "-h") {
      print_usage();
      std::exit(0);
    } else if ((arg == "--requests" || arg == "--pipeline" || arg == "--entries") && i + 1 < argc) {
      i += 1;
      const auto value = std::strtoull(argv[i], nullptr, 10); // C API boundary
      if (arg == "--requests") {
        options.requests = value;
      } else if (arg == "--pipeline") {
        options.pipeline = value;
      } else {
        options.entries = static_cast<std::uint32_t>(value);
      }
    } else {
      fmt::print(stderr, "unknown argument: {}\n", arg);
      print_usage();
      return false;
    }
  }
  return options.requests > 0 && options.pipeline > 0 && options.entries > 0;
}

dojio::RingEngineOptions engine_options(const Options& options) {
  dojio::RingEngineOptions engine_options;
  engine_options.entries = options.entries;
  engine_options.sqpoll = options.sqpoll;
  return engine_options;
}

/// Re-arms the watchdog timer until stop is requested, then stops the server.
/// A free function keeps the recursive dojio timer callback a plain lambda.
void arm_watchdog(dojio::RingEngine& engine, http::HttpServer& server, std::atomic<bool>& stop_flag) {
  engine.submit(
      dojio::Timer{std::chrono::milliseconds{50}},
      [server_ptr = &server, stop = &stop_flag](dojio::RingEngine& ring, dojio::Result<dojio::TimeoutResult>) {
        if (stop->load()) {
          server_ptr->stop();
          return;
        }
        arm_watchdog(ring, *server_ptr, *stop);
      });
}

} // namespace

int main(int argc, char** argv) {
  Options options;
  if (!parse_options(argc, argv, options)) {
    return 2;
  }

  // One RingEngine per thread (share-nothing): the two engines never share an
  // engine object and only communicate through these atomics (dojio rule #3).
  std::atomic<std::uint16_t> server_port{0};
  std::atomic<bool> server_ready{false};
  std::atomic<bool> stop_server{false};
  std::atomic<bool> client_ok{false};

  // ---- server thread: one engine, one HttpServer, a registered-buffer pool ----
  std::thread server_thread([&] {
    auto engine = dojio::RingEngine::create(engine_options(options));
    if (!engine.has_value()) {
      fmt::print(stderr, "server: {}\n", engine.error().message);
      server_ready.store(true);
      return;
    }

    // recycle every per-request allocation (request fields, response headers and
    // body) in a pool owned by this thread
    std::pmr::unsynchronized_pool_resource pool;

    http::ServerOptions server_options;
    server_options.keep_alive_timeout = std::chrono::milliseconds{0}; // no idle timer on the hot path
    server_options.compression = false;                               // no Accept-Encoding work
    server_options.max_connections = 8;                               // one client, a few spare chunks
    server_options.read_buffer_size = 8 * 1024;                       // registered chunk size
    server_options.server_name = "kiwaii-demo";
    server_options.resource = &pool;

    // a fixed Date header: the handler sets it, so the server does not format a
    // fresh IMF-fixdate on every response
    const std::string date = http::http_date_now();

    http::HttpServer* server_ptr = nullptr;
    http::HttpServer server{
        **engine, dojio::Ipv4Endpoint::loopback(0),
        [date, pool_ptr = &pool, server_ptr_ptr = &server_ptr](const http::Request& request, http::Response& response) {
          if (request.path() == "/quit") {
            response = http::Response::make(http::Status::Ok, "bye", "text/plain; charset=utf-8", pool_ptr);
            if (*server_ptr_ptr != nullptr) {
              (*server_ptr_ptr)->stop();
            }
            return;
          }
          response = http::Response::make(http::Status::Ok, "pong", "text/plain; charset=utf-8", pool_ptr);
          response.headers.set("date", date);
        },
        server_options};
    if (!server.start()) {
      server_ready.store(true);
      return;
    }
    server_ptr = &server;
    server_port.store(server.port());
    server_ready.store(true);

    // watchdog: lets the main thread ask the server to stop from another thread
    arm_watchdog(**engine, server, stop_server);
    (**engine).process(dojio::RingEngine::ProcessMode::Forever);
  });

  // ---- client thread: one engine, one pipelined connection ----
  std::thread client_thread([&] {
    while (!server_ready.load()) {
      std::this_thread::yield();
    }
    const std::uint16_t port = server_port.load();
    if (port == 0) {
      return; // the server failed to start
    }

    auto engine = dojio::RingEngine::create(engine_options(options));
    if (!engine.has_value()) {
      fmt::print(stderr, "client: {}\n", engine.error().message);
      return;
    }

    // recycle the request fields and the parsed response fields of this thread
    std::pmr::unsynchronized_pool_resource pool;

    http::ClientOptions client_options;
    client_options.timeout = std::chrono::milliseconds{0}; // no per-request timer
    client_options.compression = false;
    client_options.user_agent = "kiwaii-demo";
    client_options.resource = &pool;

    http::HttpClient client{**engine, client_options};

    // Client-side driver: keep `pipeline` requests in flight until `target`
    // responses have been received, then stop the engine.
    struct State {
      using Ptr = dojio::SharedValue<State>;
      dojio::RingEngine* engine = nullptr;
      http::HttpClient* client = nullptr;
      std::pmr::memory_resource* resource = nullptr;
      http::Url ping;
      std::uint64_t target = 0;
      std::uint64_t pipeline = 0;
      std::uint64_t sent = 0;
      std::uint64_t received = 0;
      bool done = false;
      std::chrono::steady_clock::time_point start;
      std::chrono::steady_clock::time_point end;

      void fill(const Ptr& self) {
        while (!self->done && self->sent < self->target && self->sent - self->received < self->pipeline) {
          self->sent += 1;
          self->client->request(
              http::make_request(http::Method::Get, self->ping, {}, "text/plain; charset=utf-8", self->resource),
              [self](dojio::Result<http::Response> response) {
                if (self->done) {
                  return;
                }
                self->received += 1;
                if (!response.has_value()) {
                  self->done = true;
                  self->engine->request_stop();
                  return;
                }
                if (self->received >= self->target) {
                  self->done = true;
                  self->end = std::chrono::steady_clock::now();
                  self->engine->request_stop();
                  return;
                }
                self->fill(self);
              });
        }
      }
    };

    dojio::SharedValue<State> state = dojio::SharedValue<State>::make(std::pmr::new_delete_resource());
    state->engine = &**engine;
    state->client = &client;
    state->resource = &pool;
    state->ping = ping_url(port);
    state->target = options.requests;
    state->pipeline = options.pipeline;

    client.connect(dojio::Ipv4Endpoint::loopback(port), [state](dojio::Result<void> connected) {
      if (!connected.has_value()) {
        fmt::print(stderr, "client: connect failed: {}\n",
                   std::holds_alternative<dojio::IoError>(connected.error())
                       ? std::get<dojio::IoError>(connected.error()).message()
                       : std::string{"cancelled"});
        state->engine->request_stop();
        return;
      }
      state->start = std::chrono::steady_clock::now();
      state->fill(state);
    });
    (**engine).process(dojio::RingEngine::ProcessMode::Forever);

    if (state->received != options.requests) {
      fmt::print(stderr, "client: only {} of {} responses received\n", state->received, options.requests);
      return;
    }
    client_ok.store(true);
    const double seconds = std::chrono::duration<double>(state->end - state->start).count();
    if (seconds <= 0.0) {
      return;
    }
    const double requests_per_second = static_cast<double>(state->received) / seconds;
    constexpr double pong_bytes = 4.0; // "pong"
    fmt::print("kiwaii HTTP ping/pong (1 client thread, pipeline {}{})\n", options.pipeline,
               options.sqpoll ? ", sqpoll" : "");
    fmt::print("  server: 1 thread, registered-buffer pool, keep-alive, 1 connection\n");
    fmt::print("  requests: {} in {:.3f} s\n", state->received, seconds);
    fmt::print("  throughput: {:.0f} requests/s ({:.1f} MiB/s of \"pong\")\n", requests_per_second,
               requests_per_second * pong_bytes / (1024.0 * 1024.0));
  });

  client_thread.join();
  stop_server.store(true);
  server_thread.join();
  return client_ok.load() ? 0 : 1;
}
