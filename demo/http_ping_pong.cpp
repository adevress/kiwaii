// kiwaii ping/pong throughput demo.
//
// A single process runs an HTTP/1.1 server and an HTTP/1.1 client on two
// separate threads (each with its own dojio::RingEngine) and measures the
// request/response throughput of a trivial exchange:
//
//   client: GET /ping  ->  server: 200 "pong"
//
// Both sides use the kiwaii operation API: the server is created with
// prepare_listen()/prepare_accept()/prepare_reply() and the client with
// prepare_tcp_stream()/prepare_request(), each driven by submit(engine,
// operation, callback). Everything is asynchronous and single threaded per
// side: no blocking I/O, no per-request syscall beyond the batched io_uring
// submissions.
//
// Two client driver modes share one keep-alive connection (HTTP/1.1
// pipelining):
//  - --pipeline D keeps D requests in flight at all times (a sliding window);
//  - --batch B sends B requests in one go, waits for the whole batch to come
//    back, then sends the next batch (a strict barrier between batches).
//
// Usage: demo_http_ping_pong [--requests N] [--pipeline D] [--batch B] [--entries E] [--sqpoll]

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <memory_resource>
#include <optional>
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
  // when non-zero, the client runs in batch mode instead of pipelined mode:
  // it sends `batch` requests in one go and waits for all of them before
  // sending the next batch.
  std::uint64_t batch = 0;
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
  fmt::print("usage: demo_http_ping_pong [--requests N] [--pipeline D] [--batch B] [--entries E] [--sqpoll]\n"
             "  --requests N   number of ping requests to send (default 1000000)\n"
             "  --pipeline D   requests kept in flight, sliding window (default 256)\n"
             "  --batch B      send B requests in one go, then wait for the batch (overrides --pipeline)\n"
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
    } else if ((arg == "--requests" || arg == "--pipeline" || arg == "--batch" || arg == "--entries") &&
               i + 1 < argc) {
      i += 1;
      const auto value = std::strtoull(argv[i], nullptr, 10); // C API boundary
      if (arg == "--requests") {
        options.requests = value;
      } else if (arg == "--pipeline") {
        options.pipeline = value;
      } else if (arg == "--batch") {
        options.batch = value;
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

/// No-op completion for fire-and-forget replies.
void ignore_result(dojio::RingEngine&, dojio::Result<void>) {}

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

  // ---- server thread: one engine, one listener, a registered-buffer pool ----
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
    std::optional<http::HttpServer> server_holder;

    submit(**engine, http::prepare_listen(dojio::Ipv4Endpoint::loopback(0), server_options),
           [&](dojio::RingEngine& ring, dojio::Result<http::HttpServer> result) {
             if (!result.has_value()) {
               server_ready.store(true);
               return;
             }
             server_holder.emplace(std::move(*result));
             server_port.store(server_holder->port());
             server_ready.store(true);
             submit(ring, *server_holder,
                    http::prepare_accept(
                        [date, pool_ptr = &pool, holder = &server_holder](
                            dojio::RingEngine& inner, http::ResponseSlot slot, const http::Request& request) {
                          http::Response response{pool_ptr};
                          if (request.path() == "/quit") {
                            response =
                                http::Response::make(http::Status::Ok, "bye", "text/plain; charset=utf-8", pool_ptr);
                            if (holder->has_value()) {
                              (*holder)->stop();
                            }
                          } else {
                            response =
                                http::Response::make(http::Status::Ok, "pong", "text/plain; charset=utf-8", pool_ptr);
                            response.headers.set("date", date);
                          }
                          submit(inner, slot, http::prepare_reply(std::move(response), pool_ptr), ignore_result);
                        },
                        &pool),
                    ignore_result);
           });

    // watchdog: lets the main thread ask the server to stop from another thread
    struct Watchdog {
      using Ptr = dojio::SharedValue<Watchdog>;
      dojio::RingEngine* engine = nullptr;
      std::optional<http::HttpServer>* holder = nullptr;
      std::atomic<bool>* stop = nullptr;

      static void arm(const Ptr& self) {
        self->engine->submit(dojio::Timer{std::chrono::milliseconds{50}},
                             [self](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) {
                               if (self->stop->load()) {
                                 if (self->holder->has_value()) {
                                   (*self->holder)->stop();
                                 }
                                 return;
                               }
                               arm(self);
                             });
      }
    };
    dojio::SharedValue<Watchdog> watchdog =
        dojio::SharedValue<Watchdog>::make_with_allocator(std::pmr::new_delete_resource());
    watchdog->engine = &**engine;
    watchdog->holder = &server_holder;
    watchdog->stop = &stop_server;
    Watchdog::arm(watchdog);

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

    // Client-side driver: keep `pipeline` requests in flight until `target`
    // responses have been received, then stop the engine.
    struct State {
      using Ptr = dojio::SharedValue<State>;
      dojio::RingEngine* engine = nullptr;
      std::optional<http::ClientConnection> connection;
      std::pmr::memory_resource* resource = nullptr;
      http::Url ping;
      std::uint64_t target = 0;
      std::uint64_t pipeline = 0;
      std::uint64_t batch = 0;
      std::uint64_t batch_left = 0;
      std::uint64_t sent = 0;
      std::uint64_t received = 0;
      bool done = false;
      std::chrono::steady_clock::time_point start;
      std::chrono::steady_clock::time_point end;

      void fill(const Ptr& self) {
        while (!self->done && self->sent < self->target && self->sent - self->received < self->pipeline) {
          self->sent += 1;
          submit(*self->engine, *self->connection,
                 http::prepare_request(http::make_request(http::Method::Get, self->ping, {},
                                                          "text/plain; charset=utf-8", self->resource)),
                 [self](dojio::RingEngine&, dojio::Result<http::Response> response) {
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

      // Batch mode: submit up to `batch` requests in one go, then wait for
      // every one of them before arming the next batch.
      void send_batch(const Ptr& self) {
        if (self->done) {
          return;
        }
        const std::uint64_t count = std::min(self->batch, self->target - self->sent);
        if (count == 0) {
          return;
        }
        self->batch_left = count;
        for (std::uint64_t i = 0; i < count; i += 1) {
          self->sent += 1;
          submit(*self->engine, *self->connection,
                 http::prepare_request(http::make_request(http::Method::Get, self->ping, {},
                                                          "text/plain; charset=utf-8", self->resource)),
                 [self](dojio::RingEngine&, dojio::Result<http::Response> response) {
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
                   self->batch_left -= 1;
                   if (self->batch_left == 0) {
                     self->send_batch(self);
                   }
                 });
        }
      }
    };

    dojio::SharedValue<State> state = dojio::SharedValue<State>::make_with_allocator(std::pmr::new_delete_resource());
    state->engine = &**engine;
    state->resource = &pool;
    state->ping = ping_url(port);
    state->target = options.requests;
    state->pipeline = options.pipeline;
    state->batch = options.batch;

    submit(**engine, http::prepare_tcp_stream(dojio::Ipv4Endpoint::loopback(port), client_options),
           [state](dojio::RingEngine&, dojio::Result<http::ClientConnection> connected) {
             if (!connected.has_value()) {
               fmt::print(stderr, "client: connect failed\n");
               state->engine->request_stop();
               return;
             }
             state->connection.emplace(std::move(*connected));
             state->start = std::chrono::steady_clock::now();
             if (state->batch > 0) {
               state->send_batch(state);
             } else {
               state->fill(state);
             }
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
    if (options.batch > 0) {
      fmt::print("kiwaii HTTP ping/pong (1 client thread, batch {}{})\n", options.batch,
                 options.sqpoll ? ", sqpoll" : "");
    } else {
      fmt::print("kiwaii HTTP ping/pong (1 client thread, pipeline {}{})\n", options.pipeline,
                 options.sqpoll ? ", sqpoll" : "");
    }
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
