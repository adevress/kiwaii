// kiwaii ping/pong throughput demo.
//
// A single process runs an HTTP/1.1 server and an HTTP/1.1 client on two
// separate threads (each with its own dojio::RingEngine) and measures the
// request/response throughput of a trivial exchange:
//
//   client: GET /ping  ->  server: 200 "pong"
//   client: GET /quit  ->  server: 200 "bye" and stops the accept loop
//
// Both sides use the kiwaii operation API: the server is created with
// prepare_listen()/prepare_accept()/prepare_reply() and the client with
// prepare_http_request(), each driven by submit(engine,
// operation, callback). Everything is asynchronous and single threaded per
// side: no blocking I/O, no per-request syscall beyond the batched io_uring
// submissions.
//
// Every dojio callback captures only values (a dojio::SharedValue session
// handle or a plain scalar): no reference capture, no `this`, no raw pointer to
// a stack object (dojio rule #1). The per-thread memory pools live inside the
// SharedValue session state, so the callbacks never hold a pointer to a stack
// resource either.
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

/// Cross-thread handoff (dojio rule #3: never touch another thread's engine).
/// These have static storage duration, so the dojio callbacks reference them
/// without capturing anything.
std::atomic<std::uint16_t> g_server_port{0};
std::atomic<bool> g_server_ready{false};
std::atomic<bool> g_client_ok{false};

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
    } else if ((arg == "--requests" || arg == "--pipeline" || arg == "--batch" || arg == "--entries") && i + 1 < argc) {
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

/// Server-thread session: the registered-buffer pool and the fixed Date
/// header. Held in a SharedValue so the request handler captures it by value
/// and the pool outlives every callback that allocates from it. The server
/// handle is deliberately *not* stored here: the server core owns the handler,
/// so a handler that also owned the server would form a reference cycle.
struct ServerSession {
  using Ptr = dojio::SharedValue<ServerSession>;

  std::pmr::unsynchronized_pool_resource pool;
  std::string date;

  [[nodiscard]] std::pmr::memory_resource* resource() noexcept { return &pool; }
};

/// Server-thread handle holder: the live HttpServer, kept alive by the server
/// thread (and by the listen callback until the server exists) without being
/// reachable from the request handler.
struct ServerHolder {
  using Ptr = dojio::SharedValue<ServerHolder>;

  std::optional<http::HttpServer> server;
};

/// Server-thread entry point: one engine, one listener, a registered-buffer pool.
void run_server(const Options& options) {
  auto engine = dojio::RingEngine::create(engine_options(options));
  if (!engine.has_value()) {
    fmt::print(stderr, "server: {}\n", engine.error().message);
    g_server_ready.store(true);
    return;
  }

  auto session = ServerSession::Ptr::make_with_allocator(std::pmr::new_delete_resource());
  auto holder = ServerHolder::Ptr::make_with_allocator(std::pmr::new_delete_resource());
  session->date = http::http_date_now();

  http::ServerOptions server_options;
  server_options.keep_alive_timeout = std::chrono::milliseconds{0}; // no idle timer on the hot path
  server_options.set_compression(false);                            // no Accept-Encoding work
  server_options.max_connections = 8;                               // one client, a few spare chunks
  server_options.read_buffer_size = 8 * 1024;                       // registered chunk size
  server_options.server_name = "kiwaii-demo";
  server_options.resource = session->resource();

  submit(**engine, http::prepare_listen(dojio::Ipv4Endpoint::loopback(0), std::move(server_options)),
         [session, holder](dojio::RingEngine& ring, dojio::Result<http::HttpServer> result) {
           if (!result.has_value()) {
             g_server_ready.store(true);
             return;
           }
           holder->server.emplace(std::move(*result));
           g_server_port.store(holder->server->port());
           g_server_ready.store(true);
           submit(ring, *holder->server,
                  http::prepare_accept(
                      [session](dojio::RingEngine& inner, http::ResponseSlot slot, const http::Request& request) {
                        http::Response response{session->resource()};
                        if (request.path() == "/quit") {
                          response = http::Response::make(http::Status::Ok, "bye", "text/plain; charset=utf-8",
                                                          session->resource());
                          inner.request_stop();
                        } else {
                          response = http::Response::make(http::Status::Ok, "pong", "text/plain; charset=utf-8",
                                                          session->resource());
                          response.headers.set("date", session->date);
                        }
                        submit(inner, slot, http::prepare_reply(std::move(response), session->resource()),
                               ignore_result);
                      },
                      session->resource()),
                  ignore_result);
         });

  (**engine).process(dojio::RingEngine::ProcessMode::Forever);
}

/// Client-thread session: the request pool, the connection and the driver
/// counters. Held in a SharedValue so every request callback captures it by
/// value (dojio rule #1) and the pool outlives every callback that allocates
/// from it.
struct ClientSession {
  using Ptr = dojio::SharedValue<ClientSession>;

  enum class Phase : std::uint8_t { Running, Quitting, Done };

  std::pmr::unsynchronized_pool_resource pool;
  http::HttpSessionCache cache;
  http::Url ping;
  http::Url quit;
  std::uint64_t target = 0;
  std::uint64_t pipeline = 0;
  std::uint64_t batch = 0;
  std::uint64_t batch_left = 0;
  std::uint64_t sent = 0;
  std::uint64_t received = 0;
  Phase phase = Phase::Running;
  std::chrono::steady_clock::time_point start;
  std::chrono::steady_clock::time_point end;

  [[nodiscard]] std::pmr::memory_resource* resource() noexcept { return &pool; }

  [[nodiscard]] http::RequestOptions request_options() {
    http::RequestOptions options;
    options.timeout = std::chrono::milliseconds{0}; // no per-request timer
    options.set_compression(false);
    options.user_agent = "kiwaii-demo";
    options.resource = resource();
    return options;
  }

  [[nodiscard]] http::PreparedHttpRequest make_request(const http::Url& url) {
    return http::prepare_http_request(http::Method::Get, url, request_options());
  }

  /// Sends one last /quit request, then stops the engine on its response.
  void finish(const Ptr& self, dojio::RingEngine& ring) {
    self->phase = Phase::Quitting;
    self->end = std::chrono::steady_clock::now();
    http::submit(ring, self->make_request(self->quit), self->cache,
                 [self](dojio::RingEngine& inner, dojio::Result<http::HttpResponse>, http::HttpSessionCache) {
                   self->phase = Phase::Done;
                   inner.request_stop();
                 });
  }

  /// Pipelined mode: keeps `pipeline` requests in flight until `target`
  /// responses have been received.
  void fill(const Ptr& self, dojio::RingEngine& ring) {
    while (self->phase == Phase::Running && self->sent < self->target && self->sent - self->received < self->pipeline) {
      self->sent += 1;
      http::submit(ring, self->make_request(self->ping), self->cache,
                   [self](dojio::RingEngine& inner, dojio::Result<http::HttpResponse> response, http::HttpSessionCache) {
                     if (self->phase == Phase::Done) {
                       return;
                     }
                     self->received += 1;
                     if (!response.has_value()) {
                       self->phase = Phase::Done;
                       inner.request_stop();
                       return;
                     }
                     if (self->received >= self->target) {
                       self->finish(self, inner);
                       return;
                     }
                     self->fill(self, inner);
                   });
    }
  }

  /// Batch mode: submits up to `batch` requests in one go, then waits for every
  /// one of them before arming the next batch.
  void send_batch(const Ptr& self, dojio::RingEngine& ring) {
    if (self->phase != Phase::Running) {
      return;
    }
    const std::uint64_t count = std::min(self->batch, self->target - self->sent);
    if (count == 0) {
      return;
    }
    self->batch_left = count;
    for (std::uint64_t i = 0; i < count; i += 1) {
      self->sent += 1;
      http::submit(ring, self->make_request(self->ping), self->cache,
                   [self](dojio::RingEngine& inner, dojio::Result<http::HttpResponse> response, http::HttpSessionCache) {
                     if (self->phase == Phase::Done) {
                       return;
                     }
                     self->received += 1;
                     if (!response.has_value()) {
                       self->phase = Phase::Done;
                       inner.request_stop();
                       return;
                     }
                     if (self->received >= self->target) {
                       self->finish(self, inner);
                       return;
                     }
                     self->batch_left -= 1;
                     if (self->batch_left == 0) {
                       self->send_batch(self, inner);
                     }
                   });
    }
  }
};

/// Client-thread entry point: one engine, one pipelined connection.
void run_client(const Options& options) {
  while (!g_server_ready.load()) {
    std::this_thread::yield();
  }
  const std::uint16_t port = g_server_port.load();
  if (port == 0) {
    return; // the server failed to start
  }

  auto engine = dojio::RingEngine::create(engine_options(options));
  if (!engine.has_value()) {
    fmt::print(stderr, "client: {}\n", engine.error().message);
    return;
  }

  auto session = ClientSession::Ptr::make_with_allocator(std::pmr::new_delete_resource());
  session->ping = ping_url(port);
  session->quit = session->ping;
  session->quit.target = "/quit";
  session->target = options.requests;
  session->pipeline = options.pipeline;
  session->batch = options.batch;

  session->cache = http::HttpSessionCache::make(
      http::SessionCacheOptions{.max_sessions = 1,
                                .idle_timeout = std::chrono::milliseconds{0},
                                .resource = session->resource()});
  session->start = std::chrono::steady_clock::now();
  if (session->batch > 0) {
    session->send_batch(session, **engine);
  } else {
    session->fill(session, **engine);
  }
  (**engine).process(dojio::RingEngine::ProcessMode::Forever);
  session->cache.close_all();
  (**engine).process(dojio::RingEngine::ProcessMode::Batch);

  if (session->received != options.requests) {
    fmt::print(stderr, "client: only {} of {} responses received\n", session->received, options.requests);
    return;
  }
  g_client_ok.store(true);
  const double seconds = std::chrono::duration<double>(session->end - session->start).count();
  if (seconds <= 0.0) {
    return;
  }
  const double requests_per_second = static_cast<double>(session->received) / seconds;
  constexpr double pong_bytes = 4.0; // "pong"
  if (options.batch > 0) {
    fmt::print("kiwaii HTTP ping/pong (1 client thread, batch {}{})\n", options.batch,
               options.sqpoll ? ", sqpoll" : "");
  } else {
    fmt::print("kiwaii HTTP ping/pong (1 client thread, pipeline {}{})\n", options.pipeline,
               options.sqpoll ? ", sqpoll" : "");
  }
  fmt::print("  server: 1 thread, registered-buffer pool, keep-alive, 1 connection\n");
  fmt::print("  requests: {} in {:.3f} s\n", session->received, seconds);
  fmt::print("  throughput: {:.0f} requests/s ({:.1f} MiB/s of \"pong\")\n", requests_per_second,
             requests_per_second * pong_bytes / (1024.0 * 1024.0));
}

} // namespace

int main(int argc, char** argv) {
  Options options;
  if (!parse_options(argc, argv, options)) {
    return 2;
  }

  std::thread server_thread([options] { run_server(options); });
  std::thread client_thread([options] { run_client(options); });

  client_thread.join();
  server_thread.join();
  return g_client_ok.load() ? 0 : 1;
}
