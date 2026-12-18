// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Shared helpers for the kiwaii demo programs: process stop flag / signal
/// handling, serving an HttpServer until a stop flag is raised, and running a
/// loopback HttpServer in a background thread for self-tests.

#include <signal.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <thread>
#include <utility>

#include <dojio/dojio.hpp>

#include <kiwaii/http/server.hpp>

namespace kiwaii::demo {

/// Process-wide stop flag used by the interactive demos.
[[nodiscard]] inline std::atomic<bool>& stop_flag() {
  static std::atomic<bool> flag{false};
  return flag;
}

/// True once SIGINT/SIGTERM (or another caller) requested a stop.
[[nodiscard]] inline bool stop_requested() noexcept { return stop_flag().load(std::memory_order_relaxed); }

/// Async-signal-safe handler that raises the process-wide stop flag.
inline void handle_stop_signal(int) noexcept { stop_flag().store(true, std::memory_order_relaxed); }

/// Installs SIGINT and SIGTERM handlers that request a graceful stop.
inline void install_stop_handlers() {
  struct sigaction action{};
  action.sa_handler = handle_stop_signal;
  ::sigaction(SIGINT, &action, nullptr);  // C API boundary
  ::sigaction(SIGTERM, &action, nullptr); // C API boundary
}

/// Serves handler on server until stop becomes true, then stops the server and
/// cancels the watcher fiber. Runs on the current effio scheduler fiber.
template <class Server, class Handler>
[[nodiscard]] dojio::Result<void>
serve_until_stopped(Server& server, Handler&& handler, const std::atomic<bool>& stop,
                    std::chrono::milliseconds poll_interval = std::chrono::milliseconds{50}) {
  auto* server_ptr = &server;
  const std::atomic<bool>* stop_ptr = &stop;
  return dojio::effio::Switch::run([&](dojio::effio::Switch& sw) -> dojio::Result<void> {
    sw.fork([server_ptr, stop_ptr, poll_interval]() {
      while (!stop_ptr->load(std::memory_order_relaxed) && !dojio::effio::check_cancelled()) {
        static_cast<void>(dojio::effio::sleep(poll_interval));
      }
      server_ptr->stop();
    });
    auto result = server_ptr->serve(std::forward<Handler>(handler));
    sw.cancel();
    return result;
  });
}

/// Serves handler until the process-wide stop flag is raised.
template <class Server, class Handler>
[[nodiscard]] dojio::Result<void>
serve_until_stopped(Server& server, Handler&& handler,
                    std::chrono::milliseconds poll_interval = std::chrono::milliseconds{50}) {
  return serve_until_stopped(server, std::forward<Handler>(handler), stop_flag(), poll_interval);
}

/// Owns an HttpServer running on an ephemeral loopback port in a dedicated
/// thread and effio scheduler. setup_and_serve(server, stop) is invoked once
/// the port is bound and must serve the server (normally through
/// serve_until_stopped(server, ..., stop)). stop() raises stop and joins.
class BackgroundServer {
public:
  BackgroundServer() = default;
  ~BackgroundServer() { stop(); }
  BackgroundServer(const BackgroundServer&) = delete;
  BackgroundServer& operator=(const BackgroundServer&) = delete;

  template <class SetupAndServe>
  [[nodiscard]] bool start(SetupAndServe setup_and_serve, http::ServerOptions options = {},
                           std::uint32_t scheduler_entries = 512) {
    stop_requested_.store(false, std::memory_order_relaxed);
    auto promise = dojio::SharedValue<std::promise<std::uint16_t>>::make();
    auto port_future = promise->get_future();
    auto* stop_ptr = &stop_requested_;
    thread_ = std::thread([setup = std::move(setup_and_serve), options = std::move(options), scheduler_entries,
                           promise = std::move(promise), stop_ptr]() mutable {
      auto run = dojio::effio::run(
          dojio::effio::SchedulerOptions{.ring = {.entries = scheduler_entries}}, [&]() -> std::uint16_t {
            auto server = http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(0), std::move(options));
            if (!server.has_value()) {
              promise->set_value(0);
              return 0;
            }
            const std::uint16_t bound_port = server->port();
            promise->set_value(bound_port);
            setup(*server, *stop_ptr);
            return bound_port;
          });
      static_cast<void>(run);
    });
    port_ = port_future.get();
    return port_ != 0;
  }

  /// Requests the background server to stop and waits for its thread.
  void stop() {
    stop_requested_.store(true, std::memory_order_relaxed);
    if (thread_.joinable()) {
      thread_.join();
    }
    port_ = 0;
  }

  /// Bound loopback port, or 0 when not running / failed to bind.
  [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

private:
  std::thread thread_;
  std::atomic<bool> stop_requested_{false};
  std::uint16_t port_ = 0;
};

} // namespace kiwaii::demo
