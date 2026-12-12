#pragma once

// Shared helpers for the kiwaii integration tests: a blocking raw TCP client
// (to speak raw HTTP/1.1 at the server) and a running HttpServer on a loopback
// ephemeral port in its own thread with its own dojio::RingEngine.

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <future>
#include <memory>
#include <memory_resource>
#include <string>
#include <string_view>
#include <thread>

#include <dojio/dojio.hpp>
#include <kiwaii/kiwaii.hpp>

namespace kiwaii::test {

/// Submits a client connect with a void(Result) test callback (the library API
/// is BoxPtr-based, dojio rule #4: no std::function).
template <class Callback>
dojio::OperationId connect(kiwaii::http::HttpClient& client, dojio::Ipv4Endpoint endpoint, Callback callback) {
  return client.connect(endpoint,
                        kiwaii::detail::make_callback<dojio::Result<void>>(
                            std::pmr::get_default_resource(),
                            [callback = std::move(callback)](dojio::RingEngine&, dojio::Result<void> result) mutable {
                              callback(std::move(result));
                            }));
}

/// Submits a client request with a void(Result) test callback.
template <class Callback>
dojio::OperationId request(kiwaii::http::HttpClient& client, kiwaii::http::Request req, Callback callback) {
  return client.request(
      std::move(req),
      kiwaii::detail::make_callback<dojio::Result<kiwaii::http::Response>>(
          std::pmr::get_default_resource(),
          [callback = std::move(callback)](dojio::RingEngine&, dojio::Result<kiwaii::http::Response> result) mutable {
            callback(std::move(result));
          }));
}

/// Blocking raw TCP connection to 127.0.0.1:port (test-side client).
struct RawConn {
  std::int32_t fd = -1;

  explicit RawConn(std::uint16_t port) {
    fd = static_cast<std::int32_t>(::socket(AF_INET, SOCK_STREAM, 0)); // C API boundary
    if (fd < 0) {
      return;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // C API boundary
    addr.sin_port = htons(port);                   // C API boundary
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), static_cast<socklen_t>(sizeof(addr))) != 0) {
      ::close(fd); // C API boundary
      fd = -1;
      return;
    }
    set_recv_timeout(2000);
  }
  ~RawConn() {
    if (fd >= 0) {
      ::close(fd); // C API boundary
    }
  }
  RawConn(const RawConn&) = delete;
  RawConn& operator=(const RawConn&) = delete;

  [[nodiscard]] bool ok() const { return fd >= 0; }

  /// Overall deadline for a whole read_until_eof()/read_http_response() call.
  static constexpr std::int64_t k_read_deadline_ms = 10'000;

  void set_recv_timeout(std::int64_t ms) {
    timeval tv{};
    tv.tv_sec = static_cast<time_t>(ms / 1000);                                         // C API boundary
    tv.tv_usec = static_cast<suseconds_t>((ms % 1000) * 1000);                          // C API boundary
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, static_cast<socklen_t>(sizeof(tv))); // C API boundary
  }

  bool send_all(std::string_view data) {
    std::uint64_t sent = 0;
    while (sent < static_cast<std::uint64_t>(data.size())) {
      const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL); // C API boundary
      if (n <= 0) {
        return false;
      }
      sent += static_cast<std::uint64_t>(n);
    }
    return true;
  }

  /// Outcome of one recv() attempt.
  enum class RecvOutcome : std::uint8_t { Data, EndOfStream, TimedOut, Failed };

  /// One recv() with the current timeout, retrying on EINTR so a signal never
  /// looks like an end of stream.
  RecvOutcome recv_once(std::string& out) {
    for (;;) {
      std::array<char, 65536> buf{};
      const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0); // C API boundary
      if (n > 0) {
        out.assign(buf.data(), static_cast<std::size_t>(n));
        return RecvOutcome::Data;
      }
      if (n == 0) {
        return RecvOutcome::EndOfStream;
      }
      if (errno == EINTR) {
        continue; // interrupted by a signal: retry instead of reporting EOF
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return RecvOutcome::TimedOut;
      }
      return RecvOutcome::Failed;
    }
  }

  /// Appends the next chunk to out. Returns false on end of stream, on a socket
  /// error or once the overall deadline is reached. A per-recv timeout (which
  /// SO_RCVTIMEO reports as EAGAIN) is retried until then, so a transient stall
  /// on a loaded CI runner does not truncate an otherwise valid response.
  bool read_more(std::string& out, std::chrono::steady_clock::time_point deadline) {
    for (;;) {
      std::string chunk;
      switch (recv_once(chunk)) {
      case RecvOutcome::Data:
        out += chunk;
        return true;
      case RecvOutcome::EndOfStream:
      case RecvOutcome::Failed:
        return false;
      case RecvOutcome::TimedOut:
        if (std::chrono::steady_clock::now() >= deadline) {
          return false;
        }
        break;
      }
    }
  }

  /// Read until the peer closes (bounded by a generous overall deadline).
  std::string read_until_eof() {
    std::string out;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{k_read_deadline_ms};
    for (;;) {
      if (!read_more(out, deadline)) {
        break;
      }
    }
    return out;
  }

  /// Read one full HTTP response (head + body per Content-Length / chunked /
  /// read-until-close), tolerating fragmentation and slow peers.
  std::string read_http_response() {
    std::string out;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{k_read_deadline_ms};
    auto more = [&]() { return read_more(out, deadline); };
    while (out.find("\r\n\r\n") == std::string::npos) {
      if (!more()) {
        return out;
      }
    }
    const auto head_end = out.find("\r\n\r\n");
    const std::string head = out.substr(0, head_end);
    // lowercased head for header search
    std::string lower_head = head;
    for (auto& c : lower_head) {
      if (c >= 'A' && c <= 'Z') {
        c = static_cast<char>(c + ('a' - 'A'));
      }
    }
    const auto cl_pos = lower_head.find("content-length:");
    const bool chunked =
        lower_head.find("transfer-encoding:") != std::string::npos && lower_head.find("chunked") != std::string::npos;
    if (chunked) {
      while (out.find("0\r\n\r\n", head_end) == std::string::npos) {
        if (!more()) {
          return out;
        }
      }
      return out;
    }
    if (cl_pos != std::string::npos) {
      const auto eol = lower_head.find("\r\n", cl_pos);
      const std::uint64_t cl = std::strtoull(lower_head.c_str() + cl_pos + 15, nullptr, 10); // C API boundary
      while (out.size() < head_end + 4 + cl) {
        if (!more()) {
          return out;
        }
      }
      (void)eol;
      return out;
    }
    // no framing: read until close
    return read_until_eof();
  }
};

/// An HttpServer running in its own thread with its own dojio::RingEngine,
/// bound to 127.0.0.1:0. GET /__stop stops it (called from the handler, i.e.
/// on the engine thread). The reactor lives in a dojio::SharedValue captured by
/// value by the request handler (dojio rule #1: no `this`, no reference
/// capture); the server handle lives in a separate SharedValue that the handler
/// never sees, so no reference cycle forms with the server core that owns it.
struct RunningServer {
  struct ReactorSession {
    using Ptr = dojio::SharedValue<ReactorSession>;
    std::unique_ptr<dojio::RingEngine> reactor;
  };

  struct ServerHolder {
    using Ptr = dojio::SharedValue<ServerHolder>;
    std::optional<kiwaii::http::HttpServer> server;
  };

  std::thread thread;
  std::uint16_t port = 0;

  RunningServer() = default;
  ~RunningServer() { stop(); }
  RunningServer(const RunningServer&) = delete;
  RunningServer& operator=(const RunningServer&) = delete;

  template <class Handler> void start(Handler handler, kiwaii::http::ServerOptions options = {}) {
    auto promise = dojio::SharedValue<std::promise<std::uint16_t>>::make();
    auto port_future = promise->get_future();
    thread = std::thread([handler = std::move(handler), options = std::move(options),
                          promise = std::move(promise)]() mutable {
      auto session = ReactorSession::Ptr::make_with_allocator(std::pmr::new_delete_resource());
      auto holder = ServerHolder::Ptr::make_with_allocator(std::pmr::new_delete_resource());
      auto engine = dojio::RingEngine::create(dojio::RingEngineOptions{.entries = 256});
      if (!engine.has_value()) {
        promise->set_value(0);
        return;
      }
      session->reactor = std::move(*engine);
      holder->server.emplace(*session->reactor, dojio::Ipv4Endpoint::loopback(0), std::move(options));
      if (!holder->server->start()) {
        promise->set_value(0);
        return;
      }
      submit(*session->reactor, *holder->server,
             kiwaii::http::prepare_accept([session, h = std::move(handler)](dojio::RingEngine& ring,
                                                                            kiwaii::http::ResponseSlot slot,
                                                                            const kiwaii::http::Request& req) mutable {
               if (req.path() == "/__stop") {
                 submit(ring, slot,
                        kiwaii::http::prepare_reply(kiwaii::http::Response::make(kiwaii::http::Status::Ok, "bye\n")),
                        [](dojio::RingEngine&, dojio::Result<void>) {});
                 session->reactor->request_stop();
                 return;
               }
               kiwaii::http::Response response;
               h(req, response);
               submit(ring, slot, kiwaii::http::prepare_reply(std::move(response)),
                      [](dojio::RingEngine&, dojio::Result<void>) {});
             }),
             [](dojio::RingEngine&, dojio::Result<void>) {});
      promise->set_value(holder->server->port());
      session->reactor->process(dojio::RingEngine::ProcessMode::Forever);
    });
    port = port_future.get();
  }

  void stop() {
    if (!thread.joinable()) {
      return;
    }
    RawConn c{port};
    if (c.ok()) {
      c.send_all("GET /__stop HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    }
    // Keep the client socket alive until the server thread has exited so the stop
    // request is delivered, but do not wait for the response: Core::stop() stops
    // the engine as soon as the handler returns, so the connection may never be
    // closed and waiting for EOF would just burn the recv timeout.
    thread.join();
    port = 0;
  }
};

/// A raw blocking TCP server in its own thread: accepts connections and runs
/// the given handler on each accepted fd (which it closes afterwards).
struct RawServer {
  std::int32_t lfd = -1;
  std::uint16_t port = 0;
  std::thread thread;

  RawServer() = default;

  template <class OnAccept> void start(OnAccept on_accept) {
    lfd = static_cast<std::int32_t>(::socket(AF_INET, SOCK_STREAM, 0)); // C API boundary
    const std::int32_t one = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);                                               // C API boundary
    addr.sin_port = 0;                                                                           // C API boundary
    ::bind(lfd, reinterpret_cast<const sockaddr*>(&addr), static_cast<socklen_t>(sizeof(addr))); // C API boundary
    socklen_t alen = static_cast<socklen_t>(sizeof(addr));
    ::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &alen); // C API boundary
    port = static_cast<std::uint16_t>(ntohs(addr.sin_port));
    ::listen(lfd, 16); // C API boundary
    thread = std::thread([this, on_accept = std::move(on_accept)]() mutable {
      for (;;) {
        const std::int32_t cfd = static_cast<std::int32_t>(::accept(lfd, nullptr, nullptr)); // C API boundary
        if (cfd < 0) {
          break;
        }
        on_accept(cfd);
        ::close(cfd); // C API boundary
      }
    });
  }

  void stop() {
    if (lfd >= 0) {
      ::shutdown(lfd, SHUT_RDWR); // C API boundary
      ::close(lfd);               // C API boundary
      lfd = -1;
    }
    if (thread.joinable()) {
      thread.join();
    }
  }

  ~RawServer() { stop(); }
  RawServer(const RawServer&) = delete;
  RawServer& operator=(const RawServer&) = delete;
};

/// Read one full HTTP request (head + Content-Length body) from a raw fd.
inline std::string read_http_request_raw(std::int32_t fd) {
  std::string out;
  std::array<char, 65536> buf{};
  auto more = [&]() {
    const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0); // C API boundary
    if (n <= 0) {
      return false;
    }
    out.append(buf.data(), static_cast<std::size_t>(n));
    return true;
  };
  while (out.find("\r\n\r\n") == std::string::npos) {
    if (!more()) {
      return out;
    }
  }
  const auto head_end = out.find("\r\n\r\n");
  std::string lower_head = out.substr(0, head_end);
  for (auto& c : lower_head) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c + ('a' - 'A'));
    }
  }
  const auto cl_pos = lower_head.find("content-length:");
  if (cl_pos == std::string::npos) {
    return out;
  }
  const std::uint64_t cl = std::strtoull(lower_head.c_str() + cl_pos + 15, nullptr, 10); // C API boundary
  while (out.size() < head_end + 4 + cl) {
    if (!more()) {
      break;
    }
  }
  return out;
}

/// Stateful reader that consumes exactly one request (head + Content-Length
/// body) per call from a raw fd, keeping leftover bytes for the next call —
/// needed when several pipelined requests arrive in a single recv.
struct RawRequestReader {
  std::string pending;

  /// Reads until one full request is available in out; false on EOF/error.
  bool read_one(std::int32_t fd, std::string& out) {
    auto more = [&]() {
      std::array<char, 65536> buf{};
      const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0); // C API boundary
      if (n <= 0) {
        return false;
      }
      pending.append(buf.data(), static_cast<std::size_t>(n));
      return true;
    };
    for (;;) {
      const auto head_end = pending.find("\r\n\r\n");
      if (head_end == std::string::npos) {
        if (!more()) {
          return false;
        }
        continue;
      }
      std::string lower_head = pending.substr(0, head_end);
      for (auto& c : lower_head) {
        if (c >= 'A' && c <= 'Z') {
          c = static_cast<char>(c + ('a' - 'A'));
        }
      }
      const auto cl_pos = lower_head.find("content-length:");
      std::uint64_t cl = 0;
      if (cl_pos != std::string::npos) {
        cl = std::strtoull(lower_head.c_str() + cl_pos + 15, nullptr, 10); // C API boundary
      }
      if (pending.size() >= head_end + 4 + cl) {
        out = pending.substr(0, head_end + 4 + cl);
        pending.erase(0, head_end + 4 + cl);
        return true;
      }
      if (!more()) {
        return false;
      }
    }
  }
};

inline bool send_all_fd(std::int32_t fd, std::string_view data) {
  std::uint64_t sent = 0;
  while (sent < static_cast<std::uint64_t>(data.size())) {
    const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL); // C API boundary
    if (n <= 0) {
      return false;
    }
    sent += static_cast<std::uint64_t>(n);
  }
  return true;
}

} // namespace kiwaii::test
