// kwi serve: direct-style asynchronous HTTP/1.1 file server subcommand.

#include "kwi.hpp"

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>

#include <atomic>
#include <bitset>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <cxxopts.hpp>
#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

namespace kwi {

namespace {

namespace http = kiwaii::http;

struct ServeOptions {
  std::uint16_t port = 8080;
  std::string bind = "0.0.0.0";
  std::string directory = ".";
  std::uint32_t threads = 1;
  static constexpr std::size_t k_verbose = 0;
  static constexpr std::size_t k_reuse_port = 1;
  using Flags = std::bitset<2>;
  Flags flags{};

  [[nodiscard]] bool verbose() const noexcept { return flags.test(k_verbose); }
  void set_verbose(bool value) noexcept { flags.set(k_verbose, value); }
  [[nodiscard]] bool reuse_port() const noexcept { return flags.test(k_reuse_port); }
  void set_reuse_port(bool value) noexcept { flags.set(k_reuse_port, value); }
};

std::atomic<bool> g_stop_requested{false};
void handle_sigint(int) { g_stop_requested.store(true); }

std::optional<std::string> safe_relative_path(std::string_view target) {
  std::string relative;
  std::uint64_t i = 0;
  const std::uint64_t size = static_cast<std::uint64_t>(target.size());
  while (i < size) {
    while (i < size && target[static_cast<std::size_t>(i)] == '/') {
      i += 1;
    }
    const std::uint64_t start = i;
    while (i < size && target[static_cast<std::size_t>(i)] != '/') {
      i += 1;
    }
    const std::string_view raw = target.substr(static_cast<std::size_t>(start), static_cast<std::size_t>(i - start));
    if (raw.empty()) {
      continue;
    }
    const std::optional<std::pmr::string> segment = http::percent_decode(raw);
    if (!segment.has_value()) {
      return std::nullopt;
    }
    if (*segment == ".") {
      continue;
    }
    if (segment->find('/') != std::pmr::string::npos || segment->find('\0') != std::pmr::string::npos ||
        segment->find('\\') != std::pmr::string::npos || segment->front() == '.') {
      return std::nullopt;
    }
    if (!relative.empty()) {
      relative += '/';
    }
    relative.append(segment->data(), segment->size());
  }
  return relative;
}

http::Status status_for_open_error(const dojio::ErrorCode& error) {
  if (std::holds_alternative<dojio::IoError>(error)) {
    switch (std::get<dojio::IoError>(error).value) {
    case -ENOENT:
    case -ENOTDIR:
      return http::Status::NotFound;
    case -EACCES:
    case -EPERM:
    case -ELOOP:
      return http::Status::Forbidden;
    case -ENAMETOOLONG:
      return http::Status::UriTooLong;
    default:
      return http::Status::InternalServerError;
    }
  }
  return http::Status::InternalServerError;
}

http::ServerResponseBuilder text_response(http::Status status, std::string_view body) {
  http::ServerResponseBuilder response;
  response.status = status;
  response.headers.set(http::header_names::content_type, "text/plain; charset=utf-8");
  response.body.emplace<std::pmr::string>().assign(body.data(), body.size());
  return response;
}

http::ServerResponseBuilder serve_request(const ServeOptions& options, const http::Request& request,
                                          dojio::FileDescriptor root) {
  if (request.method != http::Method::Get && request.method != http::Method::Head) {
    http::ServerResponseBuilder response = text_response(http::Status::MethodNotAllowed, "method not allowed\n");
    response.headers.set(http::header_names::allow, "GET, HEAD");
    return response;
  }
  const auto relative = safe_relative_path(request.path());
  if (!relative.has_value()) {
    return text_response(http::Status::Forbidden, "forbidden\n");
  }
  const std::string path = relative->empty() ? "." : *relative;
  auto opened =
      dojio::effio::open_at(root, path, static_cast<std::int32_t>(O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
  if (!opened.has_value()) {
    return text_response(status_for_open_error(opened.error()), "not found\n");
  }
  dojio::FileDescriptor fd = opened->fd;
  auto info = dojio::effio::fstat(fd);
  if (!info.has_value()) {
    static_cast<void>(dojio::effio::close(fd));
    return text_response(http::Status::InternalServerError, "stat error\n");
  }
  if (S_ISDIR(info->st_mode)) {
    static_cast<void>(dojio::effio::close(fd));
    const std::string index_path = path == "." ? "index.html" : path + "/index.html";
    auto index = dojio::effio::open_at(root, index_path,
                                       static_cast<std::int32_t>(O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (!index.has_value()) {
      return text_response(http::Status::NotFound, "not found\n");
    }
    fd = index->fd;
    info = dojio::effio::fstat(fd);
    if (!info.has_value() || !S_ISREG(info->st_mode)) {
      static_cast<void>(dojio::effio::close(fd));
      return text_response(http::Status::NotFound, "not found\n");
    }
  } else if (!S_ISREG(info->st_mode)) {
    static_cast<void>(dojio::effio::close(fd));
    return text_response(http::Status::Forbidden, "forbidden\n");
  }
  if (options.verbose()) {
    fmt::print(stderr, "{} {} -> {}\n", http::to_string(request.method), request.target, path);
  }
  const std::uint64_t size = static_cast<std::uint64_t>(info->st_size);
  http::ServerResponseBuilder response;
  response.headers.set(http::header_names::content_type, http::mime_type(fd));
  response.body.emplace<http::ServerResponseBuilder::FileBody>(http::ServerResponseBuilder::FileBody{fd, 0, size});
  response.headers.set(http::header_names::x_content_type_options, "nosniff");
  return response;
}

void serve_thread(const ServeOptions& options, dojio::IpEndpoint endpoint, std::atomic<bool>& started,
                  std::atomic<std::uint16_t>& bound_port) {
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&]() {
    auto root_opened = dojio::effio::open(options.directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (!root_opened.has_value()) {
      started.store(true);
      return;
    }
    const dojio::FileDescriptor root = root_opened->fd;
    http::ServerOptions server_options;
    server_options.set_reuse_port(options.reuse_port());
    auto server = http::HttpServer::listen(endpoint, std::move(server_options));
    if (!server.has_value()) {
      started.store(true);
      static_cast<void>(dojio::effio::close(root));
      return;
    }
    bound_port.store(server->port());
    started.store(true);
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      sw.fork([&] {
        while (!g_stop_requested.load()) {
          auto slept = dojio::effio::sleep(std::chrono::milliseconds{200});
          if (!slept.has_value()) {
            return;
          }
        }
        server->stop();
      });
      auto served = server->serve(
          [&options, root](const http::Request& request) { return serve_request(options, request, root); });
      sw.cancel();
      static_cast<void>(served);
    });
    static_cast<void>(dojio::effio::close(root));
  });
  if (!run.has_value()) {
    started.store(true);
  }
}

[[nodiscard]] std::optional<dojio::IpEndpoint> parse_bind_endpoint(std::string_view bind, std::uint16_t port) {
  if (auto v4 = dojio::Ipv4Endpoint::parse(bind, port); v4.has_value()) {
    return dojio::IpEndpoint{*v4};
  }
  if (auto v6 = dojio::Ipv6Endpoint::parse(bind, port); v6.has_value()) {
    return dojio::IpEndpoint{*v6};
  }
  return std::nullopt;
}

} // namespace

int run_serve(int argc, char** argv) {
  cxxopts::Options options("kwi serve", "Direct-style asynchronous HTTP/1.1 file server");
  // clang-format off
  options.add_options()
      ("p,port", "Port to listen on", cxxopts::value<std::uint16_t>()->default_value("8080"))
      ("b,bind", "Address to bind (IPv4 or IPv6)", cxxopts::value<std::string>()->default_value("0.0.0.0"))
      ("d,directory", "Directory to serve", cxxopts::value<std::string>()->default_value("."))
      ("t,threads", "Number of engine threads", cxxopts::value<std::uint32_t>()->default_value("1"))
      ("reuse-port", "Set SO_REUSEPORT (one thread per core)")
      ("v,verbose", "Verbose output")
      ("h,help", "Print usage");
  // clang-format on

  cxxopts::ParseResult result;
  try {
    result = options.parse(argc, argv);
  } catch (const cxxopts::exceptions::exception& error) {
    fmt::print(stderr, "kwi serve: {}\n", error.what());
    return 2;
  }
  if (result.count("help") != 0U) {
    fmt::print("{}", options.help());
    return 0;
  }

  ServeOptions serve_options;
  serve_options.port = result["port"].as<std::uint16_t>();
  serve_options.bind = result["bind"].as<std::string>();
  serve_options.directory = result["directory"].as<std::string>();
  serve_options.threads = result["threads"].as<std::uint32_t>();
  serve_options.set_verbose(result.count("verbose") != 0U);
  serve_options.set_reuse_port(result.count("reuse-port") != 0U || serve_options.threads > 1);

  const auto endpoint = parse_bind_endpoint(serve_options.bind, serve_options.port);
  if (!endpoint.has_value()) {
    fmt::print(stderr, "kwi serve: invalid bind address '{}'\n", serve_options.bind);
    return 2;
  }

  struct sigaction action{};
  action.sa_handler = handle_sigint;
  ::sigaction(SIGINT, &action, nullptr);  // C API boundary
  ::sigaction(SIGTERM, &action, nullptr); // C API boundary

  const std::uint32_t thread_count = serve_options.threads == 0 ? 1 : serve_options.threads;
  std::vector<std::thread> threads;
  std::atomic<bool> started{false};
  std::atomic<std::uint16_t> bound_port{0};
  for (std::uint32_t i = 0; i < thread_count; i += 1) {
    threads.emplace_back([&serve_options, ep = *endpoint, &started, &bound_port] {
      serve_thread(serve_options, ep, started, bound_port);
    });
  }
  while (!started.load()) {
    std::this_thread::yield();
  }
  if (bound_port.load() != 0) {
    const bool is_v6 = std::holds_alternative<dojio::Ipv6Endpoint>(*endpoint);
    const std::string display_host = is_v6 ? ("[" + serve_options.bind + "]") : serve_options.bind;
    fmt::print(stderr, "kwi serve: serving '{}' on {}:{} ({} thread(s))\n", serve_options.directory, display_host,
               bound_port.load(), thread_count);
  }
  for (auto& thread : threads) {
    thread.join();
  }
  return 0;
}

} // namespace kwi
