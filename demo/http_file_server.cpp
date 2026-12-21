// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// kiwaii direct-style asynchronous file server demo.
//
// A single process runs an HTTP/1.1 server on one thread and one effio
// scheduler. The file serving is provided by kiwaii::http::FileServerDispatcher
// mounted on a Router at "/": every request is answered by the dispatcher,
// which suspends its connection fiber on dojio::effio file I/O (openat, fstat,
// directory streaming) and returns a ServerResponseBuilder value. There is no
// callback and no blocking read/write/open on the server thread.
//
// Files are streamed by the server through ServerResponseBuilder::FileBody.
// This demo enables the dispatcher's directory listing (and disables the index
// file) so directories answer with an HTML listing whose names are escaped with
// the public kiwaii helpers.
//
// Usage: demo_http_file_server [options]

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <utility>

#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

#include "demo_common.hpp"

namespace http = kiwaii::http;
namespace demo = kiwaii::demo;

namespace {

inline constexpr std::uint64_t k_stream_chunk_size = 256 * 1024;

struct Options {
  std::string directory = ".";
  std::string bind = "0.0.0.0";
  std::uint16_t port = 8080;
  std::uint32_t buffer_size = 64 * 1024;
  std::uint32_t max_connections = 256;
  std::uint32_t entries = 4096;
};

void print_usage() {
  fmt::print("usage: demo_http_file_server [options]\n"
             "  -d, --dir DIR            directory to serve (default \".\")\n"
             "  -p, --port PORT          port to listen on (default 8080)\n"
             "  -b, --bind ADDR          address to bind (default \"0.0.0.0\")\n"
             "      --buffer-size N      per-connection read buffer size in bytes (default 65536)\n"
             "      --max-connections N  maximum concurrent connections (default 256)\n"
             "      --entries N          io_uring ring entries (default 4096)\n"
             "  -h, --help               print this help and exit\n");
}

bool parse_options(int argc, char** argv, Options& options) {
  for (int i = 1; i < argc; i += 1) {
    const std::string_view arg = argv[i];
    const bool has_value = (i + 1) < argc;
    if (arg == "-h" || arg == "--help") {
      print_usage();
      std::exit(0);
    }
    if ((arg == "-d" || arg == "--dir") && has_value) {
      i += 1;
      options.directory = argv[i];
    } else if ((arg == "-b" || arg == "--bind") && has_value) {
      i += 1;
      options.bind = argv[i];
    } else if ((arg == "-p" || arg == "--port") && has_value) {
      i += 1;
      options.port = static_cast<std::uint16_t>(std::strtoul(argv[i], nullptr, 10)); // C API boundary
    } else if (arg == "--buffer-size" && has_value) {
      i += 1;
      options.buffer_size = static_cast<std::uint32_t>(std::strtoul(argv[i], nullptr, 10)); // C API boundary
    } else if (arg == "--max-connections" && has_value) {
      i += 1;
      options.max_connections = static_cast<std::uint32_t>(std::strtoul(argv[i], nullptr, 10)); // C API boundary
    } else if (arg == "--entries" && has_value) {
      i += 1;
      options.entries = static_cast<std::uint32_t>(std::strtoul(argv[i], nullptr, 10)); // C API boundary
    } else {
      fmt::print(stderr, "file server: unknown or incomplete argument '{}'\n", arg);
      print_usage();
      return false;
    }
  }
  return options.buffer_size > 0 && options.max_connections > 0 && options.entries > 0;
}

} // namespace

int main(int argc, char** argv) { // main() signature is the C runtime ABI
  Options options;
  if (!parse_options(argc, argv, options)) {
    return 2;
  }
  std::string root_display = options.directory;
  while (root_display.size() > 1 && root_display.back() == '/') {
    root_display.pop_back();
  }
  auto endpoint = dojio::Ipv4Endpoint::parse(options.bind, options.port);
  if (!endpoint.has_value()) {
    fmt::print(stderr, "file server: invalid bind address '{}'\n", options.bind);
    return 2;
  }

  demo::install_stop_handlers();

  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = options.entries}}, [&]() -> int {
    // The demo lists directories instead of serving an index file.
    http::FileServerOptions file_options;
    file_options.index_file = "";
    file_options.directory_listing = true;
    auto files = http::FileServerDispatcher::create(root_display, "/", std::move(file_options));
    if (!files.has_value()) {
      fmt::print(stderr, "file server: cannot open '{}'\n", root_display);
      return 2;
    }
    http::Router router;
    if (!router.mount(std::move(*files))) {
      fmt::print(stderr, "file server: cannot mount the file server dispatcher\n");
      return 2;
    }
    http::ServerOptions server_options;
    server_options.read_buffer_size = options.buffer_size;
    server_options.max_connections = options.max_connections;
    server_options.stream_chunk_size = k_stream_chunk_size;
    server_options.server_name = "kiwaii-file-demo";
    auto server = http::HttpServer::listen(*endpoint, std::move(server_options));
    if (!server.has_value()) {
      fmt::print(stderr, "file server: listen failed\n");
      return 1;
    }
    fmt::print(stderr, "file server: serving '{}' on {}:{}\n", root_display, options.bind, server->port());
    static_cast<void>(demo::serve_until_stopped(*server, router));
    return 0;
  });
  if (!run.has_value()) {
    fmt::print(stderr, "file server: {}\n", run.error().message);
    return 1;
  }
  return *run;
}
