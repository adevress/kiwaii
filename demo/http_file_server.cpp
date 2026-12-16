// kiwaii direct-style asynchronous file server demo.
//
// A single process runs an HTTP/1.1 server on one thread and one effio
// scheduler. Every request is handled by a plain direct-style handler that
// suspends its connection fiber on dojio::effio file I/O (openat, fstat,
// directory streaming, pread) and returns a ServerResponseBuilder value. There is no
// callback and no blocking read/write/open on the server thread.
//
// Files are streamed by the server through ServerResponseBuilder::FileBody: the handler
// only opens/stats the file, the connection fiber reads and sends chunks with
// effio::pread. Directory listings use effio::opendir_generator (an effect
// generator) and escape every name with the public kiwaii helpers.
//
// Usage: demo_http_file_server [options]

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <cxxopts.hpp>
#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

namespace http = kiwaii::http;

namespace {

inline constexpr std::uint64_t k_stream_chunk_size = 256 * 1024;
inline constexpr std::uint64_t k_max_listing_entries = 10000;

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

std::atomic<bool> g_stop_requested{false};
void handle_sigint(int) { g_stop_requested.store(true); }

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
    case -EMFILE:
    case -ENFILE:
      return http::Status::ServiceUnavailable;
    default:
      return http::Status::InternalServerError;
    }
  }
  return http::Status::InternalServerError;
}

std::optional<std::string> percent_decode(std::string_view text) {
  const auto hex_value = [](char digit) -> std::int32_t {
    if (digit >= '0' && digit <= '9') {
      return digit - '0';
    }
    if (digit >= 'a' && digit <= 'f') {
      return digit - 'a' + 10;
    }
    if (digit >= 'A' && digit <= 'F') {
      return digit - 'A' + 10;
    }
    return -1;
  };
  std::string out;
  out.reserve(text.size());
  std::uint64_t i = 0;
  const std::uint64_t size = static_cast<std::uint64_t>(text.size());
  while (i < size) {
    if (text[static_cast<std::uint64_t>(i)] != '%') {
      out += text[static_cast<std::uint64_t>(i)];
      i += 1;
      continue;
    }
    if (i + 2 >= size) {
      return std::nullopt;
    }
    const std::int32_t high = hex_value(text[static_cast<std::uint64_t>(i + 1)]);
    const std::int32_t low = hex_value(text[static_cast<std::uint64_t>(i + 2)]);
    if (high < 0 || low < 0) {
      return std::nullopt;
    }
    out += static_cast<char>(static_cast<std::uint32_t>(high * 16 + low));
    i += 3;
  }
  return out;
}

/// Resolves a request target against the document root, rejecting traversal.
std::optional<std::string> safe_relative_path(std::string_view target) {
  std::string relative;
  std::uint64_t i = 0;
  const std::uint64_t size = static_cast<std::uint64_t>(target.size());
  while (i < size) {
    while (i < size && target[static_cast<std::uint64_t>(i)] == '/') {
      i += 1;
    }
    const std::uint64_t start = i;
    while (i < size && target[static_cast<std::uint64_t>(i)] != '/') {
      i += 1;
    }
    const std::string_view raw =
        target.substr(static_cast<std::uint64_t>(start), static_cast<std::uint64_t>(i - start));
    if (raw.empty()) {
      continue;
    }
    const std::optional<std::string> segment = percent_decode(raw);
    if (!segment.has_value()) {
      return std::nullopt;
    }
    if (*segment == ".") {
      continue;
    }
    if (*segment == ".." || segment->find('/') != std::string::npos || segment->find('\0') != std::string::npos ||
        segment->find('\\') != std::string::npos || segment->front() == '.') {
      return std::nullopt;
    }
    if (!relative.empty()) {
      relative += '/';
    }
    relative += *segment;
  }
  return relative;
}

std::string url_parent(std::string_view path) {
  std::string trimmed{path};
  while (trimmed.size() > 1 && trimmed.back() == '/') {
    trimmed.pop_back();
  }
  const std::uint64_t slash = static_cast<std::uint64_t>(trimmed.rfind('/'));
  if (slash == static_cast<std::uint64_t>(std::string::npos) || slash == 0) {
    return "/";
  }
  return trimmed.substr(0, static_cast<std::uint64_t>(slash + 1));
}

struct ListingEntry {
  std::string name;
  bool is_directory = false;
};

http::ServerResponseBuilder reply_text(http::Status status, std::string_view body) {
  http::ServerResponseBuilder response;
  response.status = status;
  response.headers.set(http::header_names::content_type, "text/plain; charset=utf-8");
  response.body.emplace<std::pmr::string>().assign(body.data(), body.size());
  return response;
}

http::ServerResponseBuilder list_directory(dojio::FileDescriptor root, const std::string& relative,
                                           std::string_view url_path) {
  auto generator = dojio::effio::opendir_generator(root, relative.empty() ? "." : relative);
  if (!generator.has_value()) {
    return reply_text(http::Status::InternalServerError, "listing error\n");
  }
  std::vector<ListingEntry> entries;
  bool truncated = false;
  for (const auto& item : *generator) {
    if (!item.entry.has_value()) {
      return reply_text(http::Status::InternalServerError, "listing error\n");
    }
    const dojio::DirEntry& entry = *item.entry;
    if (entry.name.empty() || entry.name.front() == '.') {
      continue;
    }
    if (static_cast<std::uint64_t>(entries.size()) >= k_max_listing_entries) {
      truncated = true;
      break;
    }
    entries.push_back(ListingEntry{std::string{entry.name}, entry.type == dojio::DirEntryType::Directory});
  }
  std::sort(entries.begin(), entries.end(),
            [](const ListingEntry& left, const ListingEntry& right) { return left.name < right.name; });

  std::pmr::string base;
  base.assign(url_path.data(), url_path.size());
  if (base.empty() || base.back() != '/') {
    base += '/';
  }
  std::pmr::string html;
  html += "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Index of ";
  http::append_html_escaped(html, url_path);
  html += "</title>\n</head>\n<body>\n<h1>Index of ";
  http::append_html_escaped(html, url_path);
  html += "</h1>\n<hr>\n<ul>\n";
  if (truncated) {
    html += "<li><em>listing truncated</em></li>\n";
  }
  if (!url_path.empty() && url_path != "/") {
    html += "<li><a href=\"";
    http::append_html_escaped(html, url_parent(url_path));
    html += "\">../</a></li>\n";
  }
  for (const ListingEntry& entry : entries) {
    html += "<li><a href=\"";
    http::append_html_escaped(html, base);
    http::append_percent_encoded(html, entry.name);
    if (entry.is_directory) {
      html += '/';
    }
    html += "\">";
    http::append_html_escaped(html, entry.name);
    if (entry.is_directory) {
      html += '/';
    }
    html += "</a></li>\n";
  }
  html += "</ul>\n<hr>\n</body>\n</html>\n";
  http::ServerResponseBuilder response;
  response.status = http::Status::Ok;
  response.headers.set(http::header_names::content_type, "text/html; charset=utf-8");
  response.headers.set(http::header_names::x_content_type_options, "nosniff");
  response.body = std::move(html);
  return response;
}

http::ServerResponseBuilder handle_request(const http::Request& request, dojio::FileDescriptor root) {
  if (request.method != http::Method::Get) {
    http::ServerResponseBuilder response = reply_text(http::Status::MethodNotAllowed, "method not allowed\n");
    response.headers.set(http::header_names::allow, "GET");
    return response;
  }
  const std::string_view target_path = request.path();
  if (target_path.empty() || target_path.front() != '/' || (target_path.size() >= 2 && target_path[1] == '/')) {
    return reply_text(http::Status::BadRequest, "bad request\n");
  }
  const std::optional<std::string> relative = safe_relative_path(target_path);
  if (!relative.has_value()) {
    return reply_text(http::Status::Forbidden, "forbidden\n");
  }
  // Traverse path segments one by one with O_NOFOLLOW so an intermediate
  // symlink inside the document root can never escape outside root.
  dojio::FileDescriptor current = root;
  bool owns_current = false;
  if (relative->empty()) {
    auto opened = dojio::effio::open_at(root, ".", static_cast<std::int32_t>(O_RDONLY | O_CLOEXEC | O_DIRECTORY));
    if (!opened.has_value()) {
      return reply_text(status_for_open_error(opened.error()), "not found\n");
    }
    current = opened->fd;
    owns_current = true;
  } else {
    std::size_t seg_pos = 0;
    while (seg_pos < relative->size()) {
      const std::size_t slash = relative->find('/', seg_pos);
      const bool last = (slash == std::string::npos);
      const std::string segment = last ? relative->substr(seg_pos) : relative->substr(seg_pos, slash - seg_pos);
      const std::int32_t flags = last ? static_cast<std::int32_t>(O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
                                      : static_cast<std::int32_t>(O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY);
      auto next_fd = dojio::effio::open_at(current, segment, flags);
      if (owns_current) {
        static_cast<void>(dojio::effio::close(current));
        owns_current = false;
      }
      if (!next_fd.has_value()) {
        return reply_text(status_for_open_error(next_fd.error()), "not found\n");
      }
      current = next_fd->fd;
      owns_current = true;
      if (last) {
        break;
      }
      seg_pos = slash + 1;
    }
  }
  const dojio::FileDescriptor fd = current;
  auto info = dojio::effio::fstat(fd);
  if (!info.has_value()) {
    static_cast<void>(dojio::effio::close(fd));
    return reply_text(http::Status::InternalServerError, "stat error\n");
  }
  if (S_ISDIR(info->st_mode)) {
    static_cast<void>(dojio::effio::close(fd));
    return list_directory(root, relative->empty() ? "." : *relative, target_path);
  }
  if (!S_ISREG(info->st_mode)) {
    static_cast<void>(dojio::effio::close(fd));
    return reply_text(http::Status::Forbidden, "forbidden\n");
  }
  const std::uint64_t size = static_cast<std::uint64_t>(info->st_size);
  http::ServerResponseBuilder response;
  response.headers.set(http::header_names::content_type, http::mime_type(fd));
  response.body.emplace<http::ServerResponseBuilder::FileBody>(http::ServerResponseBuilder::FileBody{fd, 0, size});
  response.headers.set(http::header_names::x_content_type_options, "nosniff");
  return response;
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

  struct sigaction action {};
  action.sa_handler = handle_sigint;
  ::sigaction(SIGINT, &action, nullptr);  // C API boundary
  ::sigaction(SIGTERM, &action, nullptr); // C API boundary

  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = options.entries}}, [&]() -> int {
    auto root_opened = dojio::effio::open(root_display, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (!root_opened.has_value()) {
      fmt::print(stderr, "file server: cannot open '{}'\n", root_display);
      return 2;
    }
    const dojio::FileDescriptor root = root_opened->fd;
    http::ServerOptions server_options;
    server_options.read_buffer_size = options.buffer_size;
    server_options.max_connections = options.max_connections;
    server_options.stream_chunk_size = k_stream_chunk_size;
    server_options.server_name = "kiwaii-file-demo";
    auto server = http::HttpServer::listen(*endpoint, std::move(server_options));
    if (!server.has_value()) {
      fmt::print(stderr, "file server: listen failed\n");
      static_cast<void>(dojio::effio::close(root));
      return 1;
    }
    fmt::print(stderr, "file server: serving '{}' on {}:{}\n", root_display, options.bind, server->port());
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
      auto served = server->serve([root](const http::Request& request) { return handle_request(request, root); });
      sw.cancel();
      static_cast<void>(served);
    });
    static_cast<void>(dojio::effio::close(root));
    return 0;
  });
  if (!run.has_value()) {
    fmt::print(stderr, "file server: {}\n", run.error().message);
    return 1;
  }
  return *run;
}
