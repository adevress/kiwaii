// kiwaii asynchronous file server demo.
//
// A single process runs an HTTP/1.1 server (one dojio::RingEngine, one thread)
// that serves a directory over HTTP, by default the current working directory.
// Everything is asynchronous and non-blocking, including the file I/O: a
// request opens its file with dojio::open_at (relative to a directory descriptor
// opened once on the served root, so no absolute path is ever resolved), stats
// it with dojio::fstat, streams it with dojio::pread and lists a directory with
// dojio::readdir, chaining the completions in continuation-passing style. No
// blocking read(2) ever runs on the engine thread.
//
// Files are streamed, not buffered: the handler hands the server a response
// head, the body length, a source offset and the opened file descriptor with
// prepare_response() with a body producer, and the server reads and sends the
// time (the next chunk is only read once the previous one has been written to
// the socket), so at most one 256 KiB chunk is in flight whatever the file size.
//
// The Content-Type of a response is derived from the descriptor of the opened
// file with kiwaii::http::mime_type (a public helper): it resolves the
// descriptor's path through /proc/self/fd and maps the extension, reporting a
// directory as "inode/directory". A directory request is answered with a small
// generated HTML listing whose names are escaped with the public
// kiwaii::http::append_html_escaped / append_percent_encoded helpers.
//
// Usage: demo_http_file_server [options]
//   -d, --dir DIR          directory to serve (default ".")
//   -p, --port PORT        port to listen on (default 8080)
//   -b, --bind ADDR        address to bind (default "0.0.0.0")
//       --buffer-size N    per-connection read buffer / registered chunk size (default 65536)
//       --max-connections N  maximum concurrent connections (registered chunks, default 256)
//       --entries N        io_uring ring entries (default 4096)
//   -h, --help             print this help and exit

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
#include <filesystem>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

namespace http = kiwaii::http;

namespace {

/// Size of one streamed file chunk: the body is read and sent in chunks of at
/// most this size, so a large file never needs more than one chunk in memory.
inline constexpr std::uint64_t k_stream_chunk_size = 256 * 1024;

/// Maximum number of entries rendered in a directory listing. The listing is
/// built in memory, so a directory with millions of entries must not be able to
/// exhaust it; past this bound the page is truncated.
inline constexpr std::uint64_t k_max_listing_entries = 10000;

/// Command-line options of the demo.
struct Options {
  std::string directory = ".";
  std::string bind = "0.0.0.0";
  std::uint16_t port = 8080;
  /// Size of one per-connection read buffer, i.e. of every chunk of the
  /// server's registered memory pool.
  std::uint32_t buffer_size = 64 * 1024;
  /// Number of chunks of the registered memory pool, i.e. the maximum number of
  /// connections served concurrently.
  std::uint32_t max_connections = 256;
  /// io_uring ring entries.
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

/// Server-thread session: the request memory pool, the served root and a
/// directory descriptor on that root. Held in a SharedValue so every callback
/// captures it by value and the pool and root descriptor outlive every request
/// (dojio rule #1). Every file is opened relative to root.fd(), never through an
/// absolute path.
struct Session {
  using Ptr = dojio::SharedValue<Session>;

  std::pmr::unsynchronized_pool_resource pool;
  dojio::DirHandle root;
  std::string root_display;

  [[nodiscard]] std::pmr::memory_resource* resource() noexcept { return &pool; }
};

/// Keeps the live HttpServer alive for the whole engine run: the server core is
/// owned by the handle held here, and the listen callback (which needs it) only
/// shares that handle.
struct ServerHolder {
  using Ptr = dojio::SharedValue<ServerHolder>;

  std::optional<http::HttpServer> server;
};

/// Cross-thread stop request (the signal handler must not touch the engine).
std::atomic<bool> g_stop_requested{false};

void handle_sigint(int) { g_stop_requested.store(true); }

/// No-op completions for fire-and-forget operations.
void ignore_reply(dojio::RingEngine&, dojio::Result<void>) {}
void ignore_close(dojio::RingEngine&, dojio::Result<dojio::CloseResult>) {}

/// Maps an open(2) failure to an HTTP status.
http::Status status_for_open_error(const dojio::ErrorCode& error) {
  if (std::holds_alternative<dojio::IoError>(error)) {
    switch (std::get<dojio::IoError>(error).value) {
    case -ENOENT:
    case -ENOTDIR:
      return http::Status::NotFound;
    case -EACCES:
    case -EPERM:
    case -ELOOP: // a symlink the server refuses to follow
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

/// Replies with a small text/plain response.
void reply_text(dojio::RingEngine& ring, http::ResponseWriter slot, http::Status status, std::string_view body,
                Session::Ptr session) {
  http::ServerResponse response =
      http::ServerResponse::make(status, body, "text/plain; charset=utf-8", session->resource());
  submit(ring, slot, http::prepare_response(std::move(response), session->resource()), ignore_reply);
}

/// Decodes the %XX escapes of a URI path segment. Returns nullopt on a truncated
/// or non-hexadecimal escape, so a malformed target is rejected instead of being
/// silently reinterpreted.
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
/// Each segment is percent-decoded first (so a %2e%2e cannot smuggle a ".."
/// past the check, and a %2f cannot split a segment) and a decoded segment that
/// is "..", contains a separator or a NUL is refused. The returned value is the
/// path relative to the root ("" for the root itself), meant to be passed to
/// openat(2) with the root descriptor, never concatenated into an absolute path.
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

/// Parent URL of a path ("/a/b" -> "/a/", "/a" -> "/", "/" -> "/").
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

/// One entry of a directory listing being built.
struct ListingEntry {
  std::pmr::string name;
  bool is_directory = false;
};

/// Accumulator of a directory listing (shared by the readdir callbacks).
struct ListingState {
  using Ptr = dojio::SharedValue<ListingState>;

  explicit ListingState(std::pmr::memory_resource* resource) : entries(resource) {}

  std::pmr::vector<ListingEntry> entries;
  bool truncated = false;
};

/// Builds and sends the HTML listing page for url_path.
void reply_listing(dojio::RingEngine& ring, http::ResponseWriter slot, std::string_view url_path,
                   const ListingState::Ptr& state, Session::Ptr session) {
  std::sort(state->entries.begin(), state->entries.end(),
            [](const ListingEntry& left, const ListingEntry& right) { return left.name < right.name; });

  // absolute base used for the links: url_path with a single trailing slash
  std::pmr::string base{session->resource()};
  base.assign(url_path.data(), url_path.size());
  if (base.empty() || base.back() != '/') {
    base += '/';
  }

  std::pmr::string html{session->resource()};
  html += "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Index of ";
  http::append_html_escaped(html, url_path);
  html += "</title>\n</head>\n<body>\n<h1>Index of ";
  http::append_html_escaped(html, url_path);
  html += "</h1>\n<hr>\n<ul>\n";
  if (state->truncated) {
    html += "<li><em>listing truncated</em></li>\n";
  }
  if (!url_path.empty() && url_path != "/") {
    html += "<li><a href=\"";
    http::append_html_escaped(html, url_parent(url_path));
    html += "\">../</a></li>\n";
  }
  for (const ListingEntry& entry : state->entries) {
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

  http::ServerResponse response{session->resource()};
  response.status = http::Status::Ok;
  response.headers.set("content-type", "text/html; charset=utf-8");
  response.headers.set("x-content-type-options", "nosniff");
  response.body = std::move(html);
  submit(ring, slot, http::prepare_response(std::move(response), session->resource()), ignore_reply);
}

/// Asynchronously lists an already-open directory (adopted into handle) and
/// answers with the generated HTML page. The DirHandle owns the descriptor and
/// closes it when the readdir operation terminates.
void list_directory(dojio::RingEngine& ring, dojio::DirHandle handle, std::string url_path, Session::Ptr session,
                    http::ResponseWriter slot) {
  auto state = ListingState::Ptr::make_with_allocator(session->resource(), session->resource());
  ring.submit(dojio::readdir(std::move(handle), dojio::ReaddirOptions{}, session->resource()),
              [session, slot, url_path = std::move(url_path),
               state](dojio::RingEngine& inner, dojio::Result<dojio::ReaddirEntry> entry) -> dojio::OperationAction {
                if (!entry.has_value()) {
                  reply_text(inner, slot, http::Status::InternalServerError, "listing error\n", session);
                  return dojio::OperationAction::Stop;
                }
                if (!entry->item.has_value()) {
                  reply_listing(inner, slot, url_path, state, session);
                  return dojio::OperationAction::Stop;
                }
                // hidden entries are neither listed nor served
                if (!entry->item->name.empty() && entry->item->name.front() == '.') {
                  return dojio::OperationAction::Continue;
                }
                if (state->entries.size() >= k_max_listing_entries) {
                  state->truncated = true;
                  return dojio::OperationAction::Stop;
                }
                const bool is_directory = entry->item->type == dojio::DirEntryType::Directory;
                state->entries.emplace_back(std::pmr::string{entry->item->name, session->resource()}, is_directory);
                return dojio::OperationAction::Continue;
              });
}

/// Per-request handler: resolves the target, opens the file relative to the root
/// descriptor, then either streams it or lists the directory, and finally
/// replies. Every step is a dojio continuation; the ResponseWriter is carried by
/// value.
void handle_request(dojio::RingEngine& ring, http::ResponseWriter slot, const http::Request& request,
                    Session::Ptr session) {
  // the body is streamed only for a GET; every other method is refused
  if (request.method != http::Method::Get) {
    http::ServerResponse response = http::ServerResponse::make(http::Status::MethodNotAllowed, "method not allowed\n",
                                                               "text/plain; charset=utf-8", session->resource());
    response.headers.set("allow", "GET");
    submit(ring, slot, http::prepare_response(std::move(response), session->resource()), ignore_reply);
    return;
  }
  const std::string_view target_path = request.path();
  // only an origin-form target (starting with '/') is accepted: the target is
  // reflected in the listing, and a value like "javascript:..." would otherwise
  // become a script-executing link base
  // a leading "//" would make the listing's links protocol-relative (a host
  // change), so it is refused along with any non origin-form target
  if (target_path.empty() || target_path.front() != '/' || (target_path.size() >= 2 && target_path[1] == '/')) {
    reply_text(ring, slot, http::Status::BadRequest, "bad request\n", session);
    return;
  }
  const std::optional<std::string> relative = safe_relative_path(target_path);
  if (!relative.has_value()) {
    reply_text(ring, slot, http::Status::Forbidden, "forbidden\n", session);
    return;
  }
  const std::string path = relative->empty() ? "." : *relative;
  std::string url_path{target_path};
  ring.submit(
      // O_NOFOLLOW refuses a symlink as the final component; O_NONBLOCK makes a
      // FIFO/device open fail immediately instead of pinning the connection slot
      dojio::open_at(session->root.fd(), path,
                     static_cast<std::int32_t>(O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)),
      [session, slot, url_path = std::move(url_path)](dojio::RingEngine& inner,
                                                      dojio::Result<dojio::OpenAtResult> opened) {
        if (!opened.has_value()) {
          reply_text(inner, slot, status_for_open_error(opened.error()), "not found\n", session);
          return;
        }
        const dojio::FileDescriptor fd = opened->fd;
        inner.submit(dojio::fstat(fd), [session, slot, fd, url_path](dojio::RingEngine& ring2,
                                                                     dojio::Result<struct stat> info) {
          if (!info.has_value()) {
            ring2.submit(dojio::close(fd), ignore_close);
            reply_text(ring2, slot, http::Status::InternalServerError, "stat error\n", session);
            return;
          }
          if (S_ISDIR(info->st_mode)) {
            dojio::DirHandle handle{fd, session->resource()};
            list_directory(ring2, std::move(handle), std::move(url_path), session, slot);
            return;
          }
          if (!S_ISREG(info->st_mode)) {
            ring2.submit(dojio::close(fd), ignore_close);
            reply_text(ring2, slot, http::Status::Forbidden, "forbidden\n", session);
            return;
          }
          const std::string_view mime = http::mime_type(fd);
          const std::uint64_t size = static_cast<std::uint64_t>(info->st_size);
          http::ServerResponse head{session->resource()};
          head.status = http::Status::Ok;
          head.headers.set("content-type", mime);
          head.headers.set("x-content-type-options", "nosniff");
          // a Content-Length makes the body fixed-size; the producer streams it
          // from the descriptor (the server reads it in stream_chunk_size chunks)
          head.headers.set("content-length", fmt::format("{}", size));
          submit(ring2, slot,
                 http::prepare_response(std::move(head),
                                        [fd, size](dojio::RingEngine& engine, http::BodyStream body) {
                                          submit(engine, body, http::prepare_body_file(fd, size, 0), ignore_reply);
                                        }),
                 [fd](dojio::RingEngine& ring3, dojio::Result<void>) { ring3.submit(dojio::close(fd), ignore_close); });
        });
      });
}

/// Re-arms a SIGINT/SIGTERM watchdog until a stop was requested, then stops the
/// accept loop. A free function so the recursive dojio timer callback stays a
/// plain lambda capturing only a value (a server handle), never a reference.
void arm_watchdog(dojio::RingEngine& engine, http::HttpServer server) {
  engine.submit(dojio::Timer{std::chrono::milliseconds{200}},
                [server = std::move(server)](dojio::RingEngine& ring, dojio::Result<dojio::TimeoutResult>) {
                  if (g_stop_requested.load()) {
                    server.stop();
                    return;
                  }
                  arm_watchdog(ring, server.share());
                });
}

/// Runs the server on one engine until the process is asked to stop.
int run_server(const Options& options, dojio::DirHandle root, const std::string& root_display,
               dojio::Ipv4Endpoint endpoint) {
  auto engine = dojio::RingEngine::create(dojio::RingEngineOptions{.entries = options.entries});
  if (!engine.has_value()) {
    fmt::print(stderr, "file server: {}\n", engine.error().message);
    return 1;
  }

  auto session = Session::Ptr::make_with_allocator(std::pmr::new_delete_resource());
  session->root = std::move(root);
  session->root_display = root_display;
  auto holder = ServerHolder::Ptr::make_with_allocator(std::pmr::new_delete_resource());

  http::ServerOptions server_options;
  server_options.read_buffer_size = options.buffer_size;
  server_options.max_connections = options.max_connections;
  server_options.stream_chunk_size = k_stream_chunk_size;
  server_options.server_name = "kiwaii-file-demo";
  server_options.resource = session->resource();

  submit(**engine, http::prepare_listen(endpoint, std::move(server_options)),
         [session, holder, bind = options.bind](dojio::RingEngine& ring, dojio::Result<http::HttpServer> result) {
           if (!result.has_value()) {
             fmt::print(stderr, "file server: listen failed\n");
             ring.request_stop();
             return;
           }
           holder->server.emplace(std::move(*result));
           fmt::print(stderr, "file server: serving '{}' on {}:{}\n", session->root_display, bind,
                      holder->server->port());
           submit(ring, *holder->server,
                  http::prepare_accept(
                      [session](dojio::RingEngine& inner, http::ResponseWriter slot, const http::Request& request) {
                        handle_request(inner, std::move(slot), request, session);
                      }),
                  ignore_reply);
           arm_watchdog(ring, holder->server->share());
         });

  (**engine).process(dojio::RingEngine::ProcessMode::Forever);
  return 0;
}

} // namespace

int main(int argc, char** argv) { // main() signature is the C runtime ABI
  Options options;
  if (!parse_options(argc, argv, options)) {
    return 2;
  }

  std::error_code error;
  if (!std::filesystem::is_directory(options.directory, error)) {
    fmt::print(stderr, "file server: '{}' is not a directory\n", options.directory);
    return 2;
  }
  // normalize the root: drop a trailing slash (except for the filesystem root)
  std::string root_display = options.directory;
  while (root_display.size() > 1 && root_display.back() == '/') {
    root_display.pop_back();
  }

  // one directory descriptor on the served root: every request is opened
  // relative to it with openat(2), so no absolute path is ever resolved
  const std::int32_t root_fd =
      static_cast<std::int32_t>(::open(root_display.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)); // C API boundary
  if (root_fd < 0) {
    fmt::print(stderr, "file server: cannot open '{}'\n", root_display);
    return 2;
  }
  dojio::DirHandle root{dojio::FileDescriptor{root_fd}};

  auto endpoint = dojio::Ipv4Endpoint::parse(options.bind, options.port);
  if (!endpoint.has_value()) {
    fmt::print(stderr, "file server: invalid bind address '{}'\n", options.bind);
    return 2;
  }

  struct sigaction action {};
  action.sa_handler = handle_sigint;
  ::sigaction(SIGINT, &action, nullptr);  // C API boundary
  ::sigaction(SIGTERM, &action, nullptr); // C API boundary

  return run_server(options, std::move(root), root_display, *endpoint);
}
