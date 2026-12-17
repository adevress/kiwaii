// kwi: the kiwaii command line tool, rewritten on the direct-style effio API.
//
//   kwi fetch [curl-style options] URL...   direct-style HTTP/1.1 client
//   kwi serve [options]                     direct-style HTTP/1.1 file server
//
// Both subcommands run inside dojio::effio fibers (no callbacks, no blocking
// network or file I/O on the serving/client fibers).

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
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

namespace {

namespace http = kiwaii::http;

std::string describe_error(const dojio::ErrorCode& error) {
  if (std::holds_alternative<dojio::Cancelled>(error)) {
    return "operation cancelled";
  }
  return std::get<dojio::IoError>(error).message();
}

// ---------------------------------------------------------------------------
// kwi fetch
// ---------------------------------------------------------------------------

struct FetchOptions {
  static constexpr std::size_t k_head = 0;
  static constexpr std::size_t k_include = 1;
  static constexpr std::size_t k_location = 2;
  static constexpr std::size_t k_verbose = 3;
  static constexpr std::size_t k_silent = 4;
  static constexpr std::size_t k_compressed = 5;
  static constexpr std::size_t k_verify_peer = 6;
  static constexpr std::size_t k_data_from_stdin = 7;
  using Flags = std::bitset<8>;

  std::optional<http::Method> method;
  std::vector<std::string> headers;
  std::string data;
  std::string output;
  std::string ca_file;
  std::string user_agent = "kwi/0.1";
  std::uint32_t max_redirs = 20;
  std::chrono::milliseconds timeout{30000};
  Flags flags{(1ULL << k_compressed) | (1ULL << k_verify_peer)};

  [[nodiscard]] bool has_body() const noexcept { return data_from_stdin() || !data.empty(); }
  [[nodiscard]] bool data_from_stdin() const noexcept { return flags.test(k_data_from_stdin); }
  void set_data_from_stdin(bool value) noexcept { flags.set(k_data_from_stdin, value); }
  [[nodiscard]] bool head() const noexcept { return flags.test(k_head); }
  void set_head(bool value) noexcept { flags.set(k_head, value); }
  [[nodiscard]] bool include() const noexcept { return flags.test(k_include); }
  void set_include(bool value) noexcept { flags.set(k_include, value); }
  [[nodiscard]] bool location() const noexcept { return flags.test(k_location); }
  void set_location(bool value) noexcept { flags.set(k_location, value); }
  [[nodiscard]] bool verbose() const noexcept { return flags.test(k_verbose); }
  void set_verbose(bool value) noexcept { flags.set(k_verbose, value); }
  [[nodiscard]] bool silent() const noexcept { return flags.test(k_silent); }
  void set_silent(bool value) noexcept { flags.set(k_silent, value); }
  [[nodiscard]] bool compressed() const noexcept { return flags.test(k_compressed); }
  void set_compressed(bool value) noexcept { flags.set(k_compressed, value); }
  [[nodiscard]] bool verify_peer() const noexcept { return flags.test(k_verify_peer); }
  void set_verify_peer(bool value) noexcept { flags.set(k_verify_peer, value); }
};

bool parse_header_argument(std::string_view argument, std::string& name, std::string& value) {
  const auto colon = argument.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  name = std::string{argument.substr(0, colon)};
  std::string_view rest = argument.substr(colon + 1);
  while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) {
    rest.remove_prefix(1);
  }
  value = std::string{rest};
  return !name.empty();
}

/// Writes output bytes to stdout or asynchronously to a file through effio.
dojio::Result<void> write_output(const std::string& output, std::string_view data) {
  if (output.empty() || output == "-") {
    fmt::print("{}", data);
    return {};
  }
  auto opened = dojio::effio::open(output, static_cast<std::int32_t>(O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC),
                                   static_cast<std::uint32_t>(0644));
  if (!opened.has_value()) {
    return tl::unexpected(opened.error());
  }
  const dojio::FileDescriptor fd = opened->fd;
  std::uint64_t offset = 0;
  const std::uint64_t size = static_cast<std::uint64_t>(data.size());
  dojio::Result<void> result{};
  while (offset < size) {
    const std::uint64_t chunk = std::min<std::uint64_t>(size - offset, 64 * 1024);
    std::string buffer{data.substr(static_cast<std::size_t>(offset), static_cast<std::size_t>(chunk))};
    auto written = dojio::effio::pwrite(fd, offset, std::move(buffer));
    if (!written.has_value() || written->size == 0) {
      result = tl::unexpected(written.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : written.error());
      break;
    }
    offset += written->size;
  }
  static_cast<void>(dojio::effio::close(fd));
  return result;
}

/// Streams stdin as a chunked request body (curl-style "@-").
class StdinBodySource final : public http::BodySource {
public:
  [[nodiscard]] dojio::Result<std::span<std::byte>> next() override {
    if (finished_) {
      return std::span<std::byte>{};
    }
    buffer_.resize(k_chunk_size);
    auto read = dojio::effio::read(dojio::FileDescriptor{STDIN_FILENO}, std::move(buffer_));
    if (!read.has_value()) {
      finished_ = true;
      return tl::unexpected(read.error());
    }
    buffer_ = std::move(read->buffer);
    if (read->size == 0) {
      finished_ = true;
      return std::span<std::byte>{};
    }
    return std::span<std::byte>{buffer_.data(), static_cast<std::size_t>(read->size)};
  }

private:
  static constexpr std::size_t k_chunk_size = 64 * 1024;
  std::vector<std::byte> buffer_;
  bool finished_ = false;
};

std::optional<http::Url> resolve_location(const http::Url& current, std::string_view location,
                                          std::pmr::memory_resource* resource) {
  if (location.starts_with("http://") || location.starts_with("https://")) {
    auto parsed = http::parse_url(location, resource);
    if (parsed.has_value()) {
      return *parsed;
    }
    return std::nullopt;
  }
  if (!location.empty() && location.front() == '/') {
    http::Url url{resource};
    url.scheme = current.scheme;
    url.host = current.host;
    url.port = current.port;
    url.target.assign(location.data(), location.size());
    return url;
  }
  return std::nullopt;
}

int run_fetch(int argc, char** argv) {
  cxxopts::Options options("kwi fetch", "Direct-style asynchronous HTTP/1.1 client");
  // clang-format off
  options.add_options()
      ("X,request", "HTTP method to use", cxxopts::value<std::string>())
      ("H,header", "Pass a custom header to the server", cxxopts::value<std::vector<std::string>>())
      ("d,data,data-binary", "HTTP body to send (@- reads stdin)", cxxopts::value<std::string>())
      ("o,output", "Write output to a file instead of stdout", cxxopts::value<std::string>())
      ("I,head", "Fetch the headers only (HEAD)")
      ("i,include", "Include the response headers in the output")
      ("L,location,follow", "Follow redirects automatically")
      ("A,user-agent", "User-Agent to send", cxxopts::value<std::string>()->default_value("kwi/0.1"))
      ("cacert", "CA certificate bundle used to verify HTTPS peers", cxxopts::value<std::string>())
      ("k,insecure", "Allow insecure HTTPS connections: accept self-signed certificates")
      ("m,max-time", "Maximum time in seconds for the whole operation", cxxopts::value<std::uint32_t>()->default_value("30"))
      ("compressed", "Request a compressed response", cxxopts::value<bool>()->default_value("true"))
      ("v,verbose", "Verbose output")
      ("s,silent", "Silent mode")
      ("h,help", "Print usage")
      ("url", "URLs to fetch", cxxopts::value<std::vector<std::string>>());
  // clang-format on
  options.parse_positional({"url"});
  options.allow_unrecognised_options();

  cxxopts::ParseResult result;
  try {
    result = options.parse(argc, argv);
  } catch (const cxxopts::exceptions::exception& error) {
    fmt::print(stderr, "kwi fetch: {}\n", error.what());
    return 2;
  }
  if (result.count("help") != 0U || result.count("url") == 0U) {
    fmt::print("{}", options.help());
    return result.count("help") != 0U ? 0 : 2;
  }

  FetchOptions fetch_options;
  if (result.count("request") != 0U) {
    const std::string token = result["request"].as<std::string>();
    const auto method = http::parse_method(token);
    if (!method.has_value()) {
      fmt::print(stderr, "kwi fetch: unsupported method '{}'\n", token);
      return 2;
    }
    fetch_options.method = *method;
  }
  fetch_options.headers =
      result.count("header") != 0U ? result["header"].as<std::vector<std::string>>() : std::vector<std::string>{};
  if (result.count("data") != 0U) {
    const std::string data = result["data"].as<std::string>();
    if (data == "@-") {
      fetch_options.set_data_from_stdin(true);
    } else {
      fetch_options.data = data;
    }
  }
  fetch_options.output = result.count("output") != 0U ? result["output"].as<std::string>() : std::string{};
  fetch_options.ca_file = result.count("cacert") != 0U ? result["cacert"].as<std::string>() : std::string{};
  fetch_options.user_agent = result["user-agent"].as<std::string>();
  fetch_options.set_head(result.count("head") != 0U);
  fetch_options.set_include(result.count("include") != 0U);
  fetch_options.set_location(result.count("location") != 0U);
  fetch_options.set_verbose(result.count("verbose") != 0U);
  fetch_options.set_silent(result.count("silent") != 0U);
  fetch_options.set_compressed(result["compressed"].as<bool>());
  fetch_options.set_verify_peer(result.count("insecure") == 0U);
  fetch_options.timeout = std::chrono::seconds{result["max-time"].as<std::uint32_t>()};

  std::vector<std::string> url_texts = result["url"].as<std::vector<std::string>>();
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 256}}, [&]() -> int {
    http::ClientOptions client_options;
    client_options.request_timeout = fetch_options.timeout;
    client_options.connect_timeout = fetch_options.timeout;
    client_options.compression = fetch_options.compressed();
    client_options.user_agent = fetch_options.user_agent;
    client_options.ca_file = fetch_options.ca_file;
    client_options.verify_peer = fetch_options.verify_peer();
    auto client = http::Client::create(client_options);
    if (!client.has_value()) {
      fmt::print(stderr, "kwi fetch: {}\n", describe_error(client.error()));
      return 1;
    }
    bool failed = false;
    for (const auto& text : url_texts) {
      auto parsed = http::parse_url(text);
      if (!parsed.has_value()) {
        fmt::print(stderr, "kwi fetch: invalid URL '{}': {}\n", text, describe_error(parsed.error()));
        failed = true;
        continue;
      }
      http::Url current = std::move(*parsed);
      std::uint32_t redirect_count = 0;
      for (;;) {
        http::ClientRequestBuilder request;
        if (fetch_options.head()) {
          request.method = http::Method::Head;
        } else if (fetch_options.method.has_value()) {
          request.method = *fetch_options.method;
        } else {
          request.method = fetch_options.has_body() ? http::Method::Post : http::Method::Get;
        }
        request.version = http::Version::Http11;
        request.url = current;
        if (fetch_options.data_from_stdin()) {
          auto source = dojio::BoxPtr<StdinBodySource>::make();
          request.body.emplace<dojio::BoxPtr<http::BodySource>>(std::move(source));
        } else {
          request.body.emplace<std::pmr::string>().assign(fetch_options.data.data(), fetch_options.data.size());
        }
        request.headers.set(http::header_names::user_agent, fetch_options.user_agent);
        request.headers.set(http::header_names::accept, "*/*");
        if (fetch_options.has_body()) {
          request.headers.set(http::header_names::content_type, "application/x-www-form-urlencoded");
        }
        for (const auto& header : fetch_options.headers) {
          std::string name;
          std::string value;
          if (parse_header_argument(header, name, value)) {
            request.headers.set(name, value);
          } else if (!fetch_options.silent()) {
            fmt::print(stderr, "kwi: ignoring malformed header '{}'\n", header);
          }
        }
        if (fetch_options.verbose()) {
          fmt::print(stderr, "* {} {}\n", http::to_string(request.method), current.target);
        }
        auto response = client->send(std::move(request));
        if (!response.has_value()) {
          failed = true;
          if (!fetch_options.silent()) {
            fmt::print(stderr, "kwi: request failed: {}\n", describe_error(response.error()));
          }
          break;
        }
        const std::uint16_t status = http::value(response->status);
        if (fetch_options.location() && redirect_count < fetch_options.max_redirs && status >= 300 && status < 400) {
          const auto location = response->header(http::header_names::location);
          if (location.has_value()) {
            if (auto target = resolve_location(current, *location, std::pmr::get_default_resource());
                target.has_value()) {
              redirect_count += 1;
              if (fetch_options.verbose()) {
                fmt::print(stderr, "* redirect -> {}{}\n", target->host, target->target);
              }
              current = std::move(*target);
              continue;
            }
          }
        }
        std::string out;
        if (fetch_options.include() || fetch_options.head()) {
          out += fmt::format("{} {} {}\r\n", http::to_string(response->version), status,
                             http::reason_phrase(response->status));
          for (const auto& [name, value] : response->headers) {
            out += fmt::format("{}: {}\r\n", name, value);
          }
          out += "\r\n";
        }
        if (!fetch_options.head()) {
          out += response->body;
        }
        auto written = write_output(fetch_options.output, out);
        if (!written.has_value()) {
          failed = true;
          if (!fetch_options.silent()) {
            fmt::print(stderr, "kwi: write failed: {}\n", describe_error(written.error()));
          }
        }
        break;
      }
    }
    return failed ? 1 : 0;
  });
  if (!run.has_value()) {
    fmt::print(stderr, "kwi fetch: {}\n", run.error().message);
    return 1;
  }
  return *run;
}

// ---------------------------------------------------------------------------
// kwi serve
// ---------------------------------------------------------------------------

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
    if (segment->find('/') != std::string::npos || segment->find('\0') != std::string::npos ||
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
  std::string path = relative->empty() ? "." : *relative;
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

void serve_thread(const ServeOptions& options, dojio::Ipv4Endpoint endpoint, std::atomic<bool>& started,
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

int run_serve(int argc, char** argv) {
  cxxopts::Options options("kwi serve", "Direct-style asynchronous HTTP/1.1 file server");
  // clang-format off
  options.add_options()
      ("p,port", "Port to listen on", cxxopts::value<std::uint16_t>()->default_value("8080"))
      ("b,bind", "Address to bind", cxxopts::value<std::string>()->default_value("0.0.0.0"))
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

  auto endpoint = dojio::Ipv4Endpoint::parse(serve_options.bind, serve_options.port);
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
    threads.emplace_back([&serve_options, endpoint = *endpoint, &started, &bound_port] {
      serve_thread(serve_options, endpoint, started, bound_port);
    });
  }
  while (!started.load()) {
    std::this_thread::yield();
  }
  if (bound_port.load() != 0) {
    fmt::print(stderr, "kwi serve: serving '{}' on {}:{} ({} thread(s))\n", serve_options.directory, serve_options.bind,
               bound_port.load(), thread_count);
  }
  for (auto& thread : threads) {
    thread.join();
  }
  return 0;
}

void print_usage() {
  fmt::print("kwi: kiwaii direct-style HTTP/1.1 tool\n\n"
             "usage: kwi <command> [options]\n\n"
             "commands:\n"
             "  fetch   fetch URLs over HTTP/1.1\n"
             "  serve   serve a directory over HTTP/1.1\n\n"
             "run 'kwi <command> --help' for command options\n");
}

} // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    print_usage();
    return 2;
  }
  const std::string_view command = argv[1];
  if (command == "fetch") {
    return run_fetch(argc - 1, argv + 1);
  }
  if (command == "serve") {
    return run_serve(argc - 1, argv + 1);
  }
  if (command == "-h" || command == "--help" || command == "help") {
    print_usage();
    return 0;
  }
  fmt::print(stderr, "kwi: unknown command '{}'\n", command);
  print_usage();
  return 2;
}
