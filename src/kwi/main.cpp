// kwi: the kiwaii command line tool.
//
//   kwi fetch [curl-style options] URL...   asynchronous HTTP/1.1 client
//   kwi serve [options]                     asynchronous HTTP/1.1 file server
//
// Both subcommands are single-core and fully asynchronous, driven by a
// dojio::RingEngine; fetch resolves hostnames with the kiwaii async DNS
// resolver before connecting.

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <bitset>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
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
namespace dns = kiwaii::dns;

/// Human readable description of an ErrorCode (mirrors dojio::detail::describe).
std::string describe_error(const dojio::ErrorCode& error) {
  if (std::holds_alternative<dojio::Cancelled>(error)) {
    return "operation cancelled";
  }
  return std::get<dojio::IoError>(error).message();
}

std::string to_lower(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (const char c : text) {
    out.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c);
  }
  return out;
}

// ---------------------------------------------------------------------------
// kwi fetch
// ---------------------------------------------------------------------------

struct FetchOptions {
  /// Flag bit positions packed in a std::bitset (no multiple bool members).
  static constexpr std::size_t k_head = 0;
  static constexpr std::size_t k_include = 1;
  static constexpr std::size_t k_location = 2;
  static constexpr std::size_t k_verbose = 3;
  static constexpr std::size_t k_silent = 4;
  static constexpr std::size_t k_compressed = 5;
  static constexpr std::size_t k_verify_peer = 6;
  using Flags = std::bitset<7>;

  std::optional<http::Method> method;
  std::vector<std::string> headers;
  std::string data;
  std::string output;
  std::string ca_file;
  std::string user_agent = "kwi/0.1";
  std::uint32_t max_redirs = 20;
  std::chrono::milliseconds timeout{30000};
  /// Packed option flags; compression and peer verification are on by default.
  Flags flags{(1ULL << k_compressed) | (1ULL << k_verify_peer)};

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

/// Splits "Name: value" into a header pair; returns false when malformed.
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

/// Writes bytes to stdout or to the file named by output (using libfmt for output).
bool write_output(const std::string& output, std::string_view data) {
  if (output.empty() || output == "-") {
    fmt::print("{}", data);
    return true;
  }
  std::FILE* file = std::fopen(output.c_str(), "wb"); // C API boundary
  if (file == nullptr) {
    fmt::print(stderr, "kwi: cannot open '{}': {}\n", output, std::strerror(errno));
    return false;
  }
  fmt::print(file, "{}", data);
  std::fclose(file); // C API boundary
  return true;
}

/// Drives the fetch of one or more URLs on a single engine, resolving hosts with
/// the async DNS resolver and optionally following redirects. The fetcher is
/// held through a dojio::SharedValue so every reactor callback captures it by
/// value (never a bare `this`).
class Fetcher {
public:
  /// Shared owner of a Fetcher, captured by every reactor callback.
  using Ptr = dojio::SharedValue<Fetcher>;

  Fetcher(dojio::RingEngine& engine, dns::Resolver& resolver, const FetchOptions& options, std::vector<http::Url> urls)
      : engine_(engine), resolver_(resolver), options_(options), urls_(std::move(urls)) {}

  void run(const Ptr& self) {
    start_next(self);
    engine_.process(dojio::RingEngine::ProcessMode::Forever);
  }

  [[nodiscard]] bool failed() const { return failed_; }

private:
  void start_next(const Ptr& self) {
    if (index_ >= urls_.size()) {
      engine_.request_stop();
      return;
    }
    current_ = urls_[index_];
    resolve_current(self);
  }

  void resolve_current(const Ptr& self) {
    // an IP literal needs no DNS query
    if (auto literal = dojio::Ipv4Endpoint::parse(current_.host, current_.port); literal.has_value()) {
      connect_current(self, *literal);
      return;
    }
    if (options_.verbose()) {
      fmt::print(stderr, "* resolving {}:{}\n", current_.host, current_.port);
    }
    dns::submit(engine_, resolver_, dns::prepare_resolve(current_.host, dns::RecordType::A),
                [self](dojio::RingEngine&, dojio::Result<std::vector<dns::ResourceRecord>> result) {
                  self->on_resolved(self, std::move(result));
                });
  }

  void on_resolved(const Ptr& self, dojio::Result<std::vector<dns::ResourceRecord>> result) {
    if (!result.has_value()) {
      report_error(fmt::format("could not resolve {}: {}", current_.host, describe_error(result.error())));
      advance(self);
      return;
    }
    const dns::ResourceRecord* address = nullptr;
    for (const auto& record : *result) {
      if (record.type == dns::RecordType::A) {
        address = &record;
        break;
      }
    }
    if (address == nullptr) {
      report_error(fmt::format("no A record for {}", current_.host));
      advance(self);
      return;
    }
    connect_current(self, dojio::Ipv4Endpoint{address->ipv4, current_.port});
  }

  void connect_current(const Ptr& self, dojio::Ipv4Endpoint endpoint) {
    client_ = std::make_unique<http::HttpClient>(engine_, client_options());
    if (options_.verbose()) {
      fmt::print(stderr, "* connecting to {}\n", http::ipv4_to_string(endpoint.address));
    }
    client_->connect(endpoint,
                     kiwaii::detail::make_callback<dojio::Result<void>>(
                         std::pmr::get_default_resource(), [self](dojio::RingEngine&, dojio::Result<void> result) {
                           self->on_connected(self, std::move(result));
                         }));
  }

  void on_connected(const Ptr& self, dojio::Result<void> result) {
    if (!result.has_value()) {
      report_error(fmt::format("connect failed: {}", describe_error(result.error())));
      advance(self);
      return;
    }
    send_request(self);
  }

  void send_request(const Ptr& self) {
    http::Request request;
    if (options_.head()) {
      request.method = http::Method::Head;
    } else if (options_.method.has_value()) {
      request.method = *options_.method; // curl -X, validated when parsing the options
    } else {
      request.method = options_.data.empty() ? http::Method::Get : http::Method::Post;
    }
    request.target = current_.target;
    request.body = options_.data;
    const std::uint16_t default_port = current_.is_tls() ? 443 : 80;
    const std::string host_header =
        current_.port == default_port ? std::string{current_.host} : fmt::format("{}:{}", current_.host, current_.port);
    request.headers.set("host", host_header);
    request.headers.set("user-agent", options_.user_agent);
    request.headers.set("accept", "*/*");
    if (!options_.data.empty()) {
      request.headers.set("content-type", "application/x-www-form-urlencoded");
    }
    for (const auto& header : options_.headers) {
      std::string name;
      std::string value;
      if (parse_header_argument(header, name, value)) {
        request.headers.set(name, value);
      } else if (!options_.silent()) {
        fmt::print(stderr, "kwi: ignoring malformed header '{}'\n", header);
      }
    }
    if (options_.verbose()) {
      fmt::print(stderr, "* {} {}\n", http::to_string(request.method), request.target);
    }
    client_->request(std::move(request), kiwaii::detail::make_callback<dojio::Result<http::Response>>(
                                             std::pmr::get_default_resource(),
                                             [self](dojio::RingEngine&, dojio::Result<http::Response> result) {
                                               self->on_response(self, std::move(result));
                                             }));
  }

  void on_response(const Ptr& self, dojio::Result<http::Response> result) {
    if (!result.has_value()) {
      report_error(fmt::format("request failed: {}", describe_error(result.error())));
      advance(self);
      return;
    }
    handle_response(self, std::move(*result));
  }

  void handle_response(const Ptr& self, http::Response response) {
    const std::uint16_t status = http::value(response.status);
    if (options_.location() && redirect_count_ < options_.max_redirs && status >= 300 && status < 400) {
      const auto location = response.header("location");
      if (location.has_value()) {
        if (auto target = resolve_location(*location); target.has_value()) {
          redirect_count_ += 1;
          if (options_.verbose()) {
            fmt::print(stderr, "* redirect -> {}\n", target->host + target->target);
          }
          current_ = *target;
          if (client_) {
            client_->close();
          }
          client_.reset();
          resolve_current(self);
          return;
        }
      }
    }
    emit(response, status);
    advance(self);
  }

  std::optional<http::Url> resolve_location(std::string_view location) const {
    if (location.starts_with("http://") || location.starts_with("https://")) {
      auto parsed = http::parse_url(location);
      if (parsed.has_value()) {
        return *parsed;
      }
      return std::nullopt;
    }
    if (!location.empty() && location.front() == '/') {
      http::Url url = current_;
      url.target = std::string{location};
      return url;
    }
    return std::nullopt; // relative redirects are not followed
  }

  void emit(const http::Response& response, std::uint16_t status) {
    std::string out;
    if (options_.include() || options_.head()) {
      out +=
          fmt::format("{} {} {}\r\n", http::to_string(response.version), status, http::reason_phrase(response.status));
      for (const auto& [name, value, hash] : response.headers) {
        (void)hash;
        out += fmt::format("{}: {}\r\n", name, value);
      }
      out += "\r\n";
    }
    if (!options_.head()) {
      out += response.body;
    }
    // -s only silences progress / error messages, not the response body
    static_cast<void>(write_output(options_.output, out));
  }

  void report_error(const std::string& message) {
    failed_ = true;
    if (!options_.silent()) {
      fmt::print(stderr, "kwi: {}\n", message);
    }
  }

  void advance(const Ptr& self) {
    if (client_) {
      client_->close();
    }
    client_.reset();
    redirect_count_ = 0;
    index_ += 1;
    start_next(self);
  }

  http::ClientOptions client_options() const {
    http::ClientOptions options;
    options.timeout = options_.timeout;
    options.set_compression(options_.compressed());
    options.user_agent = options_.user_agent;
    options.set_tls(current_.is_tls());
    options.server_name = current_.host; // SNI + certificate host name
    options.ca_file = options_.ca_file;
    options.set_verify_peer(options_.verify_peer());
    return options;
  }

  dojio::RingEngine& engine_;
  dns::Resolver& resolver_;
  const FetchOptions& options_;
  std::vector<http::Url> urls_;
  std::uint64_t index_ = 0;
  std::uint32_t redirect_count_ = 0;
  http::Url current_;
  std::unique_ptr<http::HttpClient> client_;
  bool failed_ = false;
};

int run_fetch(int argc, char** argv) {
  cxxopts::Options options("kwi fetch", "Asynchronous HTTP/1.1 client");
  // clang-format off
  options.add_options()
      ("X,request", "HTTP method to use", cxxopts::value<std::string>())
      ("H,header", "Pass a custom header to the server", cxxopts::value<std::vector<std::string>>())
      ("d,data", "HTTP body to send", cxxopts::value<std::string>())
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
  fetch_options.data = result.count("data") != 0U ? result["data"].as<std::string>() : std::string{};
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

  std::vector<http::Url> urls;
  for (const auto& text : result["url"].as<std::vector<std::string>>()) {
    auto url = http::parse_url(text);
    if (!url.has_value()) {
      fmt::print(stderr, "kwi fetch: invalid URL '{}': {}\n", text, describe_error(url.error()));
      return 2;
    }
    urls.push_back(std::move(*url));
  }

  auto engine = dojio::RingEngine::create(dojio::RingEngineOptions{.entries = 256});
  if (!engine.has_value()) {
    fmt::print(stderr, "kwi fetch: {}\n", engine.error().message);
    return 1;
  }
  auto resolver = dns::Resolver::create(**engine);
  if (!resolver.has_value()) {
    fmt::print(stderr, "kwi fetch: {}\n", resolver.error().message);
    return 1;
  }

  dojio::SharedValue<Fetcher> fetcher = dojio::SharedValue<Fetcher>::make_with_allocator(
      std::pmr::new_delete_resource(), **engine, *resolver, fetch_options, std::move(urls));
  fetcher->run(fetcher);
  return fetcher->failed() ? 1 : 0;
}

// ---------------------------------------------------------------------------
// kwi serve
// ---------------------------------------------------------------------------

struct ServeOptions {
  std::uint16_t port = 8080;
  std::string bind = "0.0.0.0";
  std::string directory = ".";
  std::uint32_t threads = 1;
  /// Flag bit positions packed in a std::bitset (no multiple bool members).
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

/// Maps a file extension to a Content-Type.
std::string_view content_type_for(std::string_view path) {
  const auto dot = path.rfind('.');
  if (dot == std::string_view::npos) {
    return "application/octet-stream";
  }
  const std::string extension = to_lower(path.substr(dot));
  if (extension == ".html" || extension == ".htm") {
    return "text/html; charset=utf-8";
  }
  if (extension == ".css") {
    return "text/css; charset=utf-8";
  }
  if (extension == ".js") {
    return "text/javascript; charset=utf-8";
  }
  if (extension == ".json") {
    return "application/json";
  }
  if (extension == ".txt" || extension == ".md") {
    return "text/plain; charset=utf-8";
  }
  if (extension == ".png") {
    return "image/png";
  }
  if (extension == ".jpg" || extension == ".jpeg") {
    return "image/jpeg";
  }
  if (extension == ".gif") {
    return "image/gif";
  }
  if (extension == ".svg") {
    return "image/svg+xml";
  }
  if (extension == ".pdf") {
    return "application/pdf";
  }
  if (extension == ".wasm") {
    return "application/wasm";
  }
  return "application/octet-stream";
}

/// Reads a whole file with pread(2); false on any error.
bool read_file(const std::string& path, std::string& out) {
  const std::int32_t fd = static_cast<std::int32_t>(::open(path.c_str(), O_RDONLY | O_CLOEXEC)); // C API boundary
  if (fd < 0) {
    return false;
  }
  struct stat info {};
  if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) { // C API boundary
    ::close(fd);                                           // C API boundary
    return false;
  }
  out.resize(static_cast<std::size_t>(info.st_size));
  std::uint64_t offset = 0;
  while (offset < static_cast<std::uint64_t>(out.size())) {
    const ssize_t n =
        ::pread(fd, out.data() + static_cast<std::ptrdiff_t>(offset), out.size() - static_cast<std::size_t>(offset),
                static_cast<off_t>(offset)); // C API boundary
    if (n <= 0) {
      ::close(fd); // C API boundary
      return false;
    }
    offset += static_cast<std::uint64_t>(n);
  }
  ::close(fd); // C API boundary
  return true;
}

/// Resolves a request target against the document root, rejecting traversal.
/// Returns nullopt when the path escapes the root.
std::optional<std::string> safe_path(const std::string& root, std::string_view target) {
  std::string relative;
  std::uint64_t i = 0;
  while (i < static_cast<std::uint64_t>(target.size())) {
    while (i < static_cast<std::uint64_t>(target.size()) && target[static_cast<std::size_t>(i)] == '/') {
      i += 1;
    }
    const std::uint64_t start = i;
    while (i < static_cast<std::uint64_t>(target.size()) && target[static_cast<std::size_t>(i)] != '/') {
      i += 1;
    }
    const std::string_view segment =
        target.substr(static_cast<std::size_t>(start), static_cast<std::size_t>(i - start));
    if (segment.empty() || segment == ".") {
      continue;
    }
    if (segment == "..") {
      return std::nullopt;
    }
    relative += "/";
    relative += segment;
  }
  return root + relative;
}

bool is_directory(const std::string& path) {
  struct stat info {};
  return ::stat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode); // C API boundary
}

void serve_handler(const ServeOptions& options, const http::Request& request, http::Response& response) {
  if (request.method != http::Method::Get && request.method != http::Method::Head) {
    response = http::Response::make(http::Status::MethodNotAllowed, "method not allowed\n");
    response.headers.set("allow", "GET, HEAD");
    return;
  }
  auto path = safe_path(options.directory, request.path());
  if (!path.has_value()) {
    response = http::Response::make(http::Status::Forbidden, "forbidden\n");
    return;
  }
  std::string resolved = *path;
  if (is_directory(resolved)) {
    if (!resolved.empty() && resolved.back() != '/') {
      resolved += "/";
    }
    resolved += "index.html";
  }
  std::string body;
  if (!read_file(resolved, body)) {
    response = http::Response::make(http::Status::NotFound, "not found\n");
    return;
  }
  if (options.verbose()) {
    fmt::print(stderr, "{} {} -> {}\n", http::to_string(request.method), request.target, resolved);
  }
  response = http::Response::make(http::Status::Ok, std::move(body), content_type_for(resolved));
}

/// Re-arms the SIGINT watchdog until g_stop_requested is set, then stops the
/// server. A free function (not a std::function) so the recursive dojio timer
/// callback stays a plain lambda and captures only a value (a server handle),
/// never a pointer or a reference (dojio rule #1).
void arm_watchdog(dojio::RingEngine& engine, const http::HttpServer& server) {
  engine.submit(dojio::Timer{std::chrono::milliseconds{200}},
                [handle = server.share()](dojio::RingEngine& ring, dojio::Result<dojio::TimeoutResult>) {
                  if (g_stop_requested.load()) {
                    handle.stop();
                    return;
                  }
                  arm_watchdog(ring, handle);
                });
}

/// Runs one engine thread: one HttpServer, one watchdog timer to honor SIGINT.
void serve_thread(const ServeOptions& options, dojio::Ipv4Endpoint endpoint, std::atomic<bool>& started,
                  std::atomic<std::uint16_t>& bound_port) {
  auto engine = dojio::RingEngine::create(dojio::RingEngineOptions{.entries = 1024});
  if (!engine.has_value()) {
    fmt::print(stderr, "kwi serve: {}\n", engine.error().message);
    started.store(true);
    return;
  }
  http::ServerOptions server_options;
  server_options.set_reuse_port(options.reuse_port());
  http::HttpServer server{**engine, endpoint, std::move(server_options)};
  if (!server.start()) {
    started.store(true);
    return;
  }
  bound_port.store(server.port());
  started.store(true);

  submit(**engine, server,
         http::prepare_accept([options](dojio::RingEngine& ring, http::ResponseSlot slot, const http::Request& req) {
           http::Response response;
           serve_handler(options, req, response);
           submit(ring, slot, http::prepare_reply(std::move(response)), [](dojio::RingEngine&, dojio::Result<void>) {});
         }),
         [](dojio::RingEngine&, dojio::Result<void>) {});

  arm_watchdog(**engine, server);
  (**engine).process(dojio::RingEngine::ProcessMode::Forever);
}

int run_serve(int argc, char** argv) {
  cxxopts::Options options("kwi serve", "Asynchronous HTTP/1.1 file server");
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

  struct sigaction action {};
  action.sa_handler = handle_sigint;
  ::sigaction(SIGINT, &action, nullptr);  // C API boundary
  ::sigaction(SIGTERM, &action, nullptr); // C API boundary

  // One RingEngine per thread (share-nothing): every engine is only ever touched
  // from its own thread. The threads communicate through these atomics, never
  // through RingEngine calls (dojio rule #3).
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
  fmt::print("kwi: kiwaii asynchronous HTTP/1.1 tool\n\n"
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
