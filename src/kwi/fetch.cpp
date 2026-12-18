// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// kwi fetch: direct-style asynchronous HTTP/1.1 client subcommand.

#include "kwi.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <bitset>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <cxxopts.hpp>
#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

namespace kwi {

namespace {

namespace http = kiwaii::http;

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

/// Removes "." and ".." segments from an absolute path (RFC 3986 section 5.2.4).
std::string remove_dot_segments(std::string_view input) {
  std::string output;
  while (!input.empty()) {
    if (input.starts_with("../")) {
      input.remove_prefix(3);
    } else if (input.starts_with("./")) {
      input.remove_prefix(2);
    } else if (input.starts_with("/./")) {
      input.remove_prefix(2);
    } else if (input == "/.") {
      input = "/";
    } else if (input.starts_with("/../")) {
      input.remove_prefix(3);
      const auto slash = output.rfind('/');
      if (slash == std::string::npos) {
        output.clear();
      } else {
        output.erase(slash);
      }
    } else if (input == "/..") {
      input = "/";
      const auto slash = output.rfind('/');
      if (slash == std::string::npos) {
        output.clear();
      } else {
        output.erase(slash);
      }
    } else if (input == "." || input == "..") {
      input = {};
    } else {
      const auto next = input.find('/', 1);
      const std::string_view segment = next == std::string_view::npos ? input : input.substr(0, next);
      output.append(segment.data(), segment.size());
      input.remove_prefix(segment.size());
    }
  }
  return output;
}

/// True when a and b share scheme, host and port (same origin).
bool same_origin(const http::Url& a, const http::Url& b) {
  return a.scheme == b.scheme && a.host == b.host && a.port == b.port;
}

/// Resolves a Location header value against the current URL (RFC 3986 section
/// 5.2): absolute, network-path ("//host"), root-relative, query-only and
/// relative references are all supported, and dot segments are removed.
std::optional<http::Url> resolve_location(const http::Url& current, std::string_view location,
                                          std::pmr::memory_resource* resource) {
  if (location.empty()) {
    return std::nullopt;
  }
  const auto hash = location.find('#');
  if (hash != std::string_view::npos) {
    location = location.substr(0, hash);
  }
  const auto scheme_sep = location.find("://");
  const auto first_slash = location.find('/');
  if (scheme_sep != std::string_view::npos && (first_slash == std::string_view::npos || scheme_sep < first_slash)) {
    auto parsed = http::parse_url(location, resource);
    if (parsed.has_value()) {
      return *parsed;
    }
    return std::nullopt;
  }
  if (location.starts_with("//")) {
    std::string absolute{std::string_view{current.scheme}};
    absolute += ':';
    absolute.append(location.data(), location.size());
    auto parsed = http::parse_url(absolute, resource);
    if (parsed.has_value()) {
      return *parsed;
    }
    return std::nullopt;
  }
  const auto question = location.find('?');
  const std::string_view location_path = question == std::string_view::npos ? location : location.substr(0, question);
  const std::string_view location_query =
      question == std::string_view::npos ? std::string_view{} : location.substr(question + 1);
  const auto current_question = std::string_view{current.target}.find('?');
  const std::string_view current_path = current_question == std::string_view::npos
                                            ? std::string_view{current.target}
                                            : std::string_view{current.target}.substr(0, current_question);
  std::string target;
  if (location_path.empty()) {
    // query-only reference: keep the current path, replace the query
    target.assign(current_path.data(), current_path.size());
    target += '?';
    target.append(location_query.data(), location_query.size());
  } else if (location_path.front() == '/') {
    target = remove_dot_segments(location_path);
    if (question != std::string_view::npos) {
      target += '?';
      target.append(location_query.data(), location_query.size());
    }
  } else {
    // relative reference: merge with the current path's directory
    const auto last_slash = current_path.rfind('/');
    std::string merged;
    if (last_slash != std::string_view::npos) {
      merged.append(current_path.data(), last_slash + 1);
    } else {
      merged += '/';
    }
    merged.append(location_path.data(), location_path.size());
    target = remove_dot_segments(merged);
    if (question != std::string_view::npos) {
      target += '?';
      target.append(location_query.data(), location_query.size());
    }
  }
  if (target.empty()) {
    target = "/";
  }
  // the target is concatenated verbatim into the request line: reject control
  // bytes so a malicious Location cannot inject another header or request line
  for (const char c : target) {
    const auto u = static_cast<unsigned char>(c);
    if (u <= 0x20 || u == 0x7F) {
      return std::nullopt;
    }
  }
  http::Url url{resource};
  url.scheme = current.scheme;
  url.host = current.host;
  url.port = current.port;
  url.target.assign(target.data(), target.size());
  return url;
}

/// True for headers that authenticate the caller and must not be forwarded to a
/// different origin on a redirect.
bool is_sensitive_header(std::string_view name) {
  return http::header_name_equals(name, http::header_names::authorization) ||
         http::header_name_equals(name, http::header_names::proxy_authorization) ||
         http::header_name_equals(name, http::header_names::cookie);
}

} // namespace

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
    client_options.compression = fetch_options.compressed();
    client_options.user_agent = fetch_options.user_agent;
    client_options.ca_file = fetch_options.ca_file;
    client_options.verify_peer = fetch_options.verify_peer();
    client_options.request_timeout = fetch_options.timeout;
    client_options.connect_timeout = fetch_options.timeout;
    client_options.total_request_timeout = fetch_options.timeout;
    bool failed = false;
    for (const auto& text : url_texts) {
      auto parsed = http::parse_url(text);
      if (!parsed.has_value()) {
        fmt::print(stderr, "kwi fetch: invalid URL '{}': {}\n", text, describe_error(parsed.error()));
        failed = true;
        continue;
      }
      const http::Url initial_origin = *parsed;
      http::Url current = std::move(*parsed);
      std::optional<http::Method> redirect_method = fetch_options.method;
      bool redirect_has_body = fetch_options.has_body();
      bool redirect_from_stdin = fetch_options.data_from_stdin();
      const bool has_deadline = fetch_options.timeout.count() > 0;
      const auto chain_deadline = has_deadline ? std::chrono::steady_clock::now() + fetch_options.timeout
                                               : std::chrono::steady_clock::time_point{};
      std::uint32_t redirect_count = 0;
      for (;;) {
        std::chrono::milliseconds remaining_timeout = fetch_options.timeout;
        if (has_deadline) {
          remaining_timeout =
              std::chrono::duration_cast<std::chrono::milliseconds>(chain_deadline - std::chrono::steady_clock::now());
          if (remaining_timeout.count() <= 0) {
            failed = true;
            if (!fetch_options.silent()) {
              fmt::print(stderr, "kwi: request failed: timed out\n");
            }
            break;
          }
        }
        http::ClientOptions attempt_options = client_options;
        attempt_options.request_timeout = remaining_timeout;
        attempt_options.connect_timeout = remaining_timeout;
        attempt_options.total_request_timeout = remaining_timeout;
        auto client = http::Client::create(attempt_options);
        if (!client.has_value()) {
          fmt::print(stderr, "kwi fetch: {}\n", describe_error(client.error()));
          failed = true;
          break;
        }
        http::ClientRequestBuilder request;
        if (fetch_options.head()) {
          request.method = http::Method::Head;
        } else if (redirect_method.has_value()) {
          request.method = *redirect_method;
        } else {
          request.method = redirect_has_body ? http::Method::Post : http::Method::Get;
        }
        request.version = http::Version::Http11;
        request.url = current;
        if (redirect_from_stdin) {
          auto source = dojio::BoxPtr<StdinBodySource>::make();
          request.body.emplace<dojio::BoxPtr<http::BodySource>>(std::move(source));
        } else {
          request.body.emplace<std::pmr::string>().assign(fetch_options.data.data(), fetch_options.data.size());
        }
        request.headers.set(http::header_names::user_agent, fetch_options.user_agent);
        request.headers.set(http::header_names::accept, "*/*");
        if (redirect_has_body) {
          request.headers.set(http::header_names::content_type, "application/x-www-form-urlencoded");
        }
        const bool same_origin_as_initial = same_origin(current, initial_origin);
        for (const auto& header : fetch_options.headers) {
          std::string name;
          std::string value;
          if (parse_header_argument(header, name, value)) {
            if (!same_origin_as_initial && is_sensitive_header(name)) {
              continue; // do not forward credentials to a different origin
            }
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
        const bool is_redirect_status =
            status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
        if (fetch_options.location() && redirect_count < fetch_options.max_redirs && is_redirect_status) {
          const auto location = response->header(http::header_names::location);
          if (location.has_value()) {
            const bool drop_body =
                status == 303 || ((status == 301 || status == 302) && request.method == http::Method::Post);
            // A stdin body cannot be replayed; only follow when this redirect drops the body.
            if (!drop_body && redirect_from_stdin) {
              if (!fetch_options.silent()) {
                fmt::print(stderr, "kwi: cannot replay stdin body across redirect\n");
              }
            } else if (auto target = resolve_location(current, *location, std::pmr::get_default_resource());
                       target.has_value()) {
              if (drop_body && request.method != http::Method::Head) {
                redirect_method = http::Method::Get;
                redirect_has_body = false;
                redirect_from_stdin = false;
              }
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

} // namespace kwi
