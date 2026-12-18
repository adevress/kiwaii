// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/dns/name.hpp>
#include <kiwaii/dns/resolv_conf.hpp>
#include <kiwaii/dns/resolver.hpp>
#include <kiwaii/http/client.hpp>

namespace dns = kiwaii::dns;
namespace http = kiwaii::http;

namespace {

void put_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
  out.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

void put_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xFF));
  out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFF));
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
  out.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

/// Builds a NOERROR response echoing the question and adding one A record.
std::vector<std::uint8_t> a_response(const std::vector<std::uint8_t>& query, std::uint32_t ip_host,
                                     std::uint32_t ttl = 60) {
  std::vector<std::uint8_t> out;
  out.push_back(query[0]);
  out.push_back(query[1]);
  put_u16(out, 0x8180);
  put_u16(out, 1);
  put_u16(out, 1);
  put_u16(out, 0);
  put_u16(out, 0);
  out.insert(out.end(), query.begin() + 12, query.end()); // echo the question
  put_u16(out, 0xC00C);                                   // pointer to the question name
  put_u16(out, 1);                                        // A
  put_u16(out, 1);                                        // IN
  put_u32(out, ttl);                                      // TTL
  put_u16(out, 4);
  out.push_back(static_cast<std::uint8_t>((ip_host >> 24) & 0xFF));
  out.push_back(static_cast<std::uint8_t>((ip_host >> 16) & 0xFF));
  out.push_back(static_cast<std::uint8_t>((ip_host >> 8) & 0xFF));
  out.push_back(static_cast<std::uint8_t>(ip_host & 0xFF));
  return out;
}

/// A truncated (TC set, no answer) response, to trigger the TCP fallback.
std::vector<std::uint8_t> truncated_response(const std::vector<std::uint8_t>& query) {
  std::vector<std::uint8_t> out;
  out.push_back(query[0]);
  out.push_back(query[1]);
  put_u16(out, 0x8380); // QR | TC | RD | RA
  put_u16(out, 1);
  put_u16(out, 0);
  put_u16(out, 0);
  put_u16(out, 0);
  out.insert(out.end(), query.begin() + 12, query.end());
  return out;
}

/// Blocking UDP DNS server in its own thread; an empty handler result sends no reply.
template <class Handler> struct RawUdpDnsServer {
  std::int32_t fd = -1;
  std::uint16_t port = 0;
  std::thread thread;
  std::atomic<bool> stopping{false};
  Handler handler;

  explicit RawUdpDnsServer(Handler h) : handler(std::move(h)) {}

  void start(std::uint16_t bind_port = 0) {
    fd = static_cast<std::int32_t>(::socket(AF_INET, SOCK_DGRAM, 0)); // C API boundary
    const std::int32_t one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 100 * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, static_cast<socklen_t>(sizeof(tv))); // C API boundary
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);                                              // C API boundary
    addr.sin_port = htons(bind_port);                                                           // C API boundary
    ::bind(fd, reinterpret_cast<const sockaddr*>(&addr), static_cast<socklen_t>(sizeof(addr))); // C API boundary
    socklen_t len = static_cast<socklen_t>(sizeof(addr));
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len); // C API boundary
    port = static_cast<std::uint16_t>(ntohs(addr.sin_port));
    thread = std::thread([this] {
      std::vector<std::uint8_t> buffer(4096);
      while (!stopping.load()) {
        sockaddr_in from{};
        socklen_t from_len = static_cast<socklen_t>(sizeof(from));
        const ssize_t n = ::recvfrom(fd, buffer.data(), buffer.size(), 0, reinterpret_cast<sockaddr*>(&from),
                                     &from_len); // C API boundary
        if (n <= 0) {
          continue;
        }
        const std::vector<std::uint8_t> query(buffer.begin(), buffer.begin() + n);
        const auto response = handler(query);
        if (!response.empty()) {
          ::sendto(fd, response.data(), response.size(), 0, reinterpret_cast<const sockaddr*>(&from),
                   from_len); // C API boundary
        }
      }
    });
  }

  void stop() {
    stopping.store(true);
    if (thread.joinable()) {
      thread.join();
    }
    if (fd >= 0) {
      ::close(fd); // C API boundary
      fd = -1;
    }
  }

  ~RawUdpDnsServer() { stop(); }
  RawUdpDnsServer(const RawUdpDnsServer&) = delete;
  RawUdpDnsServer& operator=(const RawUdpDnsServer&) = delete;
};
template <class Handler> RawUdpDnsServer(Handler) -> RawUdpDnsServer<Handler>;

/// Blocking TCP DNS server (length-prefixed messages) in its own thread.
template <class Handler> struct RawTcpDnsServer {
  std::int32_t lfd = -1;
  std::uint16_t port = 0;
  std::thread thread;
  std::atomic<bool> stopping{false};
  Handler handler;

  explicit RawTcpDnsServer(Handler h) : handler(std::move(h)) {}

  void start() {
    lfd = static_cast<std::int32_t>(::socket(AF_INET, SOCK_STREAM, 0)); // C API boundary
    const std::int32_t one = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 100 * 1000;
    ::setsockopt(lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, static_cast<socklen_t>(sizeof(tv))); // C API boundary
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);                                               // C API boundary
    addr.sin_port = 0;                                                                           // C API boundary
    ::bind(lfd, reinterpret_cast<const sockaddr*>(&addr), static_cast<socklen_t>(sizeof(addr))); // C API boundary
    socklen_t len = static_cast<socklen_t>(sizeof(addr));
    ::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &len); // C API boundary
    port = static_cast<std::uint16_t>(ntohs(addr.sin_port));
    ::listen(lfd, 8); // C API boundary
    thread = std::thread([this] {
      while (!stopping.load()) {
        const std::int32_t cfd = static_cast<std::int32_t>(::accept(lfd, nullptr, nullptr)); // C API boundary
        if (cfd < 0) {
          continue;
        }
        std::array<std::uint8_t, 2> length_bytes{};
        if (::recv(cfd, length_bytes.data(), 2, MSG_WAITALL) == 2) { // C API boundary
          const std::uint64_t length =
              (static_cast<std::uint64_t>(length_bytes[0]) << 8) | static_cast<std::uint64_t>(length_bytes[1]);
          std::vector<std::uint8_t> query(static_cast<std::size_t>(length));
          if (::recv(cfd, query.data(), query.size(), MSG_WAITALL) == static_cast<ssize_t>(length)) { // C API boundary
            const auto response = handler(query);
            if (!response.empty()) {
              std::vector<std::uint8_t> framed;
              put_u16(framed, static_cast<std::uint16_t>(response.size()));
              framed.insert(framed.end(), response.begin(), response.end());
              static_cast<void>(::send(cfd, framed.data(), framed.size(), MSG_NOSIGNAL)); // C API boundary
            }
          }
        }
        ::close(cfd); // C API boundary
      }
    });
  }

  void stop() {
    stopping.store(true);
    if (lfd >= 0) {
      ::shutdown(lfd, SHUT_RDWR); // C API boundary
      ::close(lfd);               // C API boundary
      lfd = -1;
    }
    if (thread.joinable()) {
      thread.join();
    }
  }

  ~RawTcpDnsServer() { stop(); }
  RawTcpDnsServer(const RawTcpDnsServer&) = delete;
  RawTcpDnsServer& operator=(const RawTcpDnsServer&) = delete;
};
template <class Handler> RawTcpDnsServer(Handler) -> RawTcpDnsServer<Handler>;

dns::ResolverOptions loopback_options(std::uint16_t port,
                                      std::chrono::milliseconds timeout = std::chrono::milliseconds{500}) {
  dns::ResolverOptions options;
  options.client.nameservers = {dojio::Ipv4Endpoint::loopback(port)};
  options.client.timeout = timeout;
  options.client.attempts = 1;
  return options;
}

/// Presentation-form QNAME of a DNS query message (the question starts right
/// after the 12-byte header).
std::optional<std::string> query_name(const std::vector<std::uint8_t>& query) {
  if (query.size() < 12U) {
    return std::nullopt;
  }
  std::uint64_t offset = 12;
  auto name = dns::decode_name(std::span<const std::uint8_t>(query.data(), query.size()), offset);
  if (!name.has_value()) {
    return std::nullopt;
  }
  return *name;
}

/// Runs fn on a fresh effio scheduler with a small io_uring ring.
template <class Fn> auto run_fiber(Fn&& fn) {
  return dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 256}}, std::forward<Fn>(fn));
}

/// Resolves name through a freshly created resolver inside a fiber.
std::optional<dojio::Result<std::vector<dns::ResourceRecord>>>
run_resolve(const dns::ResolverOptions& options, std::string_view name, dns::RecordType type) {
  auto run = run_fiber([&]() -> dojio::Result<std::vector<dns::ResourceRecord>> {
    auto resolver = dns::Resolver::create(options);
    if (!resolver.has_value()) {
      return tl::unexpected(resolver.error());
    }
    return resolver->resolve(name, type);
  });
  REQUIRE(run.has_value());
  return std::move(*run);
}

} // namespace

TEST_CASE("dns resolv.conf: parses nameservers, search and options") {
  const std::string text = "# a comment\n"
                           "nameserver 1.1.1.1\n"
                           "nameserver 8.8.8.8 ; inline\n"
                           "search example.com corp.example.com\n"
                           "options timeout:3 attempts:5\n";
  const auto conf = dns::parse_resolv_conf(text);
  REQUIRE(conf.has_value());
  REQUIRE(conf->nameservers.size() == 2);
  CHECK(conf->nameservers[0].address == "1.1.1.1");
  CHECK(conf->nameservers[1].address == "8.8.8.8");
  REQUIRE(conf->search.size() == 2);
  CHECK(conf->search[0] == "example.com");
  CHECK(conf->search[1] == "corp.example.com");
  CHECK(conf->timeout_ms == 3000);
  CHECK(conf->attempts == 5);
}

TEST_CASE("dns client: validates options and rejects an invalid name without I/O") {
  auto bad = dns::Client::create([] {
    dns::ClientOptions options;
    options.nameservers = {dojio::Ipv4Endpoint::loopback(53)};
    options.timeout = std::chrono::milliseconds{0};
    return options;
  }());
  CHECK_FALSE(bad.has_value());

  auto run = run_fiber([]() -> dojio::Result<dns::Message> {
    dns::ClientOptions options;
    options.nameservers = {dojio::Ipv4Endpoint::loopback(1)};
    auto client = dns::Client::create(options);
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->query("bad..name", dns::RecordType::A);
  });
  REQUIRE(run.has_value());
  CHECK_FALSE(run->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(run->error()));
  CHECK(std::get<dojio::IoError>(run->error()).value == -EINVAL);
}

TEST_CASE("dns client: rejects a spoofed response id/question") {
  RawUdpDnsServer server{[](const std::vector<std::uint8_t>& query) {
    auto response = a_response(query, 0x01020304u);
    response[0] = static_cast<std::uint8_t>(response[0] ^ 0xFFU); // wrong transaction id
    return response;
  }};
  server.start();
  const auto result =
      run_resolve(loopback_options(server.port, std::chrono::milliseconds{150}), "example.com", dns::RecordType::A);
  REQUIRE(result.has_value());
  CHECK_FALSE(result->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(result->error()));
  CHECK(std::get<dojio::IoError>(result->error()).value == -EBADMSG);
  server.stop();
}

/// Builds an A response that echoes the question with its name lowercased, as
/// a server (or spoofer) that has not seen the randomized query capitalization
/// would.
std::vector<std::uint8_t> lowercased_question_a_response(const std::vector<std::uint8_t>& query, std::uint32_t ip) {
  std::vector<std::uint8_t> response = a_response(query, ip);
  std::uint64_t pos = 12;
  while (pos < response.size()) {
    const std::uint8_t len = response[static_cast<std::size_t>(pos)];
    if (len == 0) {
      break;
    }
    for (std::uint64_t i = 1; i <= len && pos + i < response.size(); i += 1) {
      char& c = reinterpret_cast<char&>(response[static_cast<std::size_t>(pos + i)]);
      if (c >= 'A' && c <= 'Z') {
        c = static_cast<char>(c + ('a' - 'A'));
      }
    }
    pos += 1U + len;
  }
  return response;
}

TEST_CASE("dns client: randomized query case is echoed and enforced (0x20)") {
  const std::string name = "abcdefghijklmnopqrstuvwxyz.example.com";
  RawUdpDnsServer server{
      [](const std::vector<std::uint8_t>& query) { return lowercased_question_a_response(query, 0x01020304u); }};
  server.start();
  const auto result =
      run_resolve(loopback_options(server.port, std::chrono::milliseconds{150}), name, dns::RecordType::A);
  REQUIRE(result.has_value());
  CHECK_FALSE(result->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(result->error()));
  CHECK(std::get<dojio::IoError>(result->error()).value == -EBADMSG);
  server.stop();
}

TEST_CASE("dns client: case randomization can be disabled for case-normalizing servers") {
  const std::string name = "abcdefghijklmnopqrstuvwxyz.example.com";
  RawUdpDnsServer server{
      [](const std::vector<std::uint8_t>& query) { return lowercased_question_a_response(query, 0x01020304u); }};
  server.start();
  auto options = loopback_options(server.port, std::chrono::milliseconds{500});
  options.client.case_randomization = false;
  const auto result = run_resolve(options, name, dns::RecordType::A);
  REQUIRE(result.has_value());
  CHECK(result->has_value());
  server.stop();
}

TEST_CASE("dns resolver: resolves an A record over UDP") {
  RawUdpDnsServer server{[](const std::vector<std::uint8_t>& query) { return a_response(query, 0x5DB8D822u); }};
  server.start();

  const auto result = run_resolve(loopback_options(server.port), "example.com", dns::RecordType::A);
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  REQUIRE(result->value().size() == 1);
  CHECK(result->value()[0].type == dns::RecordType::A);
  const auto* a = std::get_if<dns::ARecord>(&result->value()[0].data);
  REQUIRE(a != nullptr);
  CHECK(dns::ipv4_to_string(a->address) == "93.184.216.34");
  server.stop();
}

TEST_CASE("dns resolver: falls back to TCP when the UDP response is truncated") {
  RawTcpDnsServer tcp{[](const std::vector<std::uint8_t>& query) { return a_response(query, 0x01020304u); }};
  tcp.start();
  RawUdpDnsServer udp{[](const std::vector<std::uint8_t>& query) { return truncated_response(query); }};
  udp.start(tcp.port);

  const auto result = run_resolve(loopback_options(tcp.port), "example.com", dns::RecordType::A);
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  REQUIRE(result->value().size() == 1);
  const auto* a = std::get_if<dns::ARecord>(&result->value()[0].data);
  REQUIRE(a != nullptr);
  CHECK(dns::ipv4_to_string(a->address) == "1.2.3.4");
  udp.stop();
  tcp.stop();
}

TEST_CASE("dns resolver: a silent server yields a timeout error") {
  RawUdpDnsServer server{[](const std::vector<std::uint8_t>&) { return std::vector<std::uint8_t>{}; }};
  server.start();

  auto options = loopback_options(server.port, std::chrono::milliseconds{100});
  options.client.total_timeout = std::chrono::milliseconds{0};
  const auto result = run_resolve(options, "example.com", dns::RecordType::A);
  REQUIRE(result.has_value());
  REQUIRE_FALSE(result->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(result->error()));
  CHECK(std::get<dojio::IoError>(result->error()).value == -ETIMEDOUT);
  server.stop();
}

TEST_CASE("dns client: retries rebuild and validate the query") {
  std::atomic<std::uint64_t> queries{0};
  RawUdpDnsServer server{[&](const std::vector<std::uint8_t>& query) {
    if (queries.fetch_add(1) == 0U) {
      return std::vector<std::uint8_t>{};
    }
    return a_response(query, 0x01020304u);
  }};
  server.start();

  auto options = loopback_options(server.port, std::chrono::milliseconds{40});
  options.client.attempts = 2;
  options.client.total_timeout = std::chrono::milliseconds{1000};
  const auto result = run_resolve(options, "example.com", dns::RecordType::A);
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  CHECK(queries.load() == 2U);
  server.stop();
}

TEST_CASE("dns resolver: total timeout bounds all attempts") {
  RawUdpDnsServer server{[](const std::vector<std::uint8_t>&) { return std::vector<std::uint8_t>{}; }};
  server.start();

  auto options = loopback_options(server.port, std::chrono::milliseconds{1000});
  options.client.attempts = 2;
  options.client.total_timeout = std::chrono::milliseconds{100};
  const auto started = std::chrono::steady_clock::now();
  const auto result = run_resolve(options, "example.com", dns::RecordType::A);
  const auto elapsed =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
  REQUIRE(result.has_value());
  REQUIRE_FALSE(result->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(result->error()));
  CHECK(std::get<dojio::IoError>(result->error()).value == -ETIMEDOUT);
  CHECK(elapsed < std::chrono::milliseconds{600});
  server.stop();
}

TEST_CASE("dns client: total timeout bounds a standalone query") {
  RawUdpDnsServer server{[](const std::vector<std::uint8_t>&) { return std::vector<std::uint8_t>{}; }};
  server.start();

  auto options = loopback_options(server.port, std::chrono::milliseconds{1000});
  options.client.attempts = 2;
  options.client.total_timeout = std::chrono::milliseconds{100};
  const auto started = std::chrono::steady_clock::now();
  const auto run = run_fiber([&]() -> dojio::Result<dns::Message> {
    auto client = dns::Client::create(options.client);
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->query("example.com", dns::RecordType::A);
  });
  const auto elapsed =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
  REQUIRE(run.has_value());
  REQUIRE_FALSE(run->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(run->error()));
  CHECK(std::get<dojio::IoError>(run->error()).value == -ETIMEDOUT);
  CHECK(elapsed < std::chrono::milliseconds{600});
  server.stop();
}

TEST_CASE("http client: total timeout cancels nested DNS resolution") {
  RawUdpDnsServer server{[](const std::vector<std::uint8_t>&) { return std::vector<std::uint8_t>{}; }};
  server.start();

  http::ClientOptions options;
  options.resolver.client.nameservers = {dojio::Ipv4Endpoint::loopback(server.port)};
  options.resolver.client.timeout = std::chrono::milliseconds{1000};
  options.resolver.client.attempts = 2;
  options.resolver.client.total_timeout = std::chrono::milliseconds{1000};
  options.request_timeout = std::chrono::milliseconds{1000};
  options.total_request_timeout = std::chrono::milliseconds{100};
  http::Url url;
  url.scheme = "http";
  url.host = "example.com";
  url.port = 80;
  url.target = "/";

  const auto started = std::chrono::steady_clock::now();
  const auto run = run_fiber([&]() -> dojio::Result<http::Response> {
    auto client = http::Client::create(options);
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(url);
  });
  const auto elapsed =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
  REQUIRE(run.has_value());
  REQUIRE_FALSE(run->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(run->error()));
  CHECK(std::get<dojio::IoError>(run->error()).value == -ETIMEDOUT);
  CHECK(elapsed < std::chrono::milliseconds{600});
  server.stop();
}

TEST_CASE("dns resolver: an absolute multi-label name is tried before search domains") {
  // Regression: the search list used to be tried first for every relative name,
  // so a wildcard in a local search domain could answer before the real name.
  std::mutex asked_mutex;
  std::vector<std::string> asked;
  RawUdpDnsServer server{[&](const std::vector<std::uint8_t>& query) {
    const auto name = query_name(query);
    const auto normalized = name.has_value() ? dns::normalize_name(*name) : std::string{};
    if (name.has_value()) {
      const std::lock_guard<std::mutex> lock(asked_mutex);
      asked.push_back(normalized);
    }
    // The absolute name answers 1.2.3.4; any search-domain candidate answers
    // 10.10.10.10 so a wrong order shows up in the result as well as `asked`.
    return normalized == "example.com" ? a_response(query, 0x01020304u) : a_response(query, 0x0A0A0A0Au);
  }};
  server.start();

  auto options = loopback_options(server.port);
  options.search = {"corp.example"};
  options.ndots = 1;
  const auto result = run_resolve(options, "example.com", dns::RecordType::A);
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  REQUIRE(result->value().size() == 1U);
  const auto* a = std::get_if<dns::ARecord>(&result->value()[0].data);
  REQUIRE(a != nullptr);
  CHECK(dns::ipv4_to_string(a->address) == "1.2.3.4");
  {
    const std::lock_guard<std::mutex> lock(asked_mutex);
    REQUIRE(asked.size() == 1U);
    CHECK(asked.front() == "example.com");
  }
  server.stop();
}

TEST_CASE("dns resolver: ndots defers the absolute name behind the search list") {
  std::mutex asked_mutex;
  std::vector<std::string> asked;
  RawUdpDnsServer server{[&](const std::vector<std::uint8_t>& query) {
    const auto name = query_name(query);
    const auto normalized = name.has_value() ? dns::normalize_name(*name) : std::string{};
    if (name.has_value()) {
      const std::lock_guard<std::mutex> lock(asked_mutex);
      asked.push_back(normalized);
    }
    return normalized == "example.com.corp.example" ? a_response(query, 0x05060708u) : a_response(query, 0x01020304u);
  }};
  server.start();

  auto options = loopback_options(server.port);
  options.search = {"corp.example"};
  options.ndots = 2; // "example.com" has one dot, below the threshold
  const auto result = run_resolve(options, "example.com", dns::RecordType::A);
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  REQUIRE(result->value().size() == 1U);
  const auto* a = std::get_if<dns::ARecord>(&result->value()[0].data);
  REQUIRE(a != nullptr);
  CHECK(dns::ipv4_to_string(a->address) == "5.6.7.8");
  {
    const std::lock_guard<std::mutex> lock(asked_mutex);
    REQUIRE(asked.size() == 1U);
    CHECK(asked.front() == "example.com.corp.example");
  }
  server.stop();
}

TEST_CASE("dns resolver: a trailing dot disables search domains") {
  std::mutex asked_mutex;
  std::vector<std::string> asked;
  RawUdpDnsServer server{[&](const std::vector<std::uint8_t>& query) {
    const auto name = query_name(query);
    if (name.has_value()) {
      const std::lock_guard<std::mutex> lock(asked_mutex);
      asked.push_back(dns::normalize_name(*name));
    }
    return a_response(query, 0x090A0B0Cu);
  }};
  server.start();

  auto options = loopback_options(server.port);
  options.search = {"corp.example"};
  options.ndots = 5; // must be ignored: the name is already fully qualified
  const auto result = run_resolve(options, "example.com.", dns::RecordType::A);
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  REQUIRE(result->value().size() == 1U);
  const auto* a = std::get_if<dns::ARecord>(&result->value()[0].data);
  REQUIRE(a != nullptr);
  CHECK(dns::ipv4_to_string(a->address) == "9.10.11.12");
  {
    const std::lock_guard<std::mutex> lock(asked_mutex);
    REQUIRE(asked.size() == 1U);
    CHECK(asked.front() == "example.com");
  }
  server.stop();
}

TEST_CASE("dns resolver: a cached answer is served without a second query") {
  std::atomic<std::uint64_t> queries{0};
  RawUdpDnsServer server{[&](const std::vector<std::uint8_t>& query) {
    queries.fetch_add(1);
    return a_response(query, 0x01020304u);
  }};
  server.start();

  auto run = run_fiber([&]() -> dojio::Result<std::uint32_t> {
    auto resolver = dns::Resolver::create(loopback_options(server.port));
    if (!resolver.has_value()) {
      return tl::unexpected(resolver.error());
    }
    const auto first = resolver->resolve("example.com", dns::RecordType::A);
    if (!first.has_value() || first->empty()) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
    }
    const auto second = resolver->resolve("example.com", dns::RecordType::A);
    if (!second.has_value() || second->empty()) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
    }
    const auto* a = std::get_if<dns::ARecord>(&first->front().data);
    if (a == nullptr) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
    }
    return a->address;
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(*run == 0x01020304u);
  CHECK(queries.load() == 1U);
  server.stop();
}

TEST_CASE("dns resolver: byte budget bounds cached answers") {
  for (const std::uint64_t budget : {std::uint64_t{0}, std::uint64_t{1}}) {
    std::atomic<std::uint64_t> queries{0};
    RawUdpDnsServer server{[&](const std::vector<std::uint8_t>& query) {
      queries.fetch_add(1);
      return a_response(query, 0x01020304u);
    }};
    server.start();

    auto options = loopback_options(server.port);
    options.max_cache_bytes = budget;
    auto run = run_fiber([&]() -> bool {
      auto resolver = dns::Resolver::create(options);
      if (!resolver.has_value()) {
        return false;
      }
      const auto first = resolver->resolve("example.com", dns::RecordType::A);
      const auto second = resolver->resolve("example.com", dns::RecordType::A);
      return first.has_value() && second.has_value();
    });
    REQUIRE(run.has_value());
    CHECK(*run);
    CHECK(queries.load() == 2U);
    server.stop();
  }
}

TEST_CASE("dns resolver: lookup_host applies the port and returns endpoints") {
  RawUdpDnsServer server{[](const std::vector<std::uint8_t>& query) { return a_response(query, 0x01020304u); }};
  server.start();
  auto run = run_fiber([&]() -> dojio::Result<std::vector<dojio::IpEndpoint>> {
    auto resolver = dns::Resolver::create(loopback_options(server.port));
    if (!resolver.has_value()) {
      return tl::unexpected(resolver.error());
    }
    return resolver->lookup_host("example.com", 8080);
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  REQUIRE(run->value().size() == 1U);
  REQUIRE(std::holds_alternative<dojio::Ipv4Endpoint>(run->value().front()));
  const auto ep = std::get<dojio::Ipv4Endpoint>(run->value().front());
  CHECK(ep.port == 8080);
  CHECK(ep.address == 0x01020304u);
  server.stop();
}

TEST_CASE("dns resolv.conf: async load reports a missing file and rejects an oversized file") {
  auto run = run_fiber([]() -> dojio::Result<bool> {
    auto missing = dns::load_resolv_conf("/nonexistent/kiwaii/resolv.conf");
    if (missing.has_value()) {
      return false;
    }
    if (!std::holds_alternative<dojio::IoError>(missing.error()) ||
        std::get<dojio::IoError>(missing.error()).value != -ENOENT) {
      return false;
    }
    const std::string path = "/tmp/kiwaii_resolv_big_" + std::to_string(::getpid());
    auto opened = dojio::effio::open(path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644U);
    if (!opened.has_value()) {
      return false;
    }
    const std::string line = "nameserver 1.1.1.1\n";
    std::string content;
    while (content.size() < 300 * 1024) {
      content += line;
    }
    std::uint64_t offset = 0;
    while (offset < content.size()) {
      std::string chunk = content.substr(static_cast<std::size_t>(offset), 4096);
      auto written = dojio::effio::write(opened->fd, std::move(chunk));
      if (!written.has_value() || written->size == 0) {
        break;
      }
      offset += written->size;
    }
    static_cast<void>(dojio::effio::close(opened->fd));
    auto oversized = dns::load_resolv_conf(path);
    static_cast<void>(::unlink(path.c_str())); // C API boundary: test cleanup
    return !oversized.has_value() && std::holds_alternative<dojio::IoError>(oversized.error()) &&
           std::get<dojio::IoError>(oversized.error()).value == -EFBIG;
  });
  REQUIRE(run.has_value());
  REQUIRE(run->has_value());
  CHECK(**run);
}

TEST_CASE("dns resolver: a TTL of zero is not cached") {
  std::atomic<std::uint64_t> queries{0};
  RawUdpDnsServer server{[&](const std::vector<std::uint8_t>& query) {
    queries.fetch_add(1);
    return a_response(query, 0x01020304u, 0);
  }};
  server.start();
  auto run = run_fiber([&]() -> bool {
    auto resolver = dns::Resolver::create(loopback_options(server.port));
    if (!resolver.has_value()) {
      return false;
    }
    auto first = resolver->resolve("example.com", dns::RecordType::A);
    auto second = resolver->resolve("example.com", dns::RecordType::A);
    return first.has_value() && second.has_value();
  });
  REQUIRE(run.has_value());
  CHECK(*run);
  CHECK(queries.load() == 2U);
  server.stop();
}

TEST_CASE("dns client: rejects a TCP response length over max_tcp_response") {
  RawTcpDnsServer tcp{[](const std::vector<std::uint8_t>&) { return std::vector<std::uint8_t>(600, 0); }};
  tcp.start();
  RawUdpDnsServer udp{[](const std::vector<std::uint8_t>& query) { return truncated_response(query); }};
  udp.start(tcp.port);
  auto options = loopback_options(tcp.port);
  options.client.max_tcp_response = 512;
  const auto result = run_resolve(options, "example.com", dns::RecordType::A);
  REQUIRE(result.has_value());
  CHECK_FALSE(result->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(result->error()));
  CHECK(std::get<dojio::IoError>(result->error()).value == -EBADMSG);
  udp.stop();
  tcp.stop();
}
