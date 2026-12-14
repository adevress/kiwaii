#include <doctest/doctest.h>

#include <arpa/inet.h>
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

namespace dns = kiwaii::dns;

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
std::vector<std::uint8_t> a_response(const std::vector<std::uint8_t>& query, std::uint32_t ip_host) {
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
  put_u32(out, 60);                                       // TTL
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

std::unique_ptr<dojio::RingEngine> make_engine() {
  return dojio::result_or_fail(dojio::RingEngine::create(dojio::RingEngineOptions{.entries = 256}),
                               "test: ring engine");
}

dns::ResolverCacheOptions loopback_options(std::uint16_t port,
                                           std::chrono::milliseconds timeout = std::chrono::milliseconds{500}) {
  dns::ResolverCacheOptions options;
  options.nameservers = {dojio::Ipv4Endpoint::loopback(port)};
  options.timeout = timeout;
  options.attempts = 1;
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

/// Submits a resolve through the cache and adapts the 2-argument test callback
/// to the operation-API signature callback(engine, result, cache).
template <class Callback>
dojio::OperationId resolve_async(const dns::ResolverCache& cache, dojio::RingEngine& engine, std::string_view name,
                                 dns::RecordType type, Callback callback) {
  return submit(engine, dns::prepare_dns_request(type, name), cache,
                [callback = std::move(callback)](dojio::RingEngine&,
                                                 dojio::Result<std::vector<dns::ResourceRecord>> result,
                                                 dns::ResolverCache) mutable { callback(std::move(result)); });
}

/// Resolves name on the ring and returns the callback result.
std::optional<dojio::Result<std::vector<dns::ResourceRecord>>>
run_resolve(const dns::ResolverCache& cache, dojio::RingEngine& engine, std::string_view name, dns::RecordType type) {
  std::optional<dojio::Result<std::vector<dns::ResourceRecord>>> result;
  resolve_async(cache, engine, name, type,
                [result_ptr = &result, engine_ptr = &engine](dojio::Result<std::vector<dns::ResourceRecord>> r) {
                  *result_ptr = std::move(r);
                  engine_ptr->request_stop();
                });
  engine.process(dojio::RingEngine::ProcessMode::Forever);
  return result;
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

TEST_CASE("dns resolver: resolves an A record over UDP") {
  RawUdpDnsServer server{[](const std::vector<std::uint8_t>& query) { return a_response(query, 0x5DB8D822u); }};
  server.start();
  auto engine = make_engine();
  auto resolver = dns::ResolverCache::make(loopback_options(server.port));
  CHECK(resolver.valid());

  std::optional<dojio::Result<std::vector<dns::ResourceRecord>>> result;
  resolve_async(resolver, *engine, "example.com", dns::RecordType::A,
                [result_ptr = &result, engine_ptr = engine.get()](dojio::Result<std::vector<dns::ResourceRecord>> r) {
                  *result_ptr = std::move(r);
                  engine_ptr->request_stop();
                });
  engine->process(dojio::RingEngine::ProcessMode::Forever);

  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  REQUIRE(result->value().size() == 1);
  CHECK(result->value()[0].type == dns::RecordType::A);
  CHECK(dns::ipv4_to_string(result->value()[0].ipv4) == "93.184.216.34");
  server.stop();
}

TEST_CASE("dns resolver: falls back to TCP when the UDP response is truncated") {
  RawTcpDnsServer tcp{[](const std::vector<std::uint8_t>& query) { return a_response(query, 0x01020304u); }};
  tcp.start();
  RawUdpDnsServer udp{[](const std::vector<std::uint8_t>& query) { return truncated_response(query); }};
  udp.start(tcp.port);

  auto engine = make_engine();
  auto resolver = dns::ResolverCache::make(loopback_options(tcp.port));
  CHECK(resolver.valid());

  std::optional<dojio::Result<std::vector<dns::ResourceRecord>>> result;
  resolve_async(resolver, *engine, "example.com", dns::RecordType::A,
                [result_ptr = &result, engine_ptr = engine.get()](dojio::Result<std::vector<dns::ResourceRecord>> r) {
                  *result_ptr = std::move(r);
                  engine_ptr->request_stop();
                });
  engine->process(dojio::RingEngine::ProcessMode::Forever);

  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  REQUIRE(result->value().size() == 1);
  CHECK(dns::ipv4_to_string(result->value()[0].ipv4) == "1.2.3.4");
  udp.stop();
  tcp.stop();
}

TEST_CASE("dns resolver: a silent server yields a timeout error") {
  RawUdpDnsServer server{[](const std::vector<std::uint8_t>&) { return std::vector<std::uint8_t>{}; }};
  server.start();
  auto engine = make_engine();
  auto resolver = dns::ResolverCache::make(loopback_options(server.port, std::chrono::milliseconds{100}));
  CHECK(resolver.valid());

  std::optional<dojio::Result<std::vector<dns::ResourceRecord>>> result;
  resolve_async(resolver, *engine, "example.com", dns::RecordType::A,
                [result_ptr = &result, engine_ptr = engine.get()](dojio::Result<std::vector<dns::ResourceRecord>> r) {
                  *result_ptr = std::move(r);
                  engine_ptr->request_stop();
                });
  engine->process(dojio::RingEngine::ProcessMode::Forever);

  REQUIRE(result.has_value());
  REQUIRE_FALSE(result->has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(result->error()));
  CHECK(std::get<dojio::IoError>(result->error()).value == -ETIMEDOUT);
  server.stop();
}

TEST_CASE("dns resolver: an absolute multi-label name is tried before search domains") {
  // Regression: the search list used to be tried first for every relative name,
  // so a wildcard in a local search domain could answer before the real name.
  std::mutex asked_mutex;
  std::vector<std::string> asked;
  RawUdpDnsServer server{[&](const std::vector<std::uint8_t>& query) {
    const auto name = query_name(query);
    if (name.has_value()) {
      const std::lock_guard<std::mutex> lock(asked_mutex);
      asked.push_back(*name);
    }
    // The absolute name answers 1.2.3.4; any search-domain candidate answers
    // 10.10.10.10 so a wrong order shows up in the result as well as `asked`.
    return name.has_value() && *name == "example.com" ? a_response(query, 0x01020304u) : a_response(query, 0x0A0A0A0Au);
  }};
  server.start();

  auto engine = make_engine();
  auto options = loopback_options(server.port);
  options.search = {"corp.example"};
  options.ndots = 1;
  auto resolver = dns::ResolverCache::make(options);
  CHECK(resolver.valid());

  const auto result = run_resolve(resolver, *engine, "example.com", dns::RecordType::A);
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  REQUIRE(result->value().size() == 1U);
  CHECK(dns::ipv4_to_string(result->value()[0].ipv4) == "1.2.3.4");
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
    if (name.has_value()) {
      const std::lock_guard<std::mutex> lock(asked_mutex);
      asked.push_back(*name);
    }
    return name.has_value() && *name == "example.com.corp.example" ? a_response(query, 0x05060708u)
                                                                   : a_response(query, 0x01020304u);
  }};
  server.start();

  auto engine = make_engine();
  auto options = loopback_options(server.port);
  options.search = {"corp.example"};
  options.ndots = 2; // "example.com" has one dot, below the threshold
  auto resolver = dns::ResolverCache::make(options);
  CHECK(resolver.valid());

  const auto result = run_resolve(resolver, *engine, "example.com", dns::RecordType::A);
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  REQUIRE(result->value().size() == 1U);
  CHECK(dns::ipv4_to_string(result->value()[0].ipv4) == "5.6.7.8");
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
      asked.push_back(*name);
    }
    return a_response(query, 0x090A0B0Cu);
  }};
  server.start();

  auto engine = make_engine();
  auto options = loopback_options(server.port);
  options.search = {"corp.example"};
  options.ndots = 5; // must be ignored: the name is already fully qualified
  auto resolver = dns::ResolverCache::make(options);
  CHECK(resolver.valid());

  const auto result = run_resolve(resolver, *engine, "example.com.", dns::RecordType::A);
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  REQUIRE(result->value().size() == 1U);
  CHECK(dns::ipv4_to_string(result->value()[0].ipv4) == "9.10.11.12");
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

  auto engine = make_engine();
  auto cache = dns::ResolverCache::make(loopback_options(server.port));
  CHECK(cache.valid());

  const auto first = run_resolve(cache, *engine, "example.com", dns::RecordType::A);
  REQUIRE(first.has_value());
  REQUIRE(first->has_value());
  CHECK(dns::ipv4_to_string(first->value()[0].ipv4) == "1.2.3.4");

  // the second resolve is a cache hit: no new query reaches the server
  const auto second = run_resolve(cache, *engine, "example.com", dns::RecordType::A);
  REQUIRE(second.has_value());
  REQUIRE(second->has_value());
  CHECK(dns::ipv4_to_string(second->value()[0].ipv4) == "1.2.3.4");
  CHECK(queries.load() == 1U);
  server.stop();
}
