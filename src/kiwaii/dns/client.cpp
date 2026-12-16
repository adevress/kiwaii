#include <kiwaii/dns/client.hpp>

#include <sys/random.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/dns/name.hpp>
#include <kiwaii/dns/resolv_conf.hpp>
#include <kiwaii/siphash.hpp>

#include "../net_io.hpp"

namespace kiwaii::dns {

namespace {

/// True when the response echoes the exact question that was asked.
[[nodiscard]] bool question_matches(const Message& message, std::uint16_t id, std::string_view normalized_name,
                                    RecordType type, RecordClass klass) {
  if (!message.is_response() || message.id != id || message.questions.size() != 1) {
    return false;
  }
  const Question& question = message.questions.front();
  if (question.type != type || question.klass != klass) {
    return false;
  }
  return normalize_name(question.name) == normalized_name;
}

/// Creates a non-blocking, close-on-exec socket matching the endpoint family.
[[nodiscard]] dojio::Result<dojio::FileDescriptor>
create_socket_for(const dojio::IpEndpoint& endpoint, dojio::SocketType type, dojio::SocketProtocol protocol) {
  const auto make = [&](dojio::AddressFamily family) {
    return dojio::create_socket(family, type, protocol, dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
  };
  if (std::holds_alternative<dojio::Ipv4Endpoint>(endpoint)) {
    return make(dojio::AddressFamily::Inet);
  }
  return make(dojio::AddressFamily::Inet6);
}

/// Connects fd to endpoint through effio (both IPv4 and IPv6 supported).
[[nodiscard]] dojio::Result<dojio::ConnectResult> connect_endpoint(dojio::FileDescriptor fd,
                                                                   const dojio::IpEndpoint& endpoint) {
  return std::visit([fd](const auto& ep) { return dojio::effio::connect(fd, ep); }, endpoint);
}

/// Reads exactly out.size() bytes from fd, looping on short reads while reusing
/// a single receive buffer (prevents O(N^2) allocations on trickled TCP reads).
[[nodiscard]] dojio::Result<void> recv_exact(dojio::FileDescriptor fd, std::span<std::uint8_t> out) {
  std::uint64_t offset = 0;
  const std::uint64_t n = static_cast<std::uint64_t>(out.size());
  kiwaii::detail::IoBuffer chunk{n};
  while (offset < n) {
    chunk.resize(static_cast<std::size_t>(n - offset));
    auto received = dojio::effio::recv(fd, std::move(chunk));
    if (!received.has_value()) {
      return tl::unexpected(received.error());
    }
    chunk = std::move(received->buffer);
    if (received->size == 0) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
    }
    std::memcpy(out.data() + offset, chunk.data(), static_cast<std::size_t>(received->size));
    offset += received->size;
  }
  return {};
}

/// Fills two 64-bit key words from the kernel CSPRNG (getrandom(2)), falling
/// back to std::random_device only if getrandom fails.
std::pair<std::uint64_t, std::uint64_t> random_siphash_key() {
  std::array<std::uint64_t, 2> key{0, 0};
  const ssize_t got = ::getrandom(key.data(), sizeof(key), 0); // C API boundary
  if (got == static_cast<ssize_t>(sizeof(key))) {
    return {key[0], key[1]};
  }
  std::random_device entropy;
  key[0] = (static_cast<std::uint64_t>(entropy()) << 32U) ^ static_cast<std::uint64_t>(entropy());
  key[1] = (static_cast<std::uint64_t>(entropy()) << 32U) ^ static_cast<std::uint64_t>(entropy());
  return {key[0], key[1]};
}

} // namespace

struct Client::Impl {
  explicit Impl(ClientOptions opts) : options(std::move(opts)) {
    const auto [k0, k1] = random_siphash_key();
    txid_key_low = k0;
    txid_key_high = k1;
  }

  [[nodiscard]] std::uint16_t next_id() noexcept {
    // SipHash-2-4 PRF over a monotonic counter keyed from getrandom(2):
    // cryptographically uninvertible (RFC 5452 section 9.2) with zero syscalls
    // on the query path.
    txid_counter += 1;
    std::array<char, 8> counter_bytes{};
    std::memcpy(counter_bytes.data(), &txid_counter, sizeof(txid_counter));
    const std::uint64_t tag =
        kiwaii::siphash24(std::string_view{counter_bytes.data(), counter_bytes.size()}, txid_key_low, txid_key_high);
    return static_cast<std::uint16_t>(tag & 0xFFFFU);
  }

  template <typename Fn>
  [[nodiscard]] dojio::Result<Message> timed_attempt(std::chrono::milliseconds timeout, Fn&& fn) {
    std::optional<dojio::Result<Message>> outcome;
    auto outer = dojio::effio::with_timeout(timeout, [&]() -> int {
      outcome.emplace(std::invoke(std::forward<Fn>(fn)));
      return 0;
    });
    if (!outer.has_value()) {
      if (dojio::effio::check_cancelled()) {
        return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
      }
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ETIMEDOUT}});
    }
    dojio::enforce_invariant(outcome.has_value());
    return std::move(*outcome);
  }

  [[nodiscard]] dojio::Result<Message> udp_attempt(const dojio::IpEndpoint& server,
                                                   const std::vector<std::uint8_t>& wire, std::uint16_t id,
                                                   std::string_view normalized_name, RecordType type,
                                                   RecordClass klass) {
    auto sock = create_socket_for(server, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
    if (!sock.has_value()) {
      return tl::unexpected(sock.error());
    }
    const dojio::FileDescriptor fd = *sock;
    bool saw_invalid_datagram = false;
    auto result = timed_attempt(options.timeout, [&]() -> dojio::Result<Message> {
      auto connected = connect_endpoint(fd, server);
      if (!connected.has_value()) {
        return tl::unexpected(connected.error());
      }
      auto sent =
          kiwaii::detail::send_all_raw(fd, std::string_view{reinterpret_cast<const char*>(wire.data()), wire.size()});
      if (!sent.has_value()) {
        return tl::unexpected(sent.error());
      }
      // Discard stray/spoofed datagrams (wrong TXID or malformed) and keep
      // waiting until the real response arrives or the attempt timeout fires.
      constexpr std::uint32_t k_max_invalid_datagrams = 16;
      std::vector<std::uint8_t> buffer(static_cast<std::size_t>(options.max_udp_response), 0);
      for (std::uint32_t invalid = 0; invalid < k_max_invalid_datagrams; invalid += 1) {
        buffer.resize(static_cast<std::size_t>(options.max_udp_response));
        auto received = dojio::effio::recv(fd, std::move(buffer));
        if (!received.has_value()) {
          return tl::unexpected(received.error());
        }
        buffer = std::move(received->buffer);
        if (received->size == 0) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
        }
        auto message =
            parse_message(std::span<const std::uint8_t>(buffer.data(), static_cast<std::size_t>(received->size)));
        if (message.has_value() && question_matches(*message, id, normalized_name, type, klass)) {
          return message;
        }
        saw_invalid_datagram = true;
      }
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
    });
    kiwaii::detail::close_fd(fd);
    if (!result.has_value() && saw_invalid_datagram && std::holds_alternative<dojio::IoError>(result.error()) &&
        std::get<dojio::IoError>(result.error()).value == -ETIMEDOUT) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
    }
    return result;
  }

  [[nodiscard]] dojio::Result<Message> tcp_attempt(const dojio::IpEndpoint& server,
                                                   const std::vector<std::uint8_t>& wire, std::uint16_t id,
                                                   std::string_view normalized_name, RecordType type,
                                                   RecordClass klass) {
    auto sock = create_socket_for(server, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp);
    if (!sock.has_value()) {
      return tl::unexpected(sock.error());
    }
    const dojio::FileDescriptor fd = *sock;
    auto result = timed_attempt(options.timeout, [&]() -> dojio::Result<Message> {
      auto connected = connect_endpoint(fd, server);
      if (!connected.has_value()) {
        return tl::unexpected(connected.error());
      }
      std::vector<std::uint8_t> framed;
      framed.reserve(wire.size() + 2U);
      framed.push_back(static_cast<std::uint8_t>((wire.size() >> 8U) & 0xFFU));
      framed.push_back(static_cast<std::uint8_t>(wire.size() & 0xFFU));
      framed.insert(framed.end(), wire.begin(), wire.end());
      auto sent = kiwaii::detail::send_all_raw(
          fd, std::string_view{reinterpret_cast<const char*>(framed.data()), framed.size()});
      if (!sent.has_value()) {
        return tl::unexpected(sent.error());
      }
      std::uint8_t length_bytes[2] = {0, 0};
      auto length_read = recv_exact(fd, std::span<std::uint8_t>{length_bytes, 2U});
      if (!length_read.has_value()) {
        return tl::unexpected(length_read.error());
      }
      const std::uint64_t body_length =
          (static_cast<std::uint64_t>(length_bytes[0]) << 8U) | static_cast<std::uint64_t>(length_bytes[1]);
      if (body_length < 12U || body_length > options.max_tcp_response) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
      }
      std::vector<std::uint8_t> body(static_cast<std::size_t>(body_length), 0);
      auto body_read = recv_exact(fd, std::span<std::uint8_t>{body.data(), body.size()});
      if (!body_read.has_value()) {
        return tl::unexpected(body_read.error());
      }
      auto message = parse_message(std::span<const std::uint8_t>(body.data(), body.size()));
      if (!message.has_value()) {
        return tl::unexpected(message.error());
      }
      if (!question_matches(*message, id, normalized_name, type, klass)) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
      }
      return message;
    });
    kiwaii::detail::close_fd(fd);
    return result;
  }

  ClientOptions options;
  std::uint64_t txid_key_low = 0;
  std::uint64_t txid_key_high = 0;
  std::uint64_t txid_counter = 0;
};

Client::Client(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Client::Client(Client&& other) noexcept = default;
Client& Client::operator=(Client&& other) noexcept = default;
Client::~Client() = default;

dojio::Result<Client> Client::create(ClientOptions options) {
  if (options.timeout.count() <= 0 || options.attempts == 0 || options.max_udp_response < 512 ||
      options.max_udp_response > 65535 || options.max_tcp_response < 512 || options.max_tcp_response > 65535) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  if (options.nameservers.empty()) {
    auto conf = load_resolv_conf();
    if (!conf.has_value()) {
      return tl::unexpected(conf.error());
    }
    for (const auto& nameserver : conf->nameservers) {
      if (auto ipv4 = dojio::Ipv4Endpoint::parse(nameserver.address, nameserver.port); ipv4.has_value()) {
        options.nameservers.emplace_back(*ipv4);
        continue;
      }
      if (auto ipv6 = dojio::Ipv6Endpoint::parse(nameserver.address, nameserver.port); ipv6.has_value()) {
        options.nameservers.emplace_back(*ipv6);
      }
    }
    options.timeout = std::chrono::milliseconds{conf->timeout_ms};
    options.attempts = conf->attempts;
  }
  if (options.nameservers.empty() || options.timeout.count() <= 0 || options.attempts == 0) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{options.nameservers.empty() ? -ENOTSUP : -EINVAL}});
  }
  return Client{std::make_unique<Impl>(std::move(options))};
}

bool Client::valid() const noexcept { return static_cast<bool>(impl_); }

const ClientOptions& Client::options() const noexcept {
  static const ClientOptions empty{};
  return impl_ ? impl_->options : empty;
}

dojio::Result<Message> Client::query(std::string_view name, RecordType type, RecordClass klass) {
  if (!impl_) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  if (!is_valid_name(name)) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  const std::string normalized = normalize_name(name);
  dojio::ErrorCode last_error{dojio::IoError{-ETIMEDOUT}};
  for (const auto& server : impl_->options.nameservers) {
    for (std::uint32_t attempt = 0; attempt < impl_->options.attempts; attempt += 1) {
      // Fresh TXID per (nameserver, attempt) per RFC 5452.
      const std::uint16_t id = impl_->next_id();
      const std::vector<std::uint8_t> wire = build_query(id, normalized, type, klass, impl_->options.recursion_desired);
      auto udp = impl_->udp_attempt(server, wire, id, normalized, type, klass);
      if (!udp.has_value()) {
        if (kiwaii::detail::is_cancelled(udp.error()) || dojio::effio::check_cancelled()) {
          return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
        }
        last_error = udp.error();
        continue;
      }
      if (!udp->truncated()) {
        return udp;
      }
      auto tcp = impl_->tcp_attempt(server, wire, id, normalized, type, klass);
      if (tcp.has_value()) {
        return tcp;
      }
      if (kiwaii::detail::is_cancelled(tcp.error()) || dojio::effio::check_cancelled()) {
        return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
      }
      last_error = tcp.error();
    }
  }
  return tl::unexpected(last_error);
}

} // namespace kiwaii::dns
