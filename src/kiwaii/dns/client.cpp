#include <kiwaii/dns/client.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/dns/name.hpp>

#include "../net_io.hpp"
#include "dns_internal.hpp"

namespace kiwaii::dns {

namespace {

/// True when the response echoes the exact question that was asked. The name
/// comparison is case-sensitive: the query name carries randomized
/// capitalization (RFC 5452 section 9.2), so a spoofer that has not seen the
/// query cannot reproduce it.
[[nodiscard]] bool question_matches(const Message& message, std::uint16_t id, std::string_view expected_name,
                                    RecordType type, RecordClass klass) {
  if (!message.is_response() || message.id != id || message.questions.size() != 1) {
    return false;
  }
  const Question& question = message.questions.front();
  if (question.type != type || question.klass != klass) {
    return false;
  }
  return question.name == expected_name;
}

/// Reads exactly out.size() bytes from fd, looping on short reads. One buffer
/// is allocated for the whole read and reused across iterations (a resolver
/// sending one byte at a time must not cause a fresh allocation per byte).
[[nodiscard]] dojio::Result<void> recv_exact(dojio::FileDescriptor fd, std::span<std::uint8_t> out) {
  std::uint64_t offset = 0;
  const std::uint64_t n = static_cast<std::uint64_t>(out.size());
  std::vector<std::uint8_t> work(static_cast<std::size_t>(n), 0);
  while (offset < n) {
    auto received = dojio::effio::recv(fd, std::move(work));
    if (!received.has_value()) {
      return tl::unexpected(received.error());
    }
    work = std::move(received->buffer);
    if (received->size == 0) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
    }
    const std::uint64_t count = std::min<std::uint64_t>(received->size, n - offset);
    std::memcpy(out.data() + offset, work.data(), static_cast<std::size_t>(count));
    offset += count;
  }
  return {};
}

} // namespace

struct Client::Impl {
  explicit Impl(ClientOptions opts) : options(std::move(opts)) {
    std::random_device entropy;
    rng_state = (static_cast<std::uint64_t>(entropy()) << 32U) ^ static_cast<std::uint64_t>(entropy());
    if (rng_state == 0U) {
      rng_state = 0x9E3779B97F4A7C15ULL;
    }
  }

  [[nodiscard]] std::uint64_t next_random() noexcept {
    // xorshift64* keeps the query id, case bits and ephemeral port unpredictable
    // enough while avoiding any syscall on the query path.
    rng_state ^= rng_state >> 12U;
    rng_state ^= rng_state << 25U;
    rng_state ^= rng_state >> 27U;
    return rng_state * 0x2545F4914F6CDD1DULL;
  }

  [[nodiscard]] std::uint16_t next_id() noexcept {
    return static_cast<std::uint16_t>((next_random() >> 48U) & 0xFFFFU);
  }

  /// Applies RFC 5452 section 9.2 ("0x20") case randomization: each ASCII
  /// letter of the (already lowercased) name is uppercased from fresh random
  /// bits, so the exact wire spelling of the query name is secret entropy.
  [[nodiscard]] std::string randomize_query_name(std::string_view normalized) {
    std::string out{normalized};
    std::uint64_t bits = next_random();
    std::uint32_t available = 64;
    for (char& c : out) {
      if (c >= 'a' && c <= 'z') {
        if (available == 0) {
          bits = next_random();
          available = 64;
        }
        if ((bits & 1U) != 0U) {
          c = static_cast<char>(c - ('a' - 'A'));
        }
        bits >>= 1U;
        available -= 1;
      }
    }
    return out;
  }

  [[nodiscard]] dojio::Result<Message> udp_attempt(const dojio::IpEndpoint& server,
                                                   const std::vector<std::uint8_t>& wire, std::uint16_t id,
                                                   std::string_view expected_name, RecordType type, RecordClass klass) {
    auto sock = kiwaii::detail::create_socket_for(server, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
    if (!sock.has_value()) {
      return tl::unexpected(sock.error());
    }
    const dojio::FileDescriptor fd = *sock;
    auto result = kiwaii::detail::run_with_timeout(options.timeout, [&]() -> dojio::Result<Message> {
      auto connected = kiwaii::detail::connect_endpoint(fd, server);
      if (!connected.has_value()) {
        return tl::unexpected(connected.error());
      }
      auto sent =
          kiwaii::detail::send_all_raw(fd, std::string_view{reinterpret_cast<const char*>(wire.data()), wire.size()});
      if (!sent.has_value()) {
        return tl::unexpected(sent.error());
      }
      std::vector<std::uint8_t> buffer(static_cast<std::size_t>(options.max_udp_response), 0);
      auto received = dojio::effio::recv(fd, std::move(buffer));
      if (!received.has_value()) {
        return tl::unexpected(received.error());
      }
      if (received->size == 0) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
      }
      auto message = parse_message(
          std::span<const std::uint8_t>(received->buffer.data(), static_cast<std::size_t>(received->size)));
      if (!message.has_value()) {
        return tl::unexpected(message.error());
      }
      if (!question_matches(*message, id, expected_name, type, klass)) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
      }
      return message;
    });
    kiwaii::detail::close_fd(fd);
    return result;
  }

  [[nodiscard]] dojio::Result<Message> tcp_attempt(const dojio::IpEndpoint& server,
                                                   const std::vector<std::uint8_t>& wire, std::uint16_t id,
                                                   std::string_view expected_name, RecordType type, RecordClass klass) {
    auto sock = kiwaii::detail::create_socket_for(server, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp);
    if (!sock.has_value()) {
      return tl::unexpected(sock.error());
    }
    const dojio::FileDescriptor fd = *sock;
    auto result = kiwaii::detail::run_with_timeout(options.timeout, [&]() -> dojio::Result<Message> {
      auto connected = kiwaii::detail::connect_endpoint(fd, server);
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
      std::array<std::uint8_t, 2> length_bytes = {0, 0};
      auto length_read = recv_exact(fd, length_bytes);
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
      if (!question_matches(*message, id, expected_name, type, klass)) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
      }
      return message;
    });
    kiwaii::detail::close_fd(fd);
    return result;
  }

  ClientOptions options;
  std::uint64_t rng_state = 0;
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
  if (auto hydrated = detail::hydrate_from_resolv_conf(options); !hydrated.has_value()) {
    return tl::unexpected(hydrated.error());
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
  const std::string normalized = normalize_name(name);
  if (!is_valid_name(normalized)) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  const std::uint16_t id = impl_->next_id();
  const std::string query_name =
      impl_->options.case_randomization ? impl_->randomize_query_name(normalized) : normalized;
  auto wire_result = build_query(id, query_name, type, klass, impl_->options.recursion_desired);
  if (!wire_result.has_value()) {
    return tl::unexpected(wire_result.error());
  }
  const std::vector<std::uint8_t>& wire = *wire_result;
  dojio::ErrorCode last_error{dojio::IoError{-ETIMEDOUT}};
  for (const auto& server : impl_->options.nameservers) {
    for (std::uint32_t attempt = 0; attempt < impl_->options.attempts; attempt += 1) {
      auto udp = impl_->udp_attempt(server, wire, id, query_name, type, klass);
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
      auto tcp = impl_->tcp_attempt(server, wire, id, query_name, type, klass);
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
