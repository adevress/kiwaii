// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/dns/client.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/dns/name.hpp>
#include <kiwaii/siphash.hpp>

#include "../net_io.hpp"
#include "dns_internal.hpp"

namespace kiwaii::dns {

namespace {

/// True when the response echoes the exact question that was asked. When 0x20
/// case randomization is enabled the name comparison is case-sensitive: the
/// query name carries randomized capitalization (RFC 5452 section 9.2), so a
/// spoofer that has not seen the query cannot reproduce it. Otherwise DNS
/// names are compared case-insensitively after normalization.
[[nodiscard]] bool question_matches(const Message& message, std::uint16_t id, std::string_view expected_name,
                                    RecordType type, RecordClass klass, bool case_sensitive) {
  if (!message.is_response() || message.id != id || message.questions.size() != 1) {
    return false;
  }
  const Question& question = message.questions.front();
  if (question.type != type || question.klass != klass) {
    return false;
  }
  if (case_sensitive) {
    return question.name == expected_name;
  }
  return normalize_name(question.name) == expected_name;
}

/// Reads exactly out.size() bytes from fd, looping on short reads. One buffer
/// is allocated for the whole read and reused across iterations (a resolver
/// sending one byte at a time must not cause a fresh allocation per byte).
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

} // namespace

struct Client::Impl {
  explicit Impl(ClientOptions opts) : options(std::move(opts)) {}

  struct AttemptQuery {
    std::uint16_t id = 0;
    std::string query_name;
    std::vector<std::uint8_t> wire;
  };

  /// Returns SipHash-2-4(key, counter), initializing the secret key lazily
  /// from getrandom(2) (with std::random_device as fallback). Subsequent calls
  /// only evaluate the PRF and increment the internal counter.
  [[nodiscard]] dojio::Result<std::uint64_t> next_random() {
    if (!random_key_.has_value()) {
      try {
        const auto [low, high] = kiwaii::detail::random_siphash_key();
        random_key_.emplace(kiwaii::SipHashKey{low, high});
      } catch (const std::system_error&) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
      }
    }
    const std::uint64_t counter = random_counter_;
    random_counter_ += 1;
    const auto& key = *random_key_;
    // Hash eight little-endian counter bytes, using each counter value once.
    return kiwaii::siphash_detail::siphash24_with(
        static_cast<std::uint64_t>(sizeof(counter)),
        [&counter](std::uint64_t i) { return static_cast<unsigned char>((counter >> (i * 8U)) & 0xFFU); }, key.low,
        key.high);
  }

  [[nodiscard]] dojio::Result<std::uint16_t> next_id() {
    auto random = next_random();
    if (!random.has_value()) {
      return tl::unexpected(random.error());
    }
    return static_cast<std::uint16_t>((*random >> 48U) & 0xFFFFU);
  }

  /// Applies RFC 5452 section 9.2 ("0x20") case randomization: each ASCII
  /// letter of the (already lowercased) name is uppercased from fresh random
  /// bits, so the exact wire spelling of the query name is secret entropy.
  [[nodiscard]] dojio::Result<std::string> randomize_query_name(std::string_view normalized) {
    std::string out{normalized};
    std::uint64_t bits = 0;
    std::uint32_t available = 0;
    for (char& c : out) {
      if (c >= 'a' && c <= 'z') {
        if (available == 0) {
          auto random = next_random();
          if (!random.has_value()) {
            return tl::unexpected(random.error());
          }
          bits = *random;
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

  [[nodiscard]] dojio::Result<AttemptQuery> make_attempt_query(const std::string& normalized, RecordType type,
                                                               RecordClass klass) {
    auto id = next_id();
    if (!id.has_value()) {
      return tl::unexpected(id.error());
    }
    std::string query_name = normalized;
    if (options.case_randomization) {
      auto randomized = randomize_query_name(normalized);
      if (!randomized.has_value()) {
        return tl::unexpected(randomized.error());
      }
      query_name = std::move(*randomized);
    }
    auto wire = build_query(*id, query_name, type, klass, options.recursion_desired);
    if (!wire.has_value()) {
      return tl::unexpected(wire.error());
    }
    return AttemptQuery{*id, std::move(query_name), std::move(*wire)};
  }

  [[nodiscard]] dojio::Result<Message> udp_attempt(const dojio::IpEndpoint& server,
                                                   const std::vector<std::uint8_t>& wire, std::uint16_t id,
                                                   std::string_view expected_name, RecordType type, RecordClass klass) {
    auto sock = kiwaii::detail::create_socket_for(server, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
    if (!sock.has_value()) {
      return tl::unexpected(sock.error());
    }
    const dojio::FileDescriptor fd = *sock;
    bool saw_invalid_datagram = false;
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
        if (message.has_value() &&
            question_matches(*message, id, expected_name, type, klass, options.case_randomization)) {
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
      if (!question_matches(*message, id, expected_name, type, klass, options.case_randomization)) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
      }
      return message;
    });
    kiwaii::detail::close_fd(fd);
    return result;
  }

  ClientOptions options;
  std::optional<kiwaii::SipHashKey> random_key_;
  std::uint64_t random_counter_ = 0;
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
  return kiwaii::detail::run_with_timeout(impl_->options.total_timeout,
                                          [&]() -> dojio::Result<Message> { return query_impl(name, type, klass); });
}

dojio::Result<Message> Client::query_impl(std::string_view name, RecordType type, RecordClass klass) {
  const std::string normalized = normalize_name(name);
  if (!is_valid_name(normalized)) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  dojio::ErrorCode last_error{dojio::IoError{-ETIMEDOUT}};
  for (const auto& server : impl_->options.nameservers) {
    for (std::uint32_t attempt = 0; attempt < impl_->options.attempts; attempt += 1) {
      auto udp_query = impl_->make_attempt_query(normalized, type, klass);
      if (!udp_query.has_value()) {
        return tl::unexpected(udp_query.error());
      }
      auto udp = impl_->udp_attempt(server, udp_query->wire, udp_query->id, udp_query->query_name, type, klass);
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
      auto tcp_query = impl_->make_attempt_query(normalized, type, klass);
      if (!tcp_query.has_value()) {
        return tl::unexpected(tcp_query.error());
      }
      auto tcp = impl_->tcp_attempt(server, tcp_query->wire, tcp_query->id, tcp_query->query_name, type, klass);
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
