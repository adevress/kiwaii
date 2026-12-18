// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Internal direct-style I/O helpers shared by the HTTP client, the HTTP
/// server and the DNS resolver.
///
/// Every helper runs on the calling fiber and suspends through dojio::effio;
/// there is no callback and no blocking syscall. Timeouts are zero-cost when
/// disabled (timeout <= 0 bypasses effio::with_timeout entirely).

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

#include <dojio/dojio.hpp>

namespace kiwaii::detail {

/// Fixed-capacity receive buffer with dojio BufferLike semantics.
///
/// Before a recv operation, reset() makes size() report the full capacity so
/// the kernel may write up to capacity bytes into data(). After the completion,
/// dojio calls resize(received) so size() reports the received byte count. No
/// zero-initialization happens between receives (unlike std::vector::resize).
class IoBuffer {
public:
  using value_type = char;

  IoBuffer() = default;
  explicit IoBuffer(std::uint64_t capacity)
      : capacity_(static_cast<std::size_t>(capacity)), data_(capacity_ == 0 ? nullptr : new char[capacity_]()) {}
  IoBuffer(IoBuffer&&) noexcept = default;
  IoBuffer& operator=(IoBuffer&&) noexcept = default;
  IoBuffer(const IoBuffer&) = delete;
  IoBuffer& operator=(const IoBuffer&) = delete;
  ~IoBuffer() = default;

  [[nodiscard]] char* data() noexcept { return data_.get(); }
  [[nodiscard]] const char* data() const noexcept { return data_.get(); }
  [[nodiscard]] std::size_t size() const noexcept { return size_; }
  [[nodiscard]] std::size_t capacity() const noexcept { return capacity_; }

  /// Prepares the buffer to receive up to capacity() bytes.
  void reset() noexcept { size_ = capacity_; }
  /// Sets the logical length (called by dojio after a receive).
  void resize(std::size_t size) noexcept { size_ = size; }

private:
  std::size_t capacity_ = 0;
  std::unique_ptr<char[]> data_;
  std::size_t size_ = 0;
};

/// Runs fn() on the current fiber bounded by timeout when timeout > 0.
/// A timeout is reported as IoError{-ETIMEDOUT}; cancellation of the
/// surrounding structured scope stays Cancelled.
template <typename Fn> auto run_with_timeout(std::chrono::milliseconds timeout, Fn&& fn) -> std::invoke_result_t<Fn&> {
  using ResultType = std::invoke_result_t<Fn&>;
  if (timeout.count() <= 0) {
    return std::invoke(std::forward<Fn>(fn));
  }
  // effio::with_timeout cannot wrap a Fn that itself returns a Result (the
  // Promise<Result<T>> it builds would nest three expected levels). Return a
  // plain int from the raced fiber and carry the operation result in a local
  // outcome; the fiber is awaited by with_timeout before it returns.
  std::optional<ResultType> outcome;
  auto pending = dojio::effio::with_timeout(timeout, [&fn, &outcome]() -> int {
    outcome.emplace(std::invoke(fn));
    return 0;
  });
  if (!pending.has_value()) {
    if (dojio::effio::check_cancelled()) {
      return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
    }
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ETIMEDOUT}});
  }
  dojio::enforce_invariant(outcome.has_value());
  return std::move(*outcome);
}

/// Runs one dojio operation on the current fiber, bounding it with a timeout
/// when timeout > 0. A timeout is reported as IoError{-ETIMEDOUT}; cancellation
/// of the surrounding structured scope stays Cancelled.
template <typename Op>
auto io_with_timeout(Op op, std::chrono::milliseconds timeout) -> typename std::remove_cvref_t<Op>::result {
  return run_with_timeout(timeout, [&op]() { return dojio::effio::submit(std::move(op)); });
}

/// Creates a non-blocking, close-on-exec socket matching the endpoint family.
[[nodiscard]] inline dojio::Result<dojio::FileDescriptor>
create_socket_for(const dojio::IpEndpoint& endpoint, dojio::SocketType type = dojio::SocketType::Stream,
                  dojio::SocketProtocol protocol = dojio::SocketProtocol::Tcp) {
  const auto family =
      std::holds_alternative<dojio::Ipv4Endpoint>(endpoint) ? dojio::AddressFamily::Inet : dojio::AddressFamily::Inet6;
  return dojio::create_socket(family, type, protocol, dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
}

/// Connects fd to endpoint through effio (both IPv4 and IPv6 supported).
[[nodiscard]] inline dojio::Result<dojio::ConnectResult> connect_endpoint(dojio::FileDescriptor fd,
                                                                          const dojio::IpEndpoint& endpoint) {
  return std::visit([fd](const auto& ep) { return dojio::effio::connect(fd, ep); }, endpoint);
}

/// Sets (or clears) TCP_NODELAY on a TCP socket.
inline void set_tcp_nodelay(std::int32_t fd, bool enabled = true) noexcept {
  const std::int32_t value = enabled ? 1 : 0;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, static_cast<socklen_t>(sizeof(value))); // C API boundary
}

/// Sends the whole view on fd, optionally bounding each socket operation.
inline dojio::Result<void> send_all(dojio::FileDescriptor fd, std::string_view data,
                                    std::chrono::milliseconds timeout = std::chrono::milliseconds{0}) {
  std::uint64_t offset = 0;
  const std::uint64_t size = static_cast<std::uint64_t>(data.size());
  while (offset < size) {
    const std::string_view slice =
        data.substr(static_cast<std::size_t>(offset), static_cast<std::size_t>(size - offset));
    auto sent = timeout.count() <= 0 ? dojio::effio::send(fd, slice, MSG_NOSIGNAL) // C API boundary
                                     : io_with_timeout(dojio::send(fd, slice, MSG_NOSIGNAL), timeout);
    if (!sent.has_value()) {
      return tl::unexpected(sent.error());
    }
    if (sent->size == 0) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EPIPE}});
    }
    offset += sent->size;
  }
  return {};
}

/// Sends the whole view on fd, looping on short writes with no timeout.
inline dojio::Result<void> send_all_raw(dojio::FileDescriptor fd, std::string_view data) {
  return send_all(fd, data, std::chrono::milliseconds{0});
}

/// Closes fd on the current fiber (suspends until the close completes). If the
/// surrounding structured scope is already cancelled, the kernel close is done
/// with POSIX close(2) instead: a cancelled fiber must not start a new awaited
/// operation and a socket close never blocks.
inline void close_fd(dojio::FileDescriptor fd) {
  if (!fd) {
    return;
  }
  if (dojio::effio::check_cancelled()) {
    ::close(fd.value());
    return;
  }
  static_cast<void>(dojio::effio::close(fd));
}

/// Best-effort close used only from destructors: closes through effio when a
/// non-cancelled scheduler fiber is active on this thread, otherwise falls back
/// to POSIX close(2) (a socket close never blocks).
inline void close_fd_safe(dojio::FileDescriptor fd) {
  if (!fd) {
    return;
  }
  if (dojio::effio::detail::current_scheduler() != nullptr && !dojio::effio::check_cancelled()) {
    static_cast<void>(dojio::effio::close(fd));
  } else {
    ::close(fd.value());
  }
}

/// True when an ErrorCode is the Cancelled tag.
[[nodiscard]] inline bool is_cancelled(const dojio::ErrorCode& error) noexcept {
  return std::holds_alternative<dojio::Cancelled>(error);
}

/// True when an ErrorCode is an I/O timeout (-ETIMEDOUT).
[[nodiscard]] inline bool is_io_timeout(const dojio::ErrorCode& error) noexcept {
  return std::holds_alternative<dojio::IoError>(error) && std::get<dojio::IoError>(error).value == -ETIMEDOUT;
}

/// Generates a random 128-bit SipHash key from getrandom(2), falling back to
/// std::random_device if getrandom fails.
[[nodiscard]] inline std::pair<std::uint64_t, std::uint64_t> random_siphash_key() {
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

} // namespace kiwaii::detail
