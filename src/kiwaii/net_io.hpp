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
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <utility>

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

/// Runs one dojio operation on the current fiber, bounding it with a timeout
/// when timeout > 0. A timeout is reported as IoError{-ETIMEDOUT}; cancellation
/// of the surrounding structured scope stays Cancelled.
template <typename Op>
auto io_with_timeout(Op op, std::chrono::milliseconds timeout) -> typename std::remove_cvref_t<Op>::result {
  using ResultType = typename std::remove_cvref_t<Op>::result;
  if (timeout.count() <= 0) {
    return dojio::effio::submit(std::move(op));
  }
  // effio::with_timeout cannot wrap a Fn that itself returns a Result (the
  // Promise<Result<T>> it builds would nest three expected levels). Return a
  // plain int from the raced fiber and carry the operation result in a local
  // outcome; the fiber is awaited by with_timeout before it returns.
  std::optional<ResultType> outcome;
  auto pending = dojio::effio::with_timeout(timeout, [&op, &outcome]() -> int {
    outcome.emplace(dojio::effio::submit(std::move(op)));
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

/// Sends the whole view on fd, looping on short writes. No timer of its own.
inline dojio::Result<void> send_all_raw(dojio::FileDescriptor fd, std::string_view data) {
  std::uint64_t offset = 0;
  const std::uint64_t size = static_cast<std::uint64_t>(data.size());
  while (offset < size) {
    auto sent =
        dojio::effio::send(fd, data.substr(static_cast<std::size_t>(offset), static_cast<std::size_t>(size - offset)));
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

/// Sends the whole view on fd, optionally bounding each socket operation.
inline dojio::Result<void> send_all(dojio::FileDescriptor fd, std::string_view data,
                                    std::chrono::milliseconds timeout = std::chrono::milliseconds{0}) {
  if (timeout.count() <= 0) {
    return send_all_raw(fd, data);
  }
  std::uint64_t offset = 0;
  const std::uint64_t size = static_cast<std::uint64_t>(data.size());
  while (offset < size) {
    auto sent = io_with_timeout(
        dojio::send(fd, data.substr(static_cast<std::size_t>(offset), static_cast<std::size_t>(size - offset))),
        timeout);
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
/// scheduler is active on this thread, otherwise falls back to POSIX close(2)
/// (a socket close never blocks).
inline void close_fd_safe(dojio::FileDescriptor fd) {
  if (!fd) {
    return;
  }
  if (dojio::effio::detail::current_scheduler() != nullptr) {
    static_cast<void>(dojio::effio::close(fd));
  } else {
    ::close(fd.value());
  }
}

/// True when an ErrorCode is the Cancelled tag.
[[nodiscard]] inline bool is_cancelled(const dojio::ErrorCode& error) noexcept {
  return std::holds_alternative<dojio::Cancelled>(error);
}

/// Appends the base-10 representation of value to out without fmt overhead.
inline void append_uint(std::string& out, std::uint64_t value) {
  std::array<char, 20> buf{};
  const auto [end, ec] = std::to_chars(buf.data(), buf.data() + buf.size(), value);
  static_cast<void>(ec);
  out.append(buf.data(), static_cast<std::size_t>(end - buf.data()));
}

/// Formats value into buf as base-10 and returns a view over the written digits.
[[nodiscard]] inline std::string_view format_uint(char* buf, std::size_t size, std::uint64_t value) {
  const auto [end, ec] = std::to_chars(buf, buf + size, value);
  static_cast<void>(ec);
  return std::string_view{buf, static_cast<std::size_t>(end - buf)};
}

/// Appends one HTTP/1.1 chunked-transfer frame ("<hex-len>\r\n<data>\r\n") to out.
inline void frame_chunk(std::string& out, std::string_view data) {
  if (data.empty()) {
    return;
  }
  std::array<char, 20> header{};
  const auto [end, ec] =
      std::to_chars(header.data(), header.data() + header.size(), static_cast<std::uint64_t>(data.size()), 16);
  static_cast<void>(ec);
  out.append(header.data(), static_cast<std::size_t>(end - header.data()));
  out += "\r\n";
  out.append(data.data(), data.size());
  out += "\r\n";
}

/// Enables or disables TCP_NODELAY on fd.
inline void set_tcp_nodelay(std::int32_t fd, bool enabled = true) noexcept {
  const std::int32_t value = enabled ? 1 : 0;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, static_cast<socklen_t>(sizeof(value))); // C API boundary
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
