// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Internal stream transport abstraction shared by kiwaii::http::Client and
/// kiwaii::http::HttpServer.
///
/// Models a connection's wire layer as a static-polymorphic std::variant:
///   - TcpTransport: owns a non-blocking TCP socket and receive IoBuffer.
///   - TlsTransport: wraps a TcpTransport and pumps an OpenSSL memory-BIO
///     tls::Session over it.
///
/// All operations run direct-style on the calling dojio::effio fiber.

#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/http/message.hpp>
#include <kiwaii/tls/tls.hpp>

#include "../net_io.hpp"
#include "http_internal.hpp"

namespace kiwaii::http::detail {

/// Plain TCP socket transport. Move-only; owns the underlying socket descriptor.
class TcpTransport {
public:
  TcpTransport() noexcept = default;

  TcpTransport(dojio::FileDescriptor socket_fd, std::uint32_t read_buffer_size)
      : fd_(socket_fd), read_buffer_size_(std::max<std::uint32_t>(read_buffer_size, 512U)), rx_(read_buffer_size_) {}

  TcpTransport(TcpTransport&& other) noexcept
      : fd_(std::exchange(other.fd_, dojio::FileDescriptor{-1})), read_buffer_size_(other.read_buffer_size_),
        rx_(std::move(other.rx_)) {}

  TcpTransport& operator=(TcpTransport&& other) noexcept {
    if (this != &other) {
      if (fd_) {
        kiwaii::detail::close_fd_safe(fd_);
      }
      fd_ = std::exchange(other.fd_, dojio::FileDescriptor{-1});
      read_buffer_size_ = other.read_buffer_size_;
      rx_ = std::move(other.rx_);
    }
    return *this;
  }

  TcpTransport(const TcpTransport&) = delete;
  TcpTransport& operator=(const TcpTransport&) = delete;

  ~TcpTransport() {
    if (fd_) {
      kiwaii::detail::close_fd_safe(fd_);
      fd_ = dojio::FileDescriptor{-1};
    }
  }

  [[nodiscard]] bool is_open() const noexcept { return static_cast<bool>(fd_); }

  /// Non-blocking peek of the socket state for idle pool liveness checks.
  /// When allow_unread_bytes is false (plain HTTP/1.1), unexpected readable
  /// bytes on an idle connection are treated as stale. Never suspends.
  [[nodiscard]] bool peer_alive(bool allow_unread_bytes = false) const noexcept {
    if (!fd_) {
      return false;
    }
    char probe = 0;
    const ssize_t n = ::recv(fd_.value(), &probe, 1U, MSG_PEEK | MSG_DONTWAIT); // C API boundary
    if (n == 0) {
      return false;
    }
    if (n < 0) {
      const int err = errno;
      return err == EAGAIN || err == EWOULDBLOCK || err == EINTR;
    }
    return allow_unread_bytes;
  }

  /// No-op handshake for plain TCP.
  [[nodiscard]] dojio::Result<void> handshake(std::chrono::milliseconds, std::chrono::milliseconds, bool) { return {}; }

  /// Sends all bytes of data over the socket.
  [[nodiscard]] dojio::Result<void> send(std::string_view data, std::chrono::milliseconds timeout) {
    if (dojio::effio::check_cancelled()) {
      return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
    }
    if (!fd_) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
    }
    return kiwaii::detail::send_all(fd_, data, timeout);
  }

  /// Receives one raw chunk into the internal rx buffer and returns a view
  /// valid until the next recv_raw() call. An empty view indicates clean EOF.
  [[nodiscard]] dojio::Result<std::string_view> recv_raw(std::chrono::milliseconds timeout) {
    if (dojio::effio::check_cancelled()) {
      return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
    }
    if (!fd_) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
    }
    if (rx_.capacity() == 0) {
      rx_ = kiwaii::detail::IoBuffer{read_buffer_size_};
    }
    rx_.reset();
    auto received = kiwaii::detail::io_with_timeout(dojio::recv(fd_, std::move(rx_)), timeout);
    if (!received.has_value()) {
      return tl::unexpected(received.error());
    }
    rx_ = std::move(received->buffer);
    if (received->size == 0) {
      return std::string_view{};
    }
    return std::string_view{rx_.data(), static_cast<std::size_t>(received->size)};
  }

  /// Receives bytes and appends them to out. Returns 1 on data, 0 on EOF, or error.
  [[nodiscard]] dojio::Result<std::int32_t> recv_into(std::string& out, std::chrono::milliseconds read_timeout,
                                                      std::chrono::milliseconds) {
    auto chunk = recv_raw(read_timeout);
    if (!chunk.has_value()) {
      return tl::unexpected(chunk.error());
    }
    if (chunk->empty()) {
      return 0;
    }
    out.append(chunk->data(), chunk->size());
    return 1;
  }

  /// Closes the socket (idempotent and cancellation-safe).
  [[nodiscard]] dojio::Result<void> close(std::chrono::milliseconds = std::chrono::milliseconds{0}, bool = false) {
    if (!fd_) {
      return {};
    }
    const dojio::FileDescriptor socket_fd = fd_;
    fd_ = dojio::FileDescriptor{-1};
    if (dojio::effio::check_cancelled()) {
      ::close(socket_fd.value()); // C API boundary
      return {};
    }
    auto closed = dojio::effio::close(socket_fd);
    if (!closed.has_value()) {
      if (kiwaii::detail::is_cancelled(closed.error())) {
        ::close(socket_fd.value()); // C API boundary
        return {};
      }
      return tl::unexpected(closed.error());
    }
    return {};
  }

private:
  dojio::FileDescriptor fd_{-1};
  std::uint32_t read_buffer_size_ = 16 * 1024;
  kiwaii::detail::IoBuffer rx_;
};

/// TLS transport composing an underlying TcpTransport and an OpenSSL memory-BIO
/// tls::Session. Move-only.
class TlsTransport {
public:
  TlsTransport(TcpTransport underlying, dojio::SharedValue<tls::Context> context, std::unique_ptr<tls::Session> session,
               std::uint32_t read_buffer_size)
      : underlying_(std::move(underlying)), context_(std::move(context)), session_(std::move(session)),
        plain_buf_(static_cast<std::size_t>(std::max<std::uint32_t>(read_buffer_size, 512U))) {}

  TlsTransport(TlsTransport&&) noexcept = default;
  TlsTransport& operator=(TlsTransport&&) noexcept = default;
  TlsTransport(const TlsTransport&) = delete;
  TlsTransport& operator=(const TlsTransport&) = delete;
  ~TlsTransport() = default;

  [[nodiscard]] bool is_open() const noexcept { return underlying_.is_open() && static_cast<bool>(session_); }

  [[nodiscard]] const TcpTransport& underlying() const noexcept { return underlying_; }

  /// Non-blocking liveness check. Any pending OpenSSL plaintext/record data or
  /// readable raw socket byte is treated as unexpected: a reusable idle
  /// connection must not have residual response bytes (or an unprocessed TLS
  /// record) that could be mistaken for the next response.
  [[nodiscard]] bool peer_alive() const noexcept {
    return is_open() && session_ != nullptr && !session_->has_pending_input() && underlying_.peer_alive(false);
  }

  /// Drives the TLS handshake (client or server) within timeout. When
  /// verify_peer is true, verifies the peer certificate after completion.
  [[nodiscard]] dojio::Result<void> handshake(std::chrono::milliseconds timeout,
                                              std::chrono::milliseconds write_timeout, bool verify_peer = false) {
    if (!is_open()) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
    }
    const bool has_deadline = timeout.count() > 0;
    const auto deadline =
        has_deadline ? std::chrono::steady_clock::now() + timeout : std::chrono::steady_clock::time_point{};

    for (;;) {
      if (dojio::effio::check_cancelled()) {
        return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
      }
      const auto step_timeout = remaining_timeout(has_deadline, deadline, write_timeout);
      if (!step_timeout.has_value()) {
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ETIMEDOUT}});
      }
      const auto status = session_->handshake();
      switch (status) {
      case tls::Session::Status::Ok:
        if (session_->pending_output() > 0) {
          auto flushed = flush_tls_output(*step_timeout);
          if (!flushed.has_value()) {
            return flushed;
          }
        }
        if (verify_peer && !session_->verify_ok()) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EACCES}});
        }
        return {};
      case tls::Session::Status::WantWrite: {
        auto flushed = flush_tls_output(*step_timeout);
        if (!flushed.has_value()) {
          return flushed;
        }
        break;
      }
      case tls::Session::Status::WantRead: {
        if (session_->pending_output() > 0) {
          auto flushed = flush_tls_output(*step_timeout);
          if (!flushed.has_value()) {
            return flushed;
          }
          break;
        }
        const auto read_timeout = remaining_timeout(has_deadline, deadline, write_timeout);
        if (!read_timeout.has_value()) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ETIMEDOUT}});
        }
        auto raw = raw_tls_read(*read_timeout);
        if (!raw.has_value()) {
          return tl::unexpected(raw.error());
        }
        if (*raw == 0) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
        }
        break;
      }
      case tls::Session::Status::Closed:
      case tls::Session::Status::Error:
      default:
        flush_alert_best_effort();
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
      }
    }
  }

  /// Encrypts and sends all bytes of data over the underlying TcpTransport.
  [[nodiscard]] dojio::Result<void> send(std::string_view data, std::chrono::milliseconds timeout) {
    if (dojio::effio::check_cancelled()) {
      return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
    }
    if (!is_open()) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
    }
    std::uint64_t offset = 0;
    const std::uint64_t size = static_cast<std::uint64_t>(data.size());
    while (offset < size || session_->pending_output() > 0) {
      if (dojio::effio::check_cancelled()) {
        return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
      }
      if (session_->pending_output() > 0) {
        auto flushed = flush_tls_output(timeout);
        if (!flushed.has_value()) {
          return flushed;
        }
        continue;
      }
      std::uint64_t written = 0;
      const auto status =
          session_->write(std::span<const std::byte>{reinterpret_cast<const std::byte*>(data.data()) + offset,
                                                     static_cast<std::size_t>(size - offset)},
                          written);
      offset += written;
      switch (status) {
      case tls::Session::Status::Ok:
        if (written == 0) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
        }
        break;
      case tls::Session::Status::WantWrite:
        break;
      case tls::Session::Status::WantRead: {
        auto raw = raw_tls_read(timeout);
        if (!raw.has_value()) {
          return tl::unexpected(raw.error());
        }
        if (*raw == 0) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
        }
        break;
      }
      case tls::Session::Status::Closed:
        flush_alert_best_effort();
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ECONNRESET}});
      case tls::Session::Status::Error:
      default:
        flush_alert_best_effort();
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
      }
    }
    return {};
  }

  /// Decrypts bytes into out. Returns 1 on data, 0 on clean close/EOF, or error.
  [[nodiscard]] dojio::Result<std::int32_t> recv_into(std::string& out, std::chrono::milliseconds read_timeout,
                                                      std::chrono::milliseconds write_timeout) {
    if (!is_open()) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
    }
    const bool has_deadline = read_timeout.count() > 0;
    const auto deadline =
        has_deadline ? std::chrono::steady_clock::now() + read_timeout : std::chrono::steady_clock::time_point{};
    for (;;) {
      if (dojio::effio::check_cancelled()) {
        return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
      }
      if (session_->pending_output() > 0) {
        auto flushed = flush_tls_output(write_timeout);
        if (!flushed.has_value()) {
          return tl::unexpected(flushed.error());
        }
      }
      std::uint64_t produced = 0;
      const auto status = session_->read(plain_buf_, produced);
      if (produced > 0) {
        out.append(reinterpret_cast<const char*>(plain_buf_.data()), static_cast<std::size_t>(produced));
        return 1;
      }
      switch (status) {
      case tls::Session::Status::Ok:
      case tls::Session::Status::WantWrite:
        break;
      case tls::Session::Status::WantRead: {
        if (session_->pending_output() > 0) {
          auto flushed = flush_tls_output(write_timeout);
          if (!flushed.has_value()) {
            return tl::unexpected(flushed.error());
          }
        }
        const auto step_timeout = remaining_timeout(has_deadline, deadline, read_timeout);
        if (!step_timeout.has_value()) {
          return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ETIMEDOUT}});
        }
        auto raw = raw_tls_read(*step_timeout);
        if (!raw.has_value()) {
          return tl::unexpected(raw.error());
        }
        if (*raw == 0) {
          return 0;
        }
        break;
      }
      case tls::Session::Status::Closed:
        return 0;
      case tls::Session::Status::Error:
      default:
        flush_alert_best_effort();
        return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EBADMSG}});
      }
    }
  }

  /// Closes the TLS session (sending close_notify when graceful is true) and
  /// closes the underlying TcpTransport.
  [[nodiscard]] dojio::Result<void> close(std::chrono::milliseconds write_timeout = std::chrono::milliseconds{0},
                                          bool graceful = false) {
    if (underlying_.is_open() && session_) {
      if (graceful && session_->handshake_completed() && !dojio::effio::check_cancelled()) {
        static_cast<void>(session_->shutdown());
        if (session_->pending_output() > 0) {
          const auto close_timeout = write_timeout.count() > 0
                                         ? std::min(write_timeout, std::chrono::milliseconds{1000})
                                         : std::chrono::milliseconds{1000};
          static_cast<void>(flush_tls_output(close_timeout));
        }
      }
    }
    session_.reset();
    return underlying_.close();
  }

private:
  [[nodiscard]] dojio::Result<void> flush_tls_output(std::chrono::milliseconds timeout) {
    for (;;) {
      const std::uint64_t pending = session_->pending_output();
      if (pending == 0) {
        return {};
      }
      tls_out_.resize(static_cast<std::size_t>(pending));
      const std::uint64_t drained =
          session_->drain_output(std::span<std::byte>{reinterpret_cast<std::byte*>(tls_out_.data()), tls_out_.size()});
      if (drained == 0) {
        return {};
      }
      auto sent = underlying_.send(std::string_view{tls_out_.data(), static_cast<std::size_t>(drained)}, timeout);
      if (!sent.has_value()) {
        return tl::unexpected(sent.error());
      }
    }
  }

  [[nodiscard]] dojio::Result<std::int32_t> raw_tls_read(std::chrono::milliseconds timeout) {
    auto chunk = underlying_.recv_raw(timeout);
    if (!chunk.has_value()) {
      return tl::unexpected(chunk.error());
    }
    if (chunk->empty()) {
      return 0;
    }
    session_->feed(std::span<const std::byte>{reinterpret_cast<const std::byte*>(chunk->data()), chunk->size()});
    return 1;
  }

  [[nodiscard]] static std::optional<std::chrono::milliseconds>
  remaining_timeout(bool has_deadline, std::chrono::steady_clock::time_point deadline,
                    std::chrono::milliseconds fallback) noexcept {
    if (!has_deadline) {
      return fallback;
    }
    const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
    if (rem.count() <= 0) {
      return std::nullopt;
    }
    return rem;
  }

  void flush_alert_best_effort() {
    if (session_ && session_->pending_output() > 0 && !dojio::effio::check_cancelled()) {
      static_cast<void>(flush_tls_output(std::chrono::milliseconds{500}));
    }
  }

  // Declared first so session_ and context_ are destroyed before underlying_.
  TcpTransport underlying_;
  dojio::SharedValue<tls::Context> context_;
  std::unique_ptr<tls::Session> session_;
  std::vector<std::byte> plain_buf_;
  std::string tls_out_;
};

/// Static-polymorphic transport variant used by HTTP client and server connections.
using Transport = std::variant<TcpTransport, TlsTransport>;

[[nodiscard]] inline bool transport_is_open(const Transport& transport) noexcept {
  return std::visit([](const auto& t) noexcept { return t.is_open(); }, transport);
}

[[nodiscard]] inline bool transport_peer_alive(const Transport& transport) noexcept {
  return std::visit([](const auto& t) noexcept { return t.peer_alive(); }, transport);
}

[[nodiscard]] inline dojio::Result<void> transport_handshake(Transport& transport, std::chrono::milliseconds timeout,
                                                             std::chrono::milliseconds write_timeout,
                                                             bool verify_peer = false) {
  return std::visit(
      [timeout, write_timeout, verify_peer](auto& t) { return t.handshake(timeout, write_timeout, verify_peer); },
      transport);
}

[[nodiscard]] inline dojio::Result<void> transport_send(Transport& transport, std::string_view data,
                                                        std::chrono::milliseconds timeout) {
  return std::visit([data, timeout](auto& t) { return t.send(data, timeout); }, transport);
}

[[nodiscard]] inline dojio::Result<std::int32_t> transport_recv_into(Transport& transport, std::string& out,
                                                                     std::chrono::milliseconds read_timeout,
                                                                     std::chrono::milliseconds write_timeout) {
  return std::visit(
      [&out, read_timeout, write_timeout](auto& t) { return t.recv_into(out, read_timeout, write_timeout); },
      transport);
}

[[nodiscard]] inline dojio::Result<void>
transport_close(Transport& transport, std::chrono::milliseconds write_timeout = std::chrono::milliseconds{0},
                bool graceful = false) {
  return std::visit([write_timeout, graceful](auto& t) { return t.close(write_timeout, graceful); }, transport);
}

/// Sends a body payload slice over transport, applying chunked framing when
/// chunked is true.
[[nodiscard]] inline dojio::Result<void> transport_send_chunk(Transport& transport, std::string_view data, bool chunked,
                                                              std::string& scratch, std::chrono::milliseconds timeout) {
  if (chunked) {
    if (data.empty()) {
      return {};
    }
    scratch.clear();
    frame_chunk(scratch, data);
    return transport_send(transport, scratch, timeout);
  }
  return transport_send(transport, data, timeout);
}

/// Streams a MessageFileBody over transport using effio::pread into file_buffer.
[[nodiscard]] inline dojio::Result<void> transport_send_file_body(Transport& transport, const MessageFileBody& file,
                                                                  bool chunked, std::span<std::byte> file_buffer,
                                                                  std::string& scratch,
                                                                  std::chrono::milliseconds timeout,
                                                                  bool close_file_body) {
  const dojio::FileDescriptor source = file.descriptor;
  if (!source) {
    if (file.size != 0) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
    }
    if (chunked) {
      return transport_send(transport, "0\r\n\r\n", timeout);
    }
    return {};
  }
  std::uint64_t offset = file.offset;
  std::uint64_t remaining = file.size;
  dojio::Result<void> result{};
  while (remaining > 0) {
    const std::uint64_t wanted = std::min<std::uint64_t>(remaining, static_cast<std::uint64_t>(file_buffer.size()));
    auto read = dojio::effio::pread(source, offset, file_buffer.subspan(0, static_cast<std::size_t>(wanted)));
    if (!read.has_value() || read->size == 0) {
      result = tl::unexpected(read.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : read.error());
      break;
    }
    const std::string_view chunk{reinterpret_cast<const char*>(file_buffer.data()),
                                 static_cast<std::size_t>(read->size)};
    auto sent = transport_send_chunk(transport, chunk, chunked, scratch, timeout);
    if (!sent.has_value()) {
      result = tl::unexpected(sent.error());
      break;
    }
    offset += read->size;
    remaining -= read->size;
  }
  if (close_file_body) {
    kiwaii::detail::close_fd(source);
  }
  if (!result.has_value()) {
    return result;
  }
  if (chunked) {
    return transport_send(transport, "0\r\n\r\n", timeout);
  }
  return {};
}

/// Streams a pull-based BodySource over transport (validating size() when known).
[[nodiscard]] inline dojio::Result<void>
transport_send_source_body(Transport& transport, const dojio::BoxPtr<BodySource>& stream, bool chunked,
                           std::string& scratch, std::chrono::milliseconds timeout, bool& body_consumed) {
  if (!stream) {
    if (chunked) {
      return transport_send(transport, "0\r\n\r\n", timeout);
    }
    return {};
  }
  body_consumed = true;
  const std::optional<std::uint64_t> announced = stream->size();
  std::uint64_t written = 0;
  for (;;) {
    auto chunk = stream->next();
    if (!chunk.has_value()) {
      return tl::unexpected(chunk.error());
    }
    if (chunk->empty()) {
      break;
    }
    const std::string_view data{reinterpret_cast<const char*>(chunk->data()), chunk->size()};
    if (announced.has_value() && written + static_cast<std::uint64_t>(data.size()) > *announced) {
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
    }
    auto sent = transport_send_chunk(transport, data, chunked, scratch, timeout);
    if (!sent.has_value()) {
      return tl::unexpected(sent.error());
    }
    written += static_cast<std::uint64_t>(data.size());
  }
  if (announced.has_value() && written != *announced) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
  }
  if (chunked) {
    return transport_send(transport, "0\r\n\r\n", timeout);
  }
  return {};
}

/// Streams any MessageBody variant (file, BodySource, or memory) over transport.
[[nodiscard]] inline dojio::Result<void> transport_send_message_body(Transport& transport, const MessageBody& body,
                                                                     bool chunked, std::span<std::byte> file_buffer,
                                                                     std::string& scratch,
                                                                     std::chrono::milliseconds timeout,
                                                                     bool close_file_body, bool& body_consumed) {
  if (const auto* file = std::get_if<MessageFileBody>(&body)) {
    return transport_send_file_body(transport, *file, chunked, file_buffer, scratch, timeout, close_file_body);
  }
  if (const auto* stream_ptr = std::get_if<dojio::BoxPtr<BodySource>>(&body)) {
    return transport_send_source_body(transport, *stream_ptr, chunked, scratch, timeout, body_consumed);
  }
  const std::string_view view = memory_body_view(body);
  auto sent = transport_send_chunk(transport, view, chunked, scratch, timeout);
  if (!sent.has_value()) {
    return sent;
  }
  if (chunked) {
    return transport_send(transport, "0\r\n\r\n", timeout);
  }
  return {};
}

} // namespace kiwaii::http::detail
