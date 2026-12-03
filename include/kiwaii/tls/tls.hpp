#pragma once

/// TLS client support for kiwaii, built on OpenSSL with memory BIOs.
///
/// The session never touches a socket directly: the caller pumps the encrypted
/// bytes between the session and the (dojio-driven, non-blocking) socket, so
/// the whole TLS exchange stays asynchronous and single threaded.
///
/// Certificate verification is always on: the peer chain is validated against
/// the system trust store and the expected host name (SNI is sent as well).

#include <cstdint>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>

#include <dojio/dojio_memory.hpp>

#include <tl/expected.hpp>

namespace kiwaii::tls {

/// Shared TLS client context: trust store and protocol defaults. Create one per
/// process (or per thread) and share it between sessions.
class Context {
public:
  /// Creates a client context. With an empty ca_file the system trust store is
  /// loaded; otherwise ca_file (a PEM bundle) is used as the trust anchor set.
  ///
  /// verify_peer = false disables certificate verification entirely (the peer
  /// certificate, including a self-signed one, is accepted); the trust store is
  /// then not loaded.
  /// The shared context is returned through a dojio::SharedValue (dojio rule #2),
  /// the non-atomic shared owner dojio recommends over std::shared_ptr.
  static dojio::SharedValue<Context> create(std::string_view ca_file = {}, bool verify_peer = true);

  ~Context();
  Context(const Context&) = delete;
  Context& operator=(const Context&) = delete;
  Context(Context&&) = delete;
  Context& operator=(Context&&) = delete;

  struct Impl;

  /// The OpenSSL SSL_CTX (opaque: no OpenSSL type leaks into the header).
  [[nodiscard]] Impl& impl() const;

  /// True when this context verifies the peer certificate.
  [[nodiscard]] bool verify_peer() const;

  /// Adopts a configured implementation. Public so dojio::SharedValue can
  /// construct the context; not meant to be called directly.
  explicit Context(std::unique_ptr<Impl> impl);

private:
  std::unique_ptr<Impl> impl_;
};

/// A TLS session over a byte stream.
class Session {
public:
  /// Outcome of a handshake / read / write step.
  enum class Status : std::uint8_t {
    Ok,        ///< handshake progressed/completed, or n bytes were transferred
    WantRead,  ///< needs more encrypted bytes from the peer (feed())
    WantWrite, ///< has encrypted bytes to send to the peer (drain_output())
    Closed,    ///< the peer closed the TLS stream cleanly
    Error,     ///< a fatal TLS error (see last_error())
  };

  /// Creates a session for server_name (SNI + certificate host name check).
  static tl::expected<std::unique_ptr<Session>, std::string> create(Context& context, std::string server_name);

  ~Session();
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;
  Session(Session&&) = delete;
  Session& operator=(Session&&) = delete;

  /// Drives the handshake. Status::Ok means it completed.
  Status handshake();
  /// True once the handshake completed.
  [[nodiscard]] bool handshake_completed() const;
  /// True when the peer certificate validated (chain and host name).
  [[nodiscard]] bool verify_ok() const;

  /// Decrypts up to out.size() bytes into out; n receives the byte count.
  Status read(std::span<std::byte> out, std::uint64_t& n);
  /// Encrypts up to in.size() bytes; n receives the byte count consumed.
  Status write(std::span<const std::byte> in, std::uint64_t& n);

  /// Queues encrypted bytes received from the peer.
  void feed(std::span<const std::byte> encrypted);
  /// Number of encrypted bytes waiting to be written to the peer.
  [[nodiscard]] std::uint64_t pending_output() const;
  /// Copies up to out.size() pending encrypted bytes into out; returns the count.
  std::uint64_t drain_output(std::span<std::byte> out);

  /// Human readable description of the last error.
  [[nodiscard]] std::string last_error() const;

private:
  struct Impl;
  explicit Session(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

} // namespace kiwaii::tls
