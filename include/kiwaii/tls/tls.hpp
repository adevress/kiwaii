// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// TLS client and server support for kiwaii, built on OpenSSL with memory BIOs.
///
/// The session never touches a socket directly: the caller pumps the encrypted
/// bytes between the session and the (dojio-driven, non-blocking) socket, so
/// the whole TLS exchange stays asynchronous and single threaded.
///
/// Client contexts verify the peer chain against the system trust store (or an
/// explicit CA bundle) and check the expected host name (SNI is sent as well).
/// Server contexts default to TLS 1.3 and load certificates from PEM files or
/// in-memory PEM buffers.

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include <dojio/dojio_memory.hpp>

#include <tl/expected.hpp>

namespace kiwaii::tls {

/// Supported TLS protocol versions.
enum class ProtocolVersion : std::uint8_t {
  Tls1_2 = 0,
  Tls1_3 = 1,
};

/// Configuration for creating a server-side TLS Context.
///
/// Provide either (cert_file, key_file) or (cert_pem, key_pem). When both are
/// omitted or mismatched, Context::create_server returns an error message.
struct ServerConfig {
  /// Path to a PEM certificate file (or full certificate chain file).
  std::string cert_file;
  /// Path to the matching PEM private key file.
  std::string key_file;
  /// In-memory PEM certificate (or full chain), used when cert_file is empty.
  std::string cert_pem;
  /// In-memory PEM private key, used when key_file is empty.
  std::string key_pem;
  /// Optional OpenSSL TLS 1.3 cipher suites list (e.g. "TLS_AES_256_GCM_SHA384").
  std::string cipher_suites;
  /// Minimum TLS protocol version accepted by the server (default: TLS 1.3).
  ProtocolVersion min_version = ProtocolVersion::Tls1_3;
  /// Maximum TLS protocol version accepted by the server (default: TLS 1.3).
  ProtocolVersion max_version = ProtocolVersion::Tls1_3;
};

/// Shared TLS context (client or server): trust store / certificate chain and
/// protocol defaults. Create one per process (or per thread) and share it
/// between sessions.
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
  [[nodiscard]] static tl::expected<dojio::SharedValue<Context>, std::string> create(std::string_view ca_file = {},
                                                                                     bool verify_peer = true);

  /// Creates a server context from config (defaults to TLS 1.3).
  /// Validates the certificate chain and verifies that the private key matches
  /// the leaf certificate.
  [[nodiscard]] static tl::expected<dojio::SharedValue<Context>, std::string> create_server(const ServerConfig& config);

  ~Context();
  Context(const Context&) = delete;
  Context& operator=(const Context&) = delete;
  Context(Context&&) = delete;
  Context& operator=(Context&&) = delete;

  /// True when this context verifies the peer certificate.
  [[nodiscard]] bool verify_peer() const;

  /// True when this context was created for server-side sessions.
  [[nodiscard]] bool is_server() const;

private:
  friend class Session;

  struct Impl;

  /// The OpenSSL SSL_CTX (opaque: no OpenSSL type leaks into the header).
  [[nodiscard]] Impl& impl() const;

public:
  /// Adopts a configured implementation. Public so dojio::SharedValue can
  /// construct the context; Impl is private so external callers cannot invoke it.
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

  /// Creates a client session for server_name (SNI + certificate host name check).
  ///
  /// server_name must not contain an embedded NUL character. If it is empty,
  /// no SNI is sent and no expected host name is configured: certificate chain
  /// verification still follows the Context, but host name verification is
  /// disabled. Callers requiring authenticated HTTPS must provide a non-empty
  /// name. Failures to configure SNI or host name verification are returned as
  /// errors instead of being ignored.
  [[nodiscard]] static tl::expected<std::unique_ptr<Session>, std::string> create(Context& context,
                                                                                  std::string_view server_name);

  /// Creates a server session bound to a server Context.
  [[nodiscard]] static tl::expected<std::unique_ptr<Session>, std::string> create_server(Context& context);

  ~Session();
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;
  Session(Session&&) = delete;
  Session& operator=(Session&&) = delete;

  /// Drives the handshake. Status::Ok means it completed.
  Status handshake();
  /// True once the handshake completed.
  [[nodiscard]] bool handshake_completed() const;
  /// True when the peer certificate validated (chain and, for a non-empty
  /// server_name, host name).
  [[nodiscard]] bool verify_ok() const;

  /// True when OpenSSL already buffered undecoded or decrypted input. Used by
  /// the HTTP client to avoid reusing an idle connection that still carries
  /// unexpected response bytes.
  [[nodiscard]] bool has_pending_input() const;

  /// Decrypts up to out.size() bytes into out; n receives the byte count.
  /// At most the maximum positive OpenSSL int size is passed per call; callers
  /// can process the remainder of a larger span with subsequent calls.
  Status read(std::span<std::byte> out, std::uint64_t& n);
  /// Encrypts up to in.size() bytes; n receives the byte count consumed.
  /// At most the maximum positive OpenSSL int size is passed per call; callers
  /// can process the remainder of a larger span with subsequent calls.
  Status write(std::span<const std::byte> in, std::uint64_t& n);

  /// Queues encrypted bytes received from the peer, in bounded OpenSSL-sized
  /// chunks when the span is larger than the maximum positive int size.
  void feed(std::span<const std::byte> encrypted);
  /// Number of encrypted bytes waiting to be written to the peer.
  [[nodiscard]] std::uint64_t pending_output() const;
  /// Copies up to out.size() pending encrypted bytes into out; returns the count.
  /// At most the maximum positive OpenSSL int size is copied per call.
  std::uint64_t drain_output(std::span<std::byte> out);

  /// Initiates a clean TLS shutdown (sends close_notify into the output BIO).
  Status shutdown();

  /// Negotiated TLS protocol version string (e.g. "TLSv1.3"), or empty before handshake.
  [[nodiscard]] std::string protocol_version() const;

  /// Negotiated TLS cipher name, or empty before handshake.
  [[nodiscard]] std::string cipher_name() const;

  /// Human readable description of the last error.
  [[nodiscard]] std::string last_error() const;

private:
  struct Impl;
  explicit Session(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

} // namespace kiwaii::tls
