// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Direct-style asynchronous HTTP/1.1 client built entirely on dojio::effio.
///
/// Every operation is a plain function that suspends the calling fiber until
/// the network exchange completes and returns the response by value: there is
/// no callback, no operation id and no blocking syscall. The calling thread
/// must already run inside a dojio::effio fiber.
///
/// Client exposes a convenience API with an idle keep-alive connection pool
/// (request/get/post) and an explicit Connection handle for pipelining:
///
///   auto client = http::Client::create();
///   auto response = client->get("http://127.0.0.1:8080/ping");
///
///   http::Connection connection = ...;
///   auto responses = connection.pipeline(requests);
///
/// The client speaks HTTP/1.1 (RFC 9112 / RFC 9110): keep-alive, Content-Length
/// and chunked bodies, read-until-close responses, transparent gzip/deflate
/// decoding, HTTPS with certificate verification, and request/response size
/// limits and timeouts enabled by default.

#include <chrono>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <string>
#include <string_view>
#include <vector>

#include <dojio/result.hpp>

#include <kiwaii/dns/resolver.hpp>
#include <kiwaii/http/message.hpp>
#include <kiwaii/http/url.hpp>

namespace kiwaii::http {

/// Options of one convenience Client request.
struct RequestOptions {
  /// Request body (empty for a body-less request).
  std::string_view body{};
  /// Content-Type set when the body is not empty.
  std::string_view content_type = "application/octet-stream";
};

/// Tunables of an HTTP Client and its connections.
struct ClientOptions {
  /// Maximum number of idle keep-alive connections kept pooled across origins.
  std::uint64_t max_idle_connections = 64;
  /// Maximum accepted size of one response head (status-line + header fields).
  std::uint64_t max_header_size = 64 * 1024;
  /// Maximum accepted decoded response body size (0 = unlimited).
  std::uint64_t max_body_size = 16 * 1024 * 1024;
  /// Maximum accepted size of a transparently decompressed response body.
  std::uint64_t max_decompressed_body_size = 16 * 1024 * 1024;
  /// TCP connect timeout; 0 disables it.
  std::chrono::milliseconds connect_timeout{10000};
  /// Per-socket-operation timeout of a request; 0 disables it.
  std::chrono::milliseconds request_timeout{30000};
  /// Size of a connection receive buffer and TLS plaintext chunk.
  std::uint32_t read_buffer_size = 16 * 1024;
  /// Value of the automatic User-Agent header.
  std::string user_agent = "kiwaii-http-client/0.1";
  /// PEM CA bundle used as the TLS trust anchor; empty uses the system store.
  std::string ca_file;
  /// DNS resolver configuration used when a URL host is not an IPv4 literal.
  dns::ResolverOptions resolver{};
  /// Advertise "Accept-Encoding: gzip, deflate" and decode gzip/deflate responses.
  bool compression = true;
  /// Verify the TLS peer certificate against the trust store and server name.
  bool verify_peer = true;
  /// Disable Nagle's algorithm (TCP_NODELAY) on the connections.
  bool tcp_nodelay = true;
  /// Memory resource backing response parsing / returned response fields. It
  /// must outlive every returned Response (the process default resource is safe).
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  /// Total deadline for one public client operation, including DNS resolution,
  /// connection establishment, TLS, socket I/O and automatic retries.
  /// Non-positive values disable it. request_timeout remains a per-socket-operation
  /// limit. Nested DNS operations retain their own total_timeout as an additional cap.
  std::chrono::milliseconds total_request_timeout{30000};
};

class Connection;

/// Direct-style HTTP/1.1 client acting as a session manager with a keep-alive
/// connection reuse pool keyed by (scheme, host, port).
///
/// Multi-fiber safe on a single scheduler thread: one Client may be shared
/// across concurrent fibers calling send/request/get/post/open as long as the
/// Client (and options.resource) outlives every active request. Not thread-safe:
/// all fibers using a Client must run on the same scheduler thread.
///
/// Pooled connections are reused transparently; if a server arbitrarily closes
/// an idle pooled connection before responding to the reused request, Client
/// discards it and retries once on a fresh connection for idempotent methods
/// with replayable bodies. Non-idempotent requests are never retried automatically.
/// Connections with unexpected buffered response bytes are not returned to the pool.
class Client {
public:
  /// Builds a client. No I/O is performed here; /etc/resolv.conf is read lazily
  /// on the first non-IPv4 host lookup. Validates the size limits.
  [[nodiscard]] static dojio::Result<Client> create(ClientOptions options = {});

  Client(Client&& other) noexcept;
  Client& operator=(Client&& other) noexcept;
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;
  ~Client();

  /// Effective options.
  [[nodiscard]] const ClientOptions& options() const noexcept;

  /// Sends one request through the keep-alive pool. The request URL provides
  /// the origin and target; headers and body are sent as provided (defaults and
  /// Host are filled by the connection).
  [[nodiscard]] dojio::Result<Response> send(ClientRequestBuilder request);

  /// Sends one request through the keep-alive pool.
  [[nodiscard]] dojio::Result<Response> request(Method method, const Url& url, RequestOptions options = {});
  [[nodiscard]] dojio::Result<Response> request(Method method, std::string_view url_text, RequestOptions options = {});

  /// Convenience helpers.
  [[nodiscard]] dojio::Result<Response> get(std::string_view url_text) { return request(Method::Get, url_text); }
  [[nodiscard]] dojio::Result<Response> get(const Url& url) { return request(Method::Get, url); }
  [[nodiscard]] dojio::Result<Response> post(std::string_view url_text, std::string_view body,
                                             std::string_view content_type = "application/x-www-form-urlencoded") {
    return request(Method::Post, url_text, RequestOptions{body, content_type});
  }
  [[nodiscard]] dojio::Result<Response> post(const Url& url, std::string_view body,
                                             std::string_view content_type = "application/x-www-form-urlencoded") {
    return request(Method::Post, url, RequestOptions{body, content_type});
  }

  /// Opens a dedicated connection to url, outside the idle pool. The
  /// connection supports explicit pipelining through Connection::pipeline.
  [[nodiscard]] dojio::Result<Connection> open(const Url& url);

private:
  [[nodiscard]] dojio::Result<Response> send_impl(ClientRequestBuilder request);

  struct Impl;
  explicit Client(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

/// A direct-style HTTP/1.1 connection (plain TCP or TLS over TCP).
/// Move-only and single-fiber (must not be shared concurrently across fibers).
/// Send and receive are ordered; pipeline() coalesces several requests in one
/// write and reads the responses in order.
class Connection {
public:
  Connection(Connection&& other) noexcept;
  Connection& operator=(Connection&& other) noexcept;
  Connection(const Connection&) = delete;
  Connection& operator=(const Connection&) = delete;
  ~Connection();

  /// Serializes and sends one request (fills Host/User-Agent/Connection and
  /// framing defaults when absent). Validates the target and header fields.
  [[nodiscard]] dojio::Result<void> send(ClientRequestBuilder request);

  /// Reads the next response; request_method is the method of the matching
  /// request (HEAD responses carry no body).
  [[nodiscard]] dojio::Result<Response> receive(Method request_method);

  /// send() followed by receive().
  [[nodiscard]] dojio::Result<Response> exchange(ClientRequestBuilder request);

  /// Sends all requests in one coalesced write, then reads exactly
  /// requests.size() responses in order. On any error the connection becomes
  /// unusable.
  [[nodiscard]] dojio::Result<std::vector<Response>> pipeline(const std::vector<ClientRequestBuilder>& requests);

  /// Closes the connection (idempotent).
  [[nodiscard]] dojio::Result<void> close();

  /// True while the socket is open and the connection can still be reused.
  [[nodiscard]] bool valid() const noexcept;

private:
  [[nodiscard]] dojio::Result<void> send_impl(ClientRequestBuilder request);
  [[nodiscard]] dojio::Result<Response> receive_impl(Method request_method);
  [[nodiscard]] dojio::Result<Response> exchange_impl(ClientRequestBuilder request);
  [[nodiscard]] dojio::Result<std::vector<Response>> pipeline_impl(const std::vector<ClientRequestBuilder>& requests);

  struct Impl;
  friend class Client;
  explicit Connection(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

} // namespace kiwaii::http
