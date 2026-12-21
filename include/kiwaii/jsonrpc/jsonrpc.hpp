// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Direct-style asynchronous JSON-RPC 2.0 client and server dispatcher built
/// on kiwaii::http and dojio::effio.
///
/// Server:
///   - JSONRpc2Dispatcher is NOT a standalone server: it implements the
///     kiwaii::http::ServerDispatcher concept, so any ordinary kiwaii HTTP
///     server becomes a JSON-RPC 2.0 server by mounting it on its Router
///     under the prefix the dispatcher carries:
///
///       kiwaii::jsonrpc::JSONRpc2Dispatcher rpc{"/rpc"};
///       rpc.register_method("echo", [](const RpcRequest& req) { return req.params_json; });
///       router.mount(std::move(rpc));
///
///   - Parses incoming JSON-RPC 2.0 requests (single or batch) with
///     nlohmann::json and serializes responses with it as well.
///   - Method handlers are plain direct-style callables that may suspend on
///     dojio::effio I/O before returning a JSON result string or an RpcError.
///
/// Client:
///   - Built on kiwaii::http::Client (connection pooling, keep-alive, HTTPS).
///   - Supports single calls, notifications (no id), and batch calls.

#include <cstdint>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/result.hpp>

#include <tl/expected.hpp>

#include <kiwaii/http/client.hpp>
#include <kiwaii/http/message.hpp>
#include <kiwaii/http/url.hpp>
#include <kiwaii/json_escape.hpp>

namespace kiwaii::jsonrpc {

/// Standard JSON-RPC 2.0 error codes (Section 5.1).
enum class ErrorCode : std::int32_t {
  ParseError = -32700,
  InvalidRequest = -32600,
  MethodNotFound = -32601,
  InvalidParams = -32602,
  InternalError = -32603,
  ServerErrorStart = -32000,
  ServerErrorEnd = -32099,
};

/// JSON-RPC 2.0 error object.
struct RpcError {
  std::int32_t code = static_cast<std::int32_t>(ErrorCode::InternalError);
  std::string message;
  /// Optional raw JSON value for the "data" member.
  std::optional<std::string> data_json;

  [[nodiscard]] static RpcError make(ErrorCode error_code, std::string msg,
                                     std::optional<std::string> data = std::nullopt) {
    return RpcError{static_cast<std::int32_t>(error_code), std::move(msg), std::move(data)};
  }

  [[nodiscard]] static RpcError custom(std::int32_t error_code, std::string msg,
                                       std::optional<std::string> data = std::nullopt) {
    return RpcError{error_code, std::move(msg), std::move(data)};
  }
};

/// JSON-RPC 2.0 request identifier: null (std::monostate), integer, or string.
using RequestId = std::variant<std::monostate, std::int64_t, std::string>;

/// Parsed JSON-RPC 2.0 request passed to a registered method handler.
struct RpcRequest {
  std::string method;
  /// Canonical JSON text of the "params" member (object or array), or empty when omitted.
  std::string params_json;
  /// Absent for JSON-RPC notifications; present (including null) for calls expecting a response.
  std::optional<RequestId> id;

  [[nodiscard]] bool is_notification() const noexcept { return !id.has_value(); }
};

/// Parsed JSON-RPC 2.0 response received by a client.
struct RpcResponse {
  RequestId id;
  /// On success: raw JSON text of the "result" member. On failure: RpcError.
  tl::expected<std::string, RpcError> result;

  [[nodiscard]] bool ok() const noexcept { return result.has_value(); }
};

/// One item in a JSON-RPC 2.0 batch request sent by Client::call_batch().
struct BatchCall {
  std::string method;
  std::string params_json = "{}";
  bool notification = false;
};

/// JSON string escaping helpers shared with the rest of kiwaii.
using ::kiwaii::escape_json_string;
using ::kiwaii::quote_json;

/// Serializes a RequestId as JSON ("null", integer, or quoted string).
[[nodiscard]] std::string serialize_id(const RequestId& id);

/// Extracts a top-level string field from a JSON object string.
[[nodiscard]] std::optional<std::string> extract_json_string(std::string_view json, std::string_view field);

/// Extracts a top-level signed 64-bit integer field from a JSON object string.
[[nodiscard]] std::optional<std::int64_t> extract_json_int(std::string_view json, std::string_view field);

/// Extracts a top-level field's raw minified JSON representation from a JSON object string.
[[nodiscard]] std::optional<std::string> extract_json_raw(std::string_view json, std::string_view field);

/// Returns true when json is syntactically valid JSON.
[[nodiscard]] bool is_valid_json(std::string_view json);

namespace detail {

/// Type-erased JSON-RPC method handler (no std::function).
struct MethodHandlerBase {
  MethodHandlerBase() = default;
  MethodHandlerBase(const MethodHandlerBase&) = delete;
  MethodHandlerBase& operator=(const MethodHandlerBase&) = delete;
  virtual ~MethodHandlerBase() = default;

  virtual tl::expected<std::string, RpcError> call(const RpcRequest& request) = 0;
};

template <class Function> struct MethodHandlerModel final : MethodHandlerBase {
  explicit MethodHandlerModel(Function function) : function_(std::move(function)) {}

  tl::expected<std::string, RpcError> call(const RpcRequest& request) override {
    using Return = std::decay_t<std::invoke_result_t<Function&, const RpcRequest&>>;
    if constexpr (std::is_same_v<Return, std::string>) {
      return tl::expected<std::string, RpcError>{function_(request)};
    } else {
      static_assert(std::is_same_v<Return, tl::expected<std::string, RpcError>>,
                    "JSON-RPC handler must return std::string or tl::expected<std::string, RpcError>");
      return function_(request);
    }
  }

  Function function_;
};

template <class Function>
[[nodiscard]] dojio::BoxPtr<MethodHandlerBase> make_method_handler(std::pmr::memory_resource* resource,
                                                                   Function function) {
  static_assert(std::is_invocable_v<Function&, const RpcRequest&>,
                "JSON-RPC handler must be invocable as handler(const RpcRequest&)");
  std::pmr::polymorphic_allocator<MethodHandlerModel<Function>> allocator{resource};
  return dojio::BoxPtr<MethodHandlerModel<Function>>::make_with_allocator(allocator, std::move(function));
}

} // namespace detail

/// Tunables for JSONRpc2Dispatcher.
struct ServerOptions {
  /// Maximum number of calls allowed in a single JSON-RPC batch array.
  std::uint32_t max_batch_size = 64;
  /// Maximum JSON payload size accepted by handle_json / handle in bytes.
  std::uint64_t max_payload_size = 4 * 1024 * 1024;
  /// Upstream memory resource for handler type erasure, response building and
  /// the per-call serialization pools.
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
  /// When true, a request whose "id" member is present but JSON null is rejected
  /// with InvalidRequest. The MCP base protocol forbids null request ids, while
  /// JSON-RPC 2.0 merely discourages them, so this is off by default.
  bool reject_null_request_id = false;
};

/// JSON-RPC 2.0 server dispatcher: implements kiwaii::http::ServerDispatcher.
///
/// Mount it on a Router (Router::mount) to turn any kiwaii HTTP server into a
/// JSON-RPC 2.0 endpoint under the prefix given at construction. Register all
/// methods before mounting: the dispatcher is moved into the router.
///
/// Only POST is served (serves()); the router answers 405 with Allow: POST for
/// other methods on the prefix, and requests beneath the prefix (non-empty
/// sub-path) are answered 404 by handle().
class JSONRpc2Dispatcher {
public:
  explicit JSONRpc2Dispatcher(std::string prefix, ServerOptions options = {});

  JSONRpc2Dispatcher(JSONRpc2Dispatcher&&) noexcept = default;
  JSONRpc2Dispatcher& operator=(JSONRpc2Dispatcher&&) noexcept = default;
  JSONRpc2Dispatcher(const JSONRpc2Dispatcher&) = delete;
  JSONRpc2Dispatcher& operator=(const JSONRpc2Dispatcher&) = delete;

  /// Registers a JSON-RPC method handler. Handler is invoked as
  /// handler(const RpcRequest&) and returns either a raw JSON result string or
  /// tl::expected<std::string, RpcError>. It may suspend on dojio::effio I/O.
  template <class Handler> void register_method(std::string_view name, Handler handler) {
    register_method_box(name, detail::make_method_handler(options_.resource, std::move(handler)));
  }

  /// True when a method with the given name is registered.
  [[nodiscard]] bool has_method(std::string_view name) const noexcept;

  /// Number of registered methods.
  [[nodiscard]] std::uint64_t method_count() const noexcept { return static_cast<std::uint64_t>(methods_.size()); }

  /// Parses and dispatches a raw JSON-RPC 2.0 request (single or batch).
  /// Returns std::nullopt when the request consists solely of notifications.
  [[nodiscard]] std::optional<std::string> handle_json(std::string_view payload) const;

  /// Mount prefix of this dispatcher (ServerDispatcher concept).
  [[nodiscard]] std::string_view prefix() const noexcept { return prefix_; }
  /// JSON-RPC over HTTP answers POST only (ServerDispatcher concept).
  [[nodiscard]] bool serves(http::Method method) const noexcept { return method == http::Method::Post; }
  /// HTTP entry point of the mounted endpoint (ServerDispatcher concept):
  /// validates POST + JSON content type and dispatches the body as JSON-RPC
  /// 2.0. Answers 200 OK with application/json for calls, 202 Accepted for
  /// notifications, 405 for non-POST, 415 for an unsupported Content-Type,
  /// 413 when the payload exceeds max_payload_size, and 404 for a non-empty
  /// sub-path. May suspend through the method handlers.
  [[nodiscard]] dojio::Result<http::ServerResponseBuilder> handle(const http::Request& request,
                                                                  std::string_view sub_path) const;

private:
  void register_method_box(std::string_view name, dojio::BoxPtr<detail::MethodHandlerBase> handler);

  std::string prefix_;
  ServerOptions options_;
  std::unordered_map<std::string, dojio::BoxPtr<detail::MethodHandlerBase>> methods_;
};

/// Tunables for jsonrpc::Client.
struct ClientOptions {
  /// Underlying HTTP client options (timeouts, TLS CA, pool limits, etc.).
  http::ClientOptions http;
  /// Extra HTTP headers attached to every JSON-RPC POST request (e.g. Accept).
  std::vector<std::pair<std::string, std::string>> extra_headers;
};

/// Direct-style asynchronous JSON-RPC 2.0 client over HTTP/HTTPS.
class Client {
public:
  /// Creates a JSON-RPC 2.0 client targeting endpoint (e.g. http://127.0.0.1:8080/rpc).
  [[nodiscard]] static dojio::Result<Client> create(http::Url endpoint, ClientOptions options = {});

  Client(Client&&) noexcept = default;
  Client& operator=(Client&&) noexcept = default;
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;

  /// Invokes a remote JSON-RPC 2.0 method and waits for the matching response.
  /// params_json must be a valid JSON object or array (or empty to omit params).
  [[nodiscard]] dojio::Result<RpcResponse> call(std::string_view method, std::string_view params_json = "{}");

  /// Sends a JSON-RPC 2.0 notification (no id; server returns no JSON result).
  [[nodiscard]] dojio::Result<void> notify(std::string_view method, std::string_view params_json = "{}");

  /// Sends a JSON-RPC 2.0 batch request and returns the parsed responses.
  [[nodiscard]] dojio::Result<std::vector<RpcResponse>> call_batch(std::span<const BatchCall> calls);

private:
  Client(http::Client http_client, http::Url endpoint, std::vector<std::pair<std::string, std::string>> extra_headers);

  [[nodiscard]] dojio::Result<http::Response> post_json(std::string_view payload);

  http::Client http_;
  http::Url endpoint_;
  std::vector<std::pair<std::string, std::string>> extra_headers_;
  std::int64_t next_id_ = 1;
};

} // namespace kiwaii::jsonrpc
