// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/jsonrpc/jsonrpc.hpp>

#include <simdjson.h>

#include <cerrno>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <fmt/format.h>

namespace kiwaii::jsonrpc {

namespace {

[[nodiscard]] dojio::ErrorCode make_io_error(std::int32_t error) noexcept {
  return dojio::ErrorCode{dojio::IoError{error}};
}

/// Returns the JSON member named key of obj, or nullopt when absent.
[[nodiscard]] std::optional<simdjson::dom::element> find_member(const simdjson::dom::object& obj,
                                                                std::string_view key) {
  simdjson::dom::element elem;
  if (obj.at_key(key).get(elem) != simdjson::SUCCESS) {
    return std::nullopt;
  }
  return elem;
}

/// Extracts a top-level string member named key from obj, if present and a string.
[[nodiscard]] std::optional<std::string_view> get_string_member(const simdjson::dom::object& obj,
                                                                std::string_view key) {
  const auto elem = find_member(obj, key);
  if (!elem.has_value()) {
    return std::nullopt;
  }
  std::string_view value;
  if (elem->get_string().get(value) != simdjson::SUCCESS) {
    return std::nullopt;
  }
  return value;
}

/// Extracts a top-level int64 member named key from obj, if present and an integer.
[[nodiscard]] std::optional<std::int64_t> get_int_member(const simdjson::dom::object& obj, std::string_view key) {
  const auto elem = find_member(obj, key);
  if (!elem.has_value()) {
    return std::nullopt;
  }
  std::int64_t value = 0;
  if (elem->get_int64().get(value) != simdjson::SUCCESS) {
    return std::nullopt;
  }
  return value;
}

/// Parses json as a JSON object and runs func on the DOM object while the
/// parser is still alive. func returns an optional and is only called on a
/// well-formed JSON object.
template <class Func>
[[nodiscard]] auto inspect_json_object(std::string_view json, Func&& func)
    -> std::invoke_result_t<Func&, simdjson::dom::object&> {
  using Result = std::invoke_result_t<Func&, simdjson::dom::object&>;
  if (json.empty()) {
    return Result{};
  }
  simdjson::dom::parser parser;
  simdjson::padded_string padded{json.data(), json.size()};
  simdjson::dom::element root;
  if (parser.parse(padded).get(root) != simdjson::SUCCESS) {
    return Result{};
  }
  simdjson::dom::object obj;
  if (root.get_object().get(obj) != simdjson::SUCCESS) {
    return Result{};
  }
  return func(obj);
}

/// Parses a client response body and runs func on the root DOM element while
/// the parser is still alive. Malformed or empty bodies become -EBADMSG.
template <class Func>
[[nodiscard]] auto inspect_response_json(std::string_view body, Func&& func)
    -> std::invoke_result_t<Func&, simdjson::dom::element&> {
  using Result = std::invoke_result_t<Func&, simdjson::dom::element&>;
  if (body.empty()) {
    return Result{tl::unexpected(make_io_error(-EBADMSG))};
  }
  simdjson::dom::parser parser;
  simdjson::padded_string padded{body.data(), body.size()};
  simdjson::dom::element root;
  if (parser.parse(padded).get(root) != simdjson::SUCCESS) {
    return Result{tl::unexpected(make_io_error(-EBADMSG))};
  }
  return func(root);
}

std::string serialize_error_object(const RpcError& err) {
  if (err.data_json.has_value() && !err.data_json->empty() && is_valid_json(*err.data_json)) {
    return fmt::format("{{\"code\":{},\"message\":{},\"data\":{}}}", err.code, quote_json(err.message), *err.data_json);
  }
  return fmt::format("{{\"code\":{},\"message\":{}}}", err.code, quote_json(err.message));
}

std::string serialize_error_response(const RequestId& id, const RpcError& err) {
  return fmt::format("{{\"jsonrpc\":\"2.0\",\"error\":{},\"id\":{}}}", serialize_error_object(err), serialize_id(id));
}

std::string serialize_result_response(const RequestId& id, std::string_view result_json) {
  const std::string_view value = result_json.empty() ? "null" : result_json;
  return fmt::format("{{\"jsonrpc\":\"2.0\",\"result\":{},\"id\":{}}}", value, serialize_id(id));
}

/// Validates Content-Type for JSON-RPC over HTTP: empty is tolerated for
/// convenience, otherwise the media type must be application/json or
/// application/json-rpc (ignoring parameters like ; charset=utf-8).
bool is_json_content_type(std::string_view header) {
  if (header.empty()) {
    return true;
  }
  const std::size_t semi = header.find(';');
  std::string_view media = semi == std::string_view::npos ? header : header.substr(0, semi);
  while (!media.empty() && (media.front() == ' ' || media.front() == '\t')) {
    media.remove_prefix(1);
  }
  while (!media.empty() && (media.back() == ' ' || media.back() == '\t')) {
    media.remove_suffix(1);
  }
  return http::header_name_equals(media, "application/json") || http::header_name_equals(media, "application/json-rpc");
}

/// Parses a JSON-RPC 2.0 id element. Returns nullopt if the type is invalid
/// (e.g. boolean, array, object, or non-integer float).
std::optional<RequestId> parse_id_element(simdjson::dom::element elem) {
  switch (elem.type()) {
  case simdjson::dom::element_type::NULL_VALUE:
    return RequestId{std::monostate{}};
  case simdjson::dom::element_type::INT64: {
    std::int64_t val = 0;
    if (elem.get_int64().get(val) == simdjson::SUCCESS) {
      return RequestId{val};
    }
    return std::nullopt;
  }
  case simdjson::dom::element_type::UINT64: {
    std::uint64_t val = 0;
    if (elem.get_uint64().get(val) == simdjson::SUCCESS && val <= static_cast<std::uint64_t>(INT64_MAX)) {
      return RequestId{static_cast<std::int64_t>(val)};
    }
    return std::nullopt;
  }
  case simdjson::dom::element_type::STRING: {
    std::string_view sv;
    if (elem.get_string().get(sv) == simdjson::SUCCESS) {
      return RequestId{std::string{sv}};
    }
    return std::nullopt;
  }
  case simdjson::dom::element_type::DOUBLE:
  case simdjson::dom::element_type::BOOL:
  case simdjson::dom::element_type::ARRAY:
  case simdjson::dom::element_type::OBJECT:
  default:
    return std::nullopt;
  }
}

/// Extracted representation of one item in a single or batch JSON-RPC request.
/// Extracting into plain C++ values BEFORE calling any handler ensures the
/// simdjson parser is never alive across a dojio::effio fiber suspension.
struct ParsedItem {
  bool valid = false;
  RpcRequest request;
  RpcError error;
  RequestId error_id{std::monostate{}};
};

ParsedItem extract_request_item(simdjson::dom::element elem, bool reject_null_request_id) {
  ParsedItem item;
  if (elem.type() != simdjson::dom::element_type::OBJECT) {
    item.error = RpcError::make(ErrorCode::InvalidRequest, "request must be a JSON object");
    return item;
  }
  simdjson::dom::object obj;
  if (elem.get_object().get(obj) != simdjson::SUCCESS) {
    item.error = RpcError::make(ErrorCode::InvalidRequest, "invalid JSON object");
    return item;
  }

  // Extract id first (if present) so error responses can echo valid ids.
  if (const auto id_elem = find_member(obj, "id"); id_elem.has_value()) {
    // MCP forbids a null request id; JSON-RPC 2.0 permits (but discourages) it.
    if (reject_null_request_id && id_elem->type() == simdjson::dom::element_type::NULL_VALUE) {
      item.error = RpcError::make(ErrorCode::InvalidRequest, "request 'id' must not be null");
      return item;
    }
    auto parsed_id = parse_id_element(*id_elem);
    if (!parsed_id.has_value()) {
      item.error = RpcError::make(ErrorCode::InvalidRequest, "invalid 'id' type");
      return item;
    }
    item.request.id = *parsed_id;
    item.error_id = *parsed_id;
  }

  // Validate "jsonrpc": "2.0".
  if (get_string_member(obj, "jsonrpc").value_or("") != "2.0") {
    item.error = RpcError::make(ErrorCode::InvalidRequest, "missing or invalid 'jsonrpc' version (expected \"2.0\")");
    return item;
  }

  // Validate "method": string.
  const auto method_str = get_string_member(obj, "method");
  if (!method_str.has_value() || method_str->empty()) {
    item.error = RpcError::make(ErrorCode::InvalidRequest, "missing or invalid 'method'");
    return item;
  }
  item.request.method.assign(method_str->data(), method_str->size());

  // Validate optional "params": must be an array or object per JSON-RPC 2.0 Section 4.2.
  if (const auto params_elem = find_member(obj, "params"); params_elem.has_value()) {
    const auto ptype = params_elem->type();
    if (ptype != simdjson::dom::element_type::OBJECT && ptype != simdjson::dom::element_type::ARRAY) {
      item.error = RpcError::make(ErrorCode::InvalidParams, "'params' must be an object or array");
      return item;
    }
    item.request.params_json = simdjson::minify(*params_elem);
  }

  item.valid = true;
  return item;
}

std::optional<RpcResponse> parse_response_element(simdjson::dom::element elem) {
  if (elem.type() != simdjson::dom::element_type::OBJECT) {
    return std::nullopt;
  }
  simdjson::dom::object obj;
  if (elem.get_object().get(obj) != simdjson::SUCCESS) {
    return std::nullopt;
  }
  if (get_string_member(obj, "jsonrpc").value_or("") != "2.0") {
    return std::nullopt;
  }
  const auto id_elem = find_member(obj, "id");
  if (!id_elem.has_value()) {
    return std::nullopt;
  }
  auto parsed_id = parse_id_element(*id_elem);
  if (!parsed_id.has_value()) {
    return std::nullopt;
  }

  const auto result_elem = find_member(obj, "result");
  const auto error_elem = find_member(obj, "error");
  if (result_elem.has_value() == error_elem.has_value()) {
    return std::nullopt; // JSON-RPC 2.0 Section 5: exactly one of result or error MUST be present
  }

  if (result_elem.has_value()) {
    return RpcResponse{*parsed_id, tl::expected<std::string, RpcError>{simdjson::minify(*result_elem)}};
  }

  simdjson::dom::object err_obj;
  if (error_elem->get_object().get(err_obj) != simdjson::SUCCESS) {
    return std::nullopt;
  }
  const auto code = get_int_member(err_obj, "code");
  const auto message = get_string_member(err_obj, "message");
  if (!code.has_value() || !message.has_value() || *code < std::numeric_limits<std::int32_t>::min() ||
      *code > std::numeric_limits<std::int32_t>::max()) {
    return std::nullopt;
  }
  RpcError err;
  err.code = static_cast<std::int32_t>(*code);
  err.message.assign(message->data(), message->size());
  if (const auto data_elem = find_member(err_obj, "data"); data_elem.has_value()) {
    err.data_json = simdjson::minify(*data_elem);
  }
  return RpcResponse{*parsed_id, tl::unexpected(std::move(err))};
}

std::string serialize_call_object(std::string_view method, std::string_view params_json,
                                  const std::optional<RequestId>& id) {
  std::string out = "{\"jsonrpc\":\"2.0\",\"method\":";
  out += quote_json(method);
  if (!params_json.empty()) {
    out += ",\"params\":";
    out.append(params_json.data(), params_json.size());
  }
  if (id.has_value()) {
    out += ",\"id\":";
    out += serialize_id(*id);
  }
  out += '}';
  return out;
}

} // namespace

std::string serialize_id(const RequestId& id) {
  if (std::holds_alternative<std::monostate>(id)) {
    return "null";
  }
  if (const auto* num = std::get_if<std::int64_t>(&id)) {
    return std::to_string(*num);
  }
  return quote_json(std::get<std::string>(id));
}

std::optional<std::string> extract_json_string(std::string_view json, std::string_view field) {
  return inspect_json_object(json, [field](simdjson::dom::object& obj) -> std::optional<std::string> {
    const auto value = get_string_member(obj, field);
    if (!value.has_value()) {
      return std::nullopt;
    }
    return std::string{*value};
  });
}

std::optional<std::int64_t> extract_json_int(std::string_view json, std::string_view field) {
  return inspect_json_object(
      json, [field](simdjson::dom::object& obj) -> std::optional<std::int64_t> { return get_int_member(obj, field); });
}

std::optional<std::string> extract_json_raw(std::string_view json, std::string_view field) {
  return inspect_json_object(json, [field](simdjson::dom::object& obj) -> std::optional<std::string> {
    const auto elem = find_member(obj, field);
    if (!elem.has_value()) {
      return std::nullopt;
    }
    return simdjson::minify(*elem);
  });
}

bool is_valid_json(std::string_view json) {
  if (json.empty()) {
    return false;
  }
  simdjson::dom::parser parser;
  simdjson::padded_string padded{json.data(), json.size()};
  simdjson::dom::element root;
  return parser.parse(padded).get(root) == simdjson::SUCCESS;
}

Server::Server(ServerOptions options) : options_(options) {}

void Server::register_method_box(std::string_view name, dojio::BoxPtr<detail::MethodHandlerBase> handler) {
  methods_[std::string{name}] = std::move(handler);
}

bool Server::has_method(std::string_view name) const noexcept {
  return methods_.find(std::string{name}) != methods_.end();
}

std::optional<std::string> Server::handle_json(std::string_view payload) const {
  if (options_.max_payload_size != 0 && static_cast<std::uint64_t>(payload.size()) > options_.max_payload_size) {
    return serialize_error_response(RequestId{std::monostate{}},
                                    RpcError::make(ErrorCode::InvalidRequest, "payload exceeds max_payload_size"));
  }
  if (payload.empty()) {
    return serialize_error_response(RequestId{std::monostate{}},
                                    RpcError::make(ErrorCode::ParseError, "empty JSON payload"));
  }

  // Parse the entire payload upfront into plain C++ ParsedItems so simdjson's
  // parser and buffer are released before any potentially-suspending handler runs.
  bool is_batch = false;
  std::vector<ParsedItem> items;
  {
    simdjson::dom::parser parser;
    simdjson::padded_string padded{payload.data(), payload.size()};
    simdjson::dom::element root;
    const auto err = parser.parse(padded).get(root);
    if (err != simdjson::SUCCESS) {
      return serialize_error_response(RequestId{std::monostate{}},
                                      RpcError::make(ErrorCode::ParseError, simdjson::error_message(err)));
    }
    if (root.type() == simdjson::dom::element_type::ARRAY) {
      is_batch = true;
      simdjson::dom::array arr;
      if (root.get_array().get(arr) != simdjson::SUCCESS || arr.size() == 0) {
        return serialize_error_response(RequestId{std::monostate{}},
                                        RpcError::make(ErrorCode::InvalidRequest, "empty batch request"));
      }
      if (options_.max_batch_size != 0 && arr.size() > static_cast<std::size_t>(options_.max_batch_size)) {
        return serialize_error_response(RequestId{std::monostate{}},
                                        RpcError::make(ErrorCode::InvalidRequest, "batch exceeds max_batch_size"));
      }
      items.reserve(arr.size());
      for (simdjson::dom::element elem : arr) {
        items.push_back(extract_request_item(elem, options_.reject_null_request_id));
      }
    } else {
      items.push_back(extract_request_item(root, options_.reject_null_request_id));
    }
  }

  auto dispatch_one = [this](const ParsedItem& item) -> std::optional<std::string> {
    if (!item.valid) {
      return serialize_error_response(item.error_id, item.error);
    }
    const auto it = methods_.find(item.request.method);
    if (it == methods_.end() || !it->second) {
      if (item.request.is_notification()) {
        return std::nullopt;
      }
      return serialize_error_response(
          *item.request.id, RpcError::make(ErrorCode::MethodNotFound, "method not found: " + item.request.method));
    }
    tl::expected<std::string, RpcError> outcome =
        tl::unexpected(RpcError::make(ErrorCode::InternalError, "internal error"));
    try {
      outcome = it->second->call(item.request);
    } catch (...) {
      outcome = tl::unexpected(RpcError::make(ErrorCode::InternalError, "unhandled exception in method handler"));
    }
    if (item.request.is_notification()) {
      return std::nullopt;
    }
    if (!outcome.has_value()) {
      return serialize_error_response(*item.request.id, outcome.error());
    }
    if (!outcome->empty() && !is_valid_json(*outcome)) {
      return serialize_error_response(*item.request.id,
                                      RpcError::make(ErrorCode::InternalError, "method handler returned invalid JSON"));
    }
    return serialize_result_response(*item.request.id, *outcome);
  };

  if (!is_batch) {
    return dispatch_one(items.front());
  }

  std::vector<std::string> responses;
  responses.reserve(items.size());
  for (const auto& item : items) {
    auto resp = dispatch_one(item);
    if (resp.has_value()) {
      responses.push_back(std::move(*resp));
    }
  }
  if (responses.empty()) {
    return std::nullopt; // all items in the batch were notifications
  }
  std::string out = "[";
  for (std::size_t i = 0; i < responses.size(); i += 1) {
    if (i > 0) {
      out.push_back(',');
    }
    out += responses[i];
  }
  out.push_back(']');
  return out;
}

http::ServerResponseBuilder Server::handle_http(const http::Request& request) const {
  if (request.method != http::Method::Post) {
    auto response = http::ServerResponseBuilder::json(
        http::Status::MethodNotAllowed,
        serialize_error_response(RequestId{std::monostate{}},
                                 RpcError::make(ErrorCode::InvalidRequest, "JSON-RPC requires HTTP POST")),
        options_.resource);
    response.headers.set(http::header_names::allow, "POST");
    return response;
  }
  const std::string_view content_type = request.header(http::header_names::content_type).value_or("");
  if (!is_json_content_type(content_type)) {
    return http::ServerResponseBuilder::json(
        http::Status::UnsupportedMediaType,
        serialize_error_response(RequestId{std::monostate{}},
                                 RpcError::make(ErrorCode::InvalidRequest, "Content-Type must be application/json")),
        options_.resource);
  }
  const std::string_view body{request.body.data(), request.body.size()};
  if (options_.max_payload_size != 0 && static_cast<std::uint64_t>(body.size()) > options_.max_payload_size) {
    return http::ServerResponseBuilder::json(
        http::Status::PayloadTooLarge,
        serialize_error_response(RequestId{std::monostate{}},
                                 RpcError::make(ErrorCode::InvalidRequest, "payload too large")),
        options_.resource);
  }
  auto reply = handle_json(body);
  if (!reply.has_value()) {
    return http::ServerResponseBuilder::empty(http::Status::Accepted, options_.resource);
  }
  return http::ServerResponseBuilder::json(http::Status::Ok, *reply, options_.resource);
}

Client::Client(http::Client http_client, http::Url endpoint,
               std::vector<std::pair<std::string, std::string>> extra_headers)
    : http_(std::move(http_client)), endpoint_(std::move(endpoint)), extra_headers_(std::move(extra_headers)) {}

dojio::Result<Client> Client::create(http::Url endpoint, ClientOptions options) {
  auto http_client = http::Client::create(std::move(options.http));
  if (!http_client.has_value()) {
    return tl::unexpected(http_client.error());
  }
  return Client{std::move(*http_client), std::move(endpoint), std::move(options.extra_headers)};
}

dojio::Result<http::Response> Client::post_json(std::string_view payload) {
  http::ClientRequestBuilder req{http_.options().resource};
  req.method = http::Method::Post;
  req.url = endpoint_;
  req.headers.set(http::header_names::content_type, "application/json");
  req.headers.set(http::header_names::accept, "application/json");
  for (const auto& [name, value] : extra_headers_) {
    req.headers.set(name, value);
  }
  req.body.emplace<std::pmr::string>().assign(payload.data(), payload.size());
  return http_.send(std::move(req));
}

dojio::Result<RpcResponse> Client::call(std::string_view method, std::string_view params_json) {
  if (method.empty() || (!params_json.empty() && !is_valid_json(params_json))) {
    return tl::unexpected(make_io_error(-EINVAL));
  }
  const RequestId id{next_id_};
  next_id_ += 1;
  const std::string payload = serialize_call_object(method, params_json, id);
  auto http_resp = post_json(payload);
  if (!http_resp.has_value()) {
    return tl::unexpected(http_resp.error());
  }
  const std::string_view body{http_resp->body.data(), http_resp->body.size()};
  return inspect_response_json(body, [&id](simdjson::dom::element& root) -> dojio::Result<RpcResponse> {
    auto parsed = parse_response_element(root);
    if (!parsed.has_value()) {
      return tl::unexpected(make_io_error(-EBADMSG));
    }
    // Verify response id matches request id unless server returned null id on parse/invalid-request error.
    const bool id_matches = (parsed->id == id) || (!parsed->ok() && std::holds_alternative<std::monostate>(parsed->id));
    if (!id_matches) {
      return tl::unexpected(make_io_error(-EBADMSG));
    }
    return std::move(*parsed);
  });
}

dojio::Result<void> Client::notify(std::string_view method, std::string_view params_json) {
  if (method.empty() || (!params_json.empty() && !is_valid_json(params_json))) {
    return tl::unexpected(make_io_error(-EINVAL));
  }
  const std::string payload = serialize_call_object(method, params_json, std::nullopt);
  auto http_resp = post_json(payload);
  if (!http_resp.has_value()) {
    return tl::unexpected(http_resp.error());
  }
  const std::uint16_t code = http::value(http_resp->status);
  if (code < 200U || code >= 300U) {
    return tl::unexpected(make_io_error(-EIO));
  }
  return {};
}

dojio::Result<std::vector<RpcResponse>> Client::call_batch(std::span<const BatchCall> calls) {
  if (calls.empty()) {
    return tl::unexpected(make_io_error(-EINVAL));
  }
  std::string payload = "[";
  bool has_non_notification = false;
  for (std::size_t i = 0; i < calls.size(); i += 1) {
    if (calls[i].method.empty() || (!calls[i].params_json.empty() && !is_valid_json(calls[i].params_json))) {
      return tl::unexpected(make_io_error(-EINVAL));
    }
    if (i > 0) {
      payload.push_back(',');
    }
    if (calls[i].notification) {
      payload += serialize_call_object(calls[i].method, calls[i].params_json, std::nullopt);
    } else {
      has_non_notification = true;
      const RequestId id{next_id_};
      next_id_ += 1;
      payload += serialize_call_object(calls[i].method, calls[i].params_json, id);
    }
  }
  payload.push_back(']');

  auto http_resp = post_json(payload);
  if (!http_resp.has_value()) {
    return tl::unexpected(http_resp.error());
  }
  if (!has_non_notification) {
    const std::uint16_t code = http::value(http_resp->status);
    if (code < 200U || code >= 300U) {
      return tl::unexpected(make_io_error(-EIO));
    }
    return std::vector<RpcResponse>{};
  }
  const std::string_view body{http_resp->body.data(), http_resp->body.size()};
  return inspect_response_json(body, [](simdjson::dom::element& root) -> dojio::Result<std::vector<RpcResponse>> {
    simdjson::dom::array arr;
    if (root.get_array().get(arr) != simdjson::SUCCESS) {
      return tl::unexpected(make_io_error(-EBADMSG));
    }
    std::vector<RpcResponse> out;
    out.reserve(arr.size());
    for (simdjson::dom::element elem : arr) {
      auto parsed = parse_response_element(elem);
      if (!parsed.has_value()) {
        return tl::unexpected(make_io_error(-EBADMSG));
      }
      out.push_back(std::move(*parsed));
    }
    return out;
  });
}

} // namespace kiwaii::jsonrpc
