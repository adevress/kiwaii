// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/jsonrpc/jsonrpc.hpp>

#include <nlohmann/json.hpp>

#include <cerrno>
#include <cstdint>
#include <limits>
#include <memory_resource>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace kiwaii::jsonrpc {

namespace {

/// nlohmann::json DOM type used by this translation unit: insertion-ordered
/// object keys (ordered_map), so the wire format keeps the historical member
/// order and minified extracts keep the document order.
///
/// Note on memory pooling: nlohmann's AllocatorType template parameter cannot
/// be a std::pmr::polymorphic_allocator in practice - the DOM containers
/// (std::vector / ordered_map over basic_json) require uses-allocator
/// construction of basic_json on every copy, which nlohmann does not provide
/// (the build fails with "construction with an allocator must be possible if
/// uses_allocator is true"), and nlohmann default-constructs the allocator at
/// each allocation site anyway, so no per-call resource could be injected
/// through it. The DOM therefore uses the default allocator, and the per-call
/// std::pmr::monotonic_buffer_resource of serialize_json() below pools the
/// serialization output instead, which is where the response bytes are
/// produced.
using Json = nlohmann::ordered_json;

/// ostringstream instantiated over the pmr allocator (libstdc++ ships no
/// std::pmr::ostringstream alias). nlohmann's operator<< writes through its
/// serializer directly into the stream buffer, so the serialized bytes are
/// allocated from the stream's resource.
using PmrOStream = std::basic_ostringstream<char, std::char_traits<char>, std::pmr::polymorphic_allocator<char>>;

[[nodiscard]] dojio::ErrorCode make_io_error(std::int32_t error) noexcept {
  return dojio::ErrorCode{dojio::IoError{error}};
}

/// Parses json without exceptions: a syntactically invalid (or empty) input
/// yields a discarded value. Parses directly from the view, no input copy.
[[nodiscard]] Json parse_json(std::string_view json) { return Json::parse(json, nullptr, false); }

/// Serializes doc to a string allocated from resource. operator<< writes
/// through nlohmann's serializer directly into the stream buffer, so the
/// whole serialization is allocated from one call-local monotonic pool
/// (upstream: resource) and released in a single shot; the result is copied
/// out because the pool does not outlive the call.
[[nodiscard]] std::pmr::string serialize_json(const Json& doc, std::pmr::memory_resource* resource) {
  std::pmr::monotonic_buffer_resource pool{resource, 256};
  PmrOStream out{std::ios_base::out, std::pmr::polymorphic_allocator<char>{&pool}};
  out << doc;
  const std::pmr::string pooled = std::move(out).str();
  return std::pmr::string{pooled.data(), pooled.size(), resource};
}

/// Serializes doc to a plain std::string (copying out of the call-local pool).
[[nodiscard]] std::string serialize_to_string(const Json& doc, std::pmr::memory_resource* resource) {
  const std::pmr::string serialized = serialize_json(doc, resource);
  return std::string{serialized.data(), serialized.size()};
}

[[nodiscard]] Json id_to_json(const RequestId& id) {
  if (std::holds_alternative<std::monostate>(id)) {
    return Json(nullptr);
  }
  if (const auto* number = std::get_if<std::int64_t>(&id)) {
    return Json(*number);
  }
  return Json(std::get<std::string>(id));
}

/// Parses a JSON-RPC 2.0 id value. Returns nullopt if the type is invalid
/// (boolean, array, object, float, or an integer outside int64).
[[nodiscard]] std::optional<RequestId> id_from_json(const Json& value) {
  if (value.is_null()) {
    return RequestId{std::monostate{}};
  }
  if (value.is_number_unsigned()) {
    const std::uint64_t raw = value.get<std::uint64_t>();
    if (raw <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      return RequestId{static_cast<std::int64_t>(raw)};
    }
    return std::nullopt;
  }
  if (value.is_number_integer()) {
    return RequestId{value.get<std::int64_t>()};
  }
  if (value.is_string()) {
    const auto& text = value.get_ref<const Json::string_t&>();
    return RequestId{std::string{text.data(), text.size()}};
  }
  return std::nullopt;
}

/// Reads an integer value as int64, rejecting floats and out-of-range
/// unsigned values.
[[nodiscard]] std::optional<std::int64_t> json_int_value(const Json& value) {
  if (value.is_number_unsigned()) {
    const std::uint64_t raw = value.get<std::uint64_t>();
    if (raw > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      return std::nullopt;
    }
    return static_cast<std::int64_t>(raw);
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>();
  }
  return std::nullopt;
}

/// Finds the member named key of a JSON object; end() when absent or when obj
/// is not an object.
[[nodiscard]] Json::const_iterator find_member(const Json& obj, std::string_view key) {
  if (!obj.is_object()) {
    return obj.end();
  }
  return obj.find(std::string{key});
}

[[nodiscard]] bool is_json_version_2(const Json& obj) {
  const auto it = find_member(obj, "jsonrpc");
  return it != obj.end() && it->is_string() && it->get_ref<const Json::string_t&>() == "2.0";
}

[[nodiscard]] Json make_error_object(const RpcError& err) {
  Json object;
  object["code"] = err.code;
  object["message"] = err.message;
  if (err.data_json.has_value() && !err.data_json->empty()) {
    Json data = parse_json(*err.data_json);
    if (!data.is_discarded()) {
      object["data"] = std::move(data);
    }
  }
  return object;
}

[[nodiscard]] Json make_error_response(const RequestId& id, const RpcError& err) {
  Json response;
  response["jsonrpc"] = "2.0";
  response["error"] = make_error_object(err);
  response["id"] = id_to_json(id);
  return response;
}

[[nodiscard]] Json make_result_response(const RequestId& id, Json result) {
  Json response;
  response["jsonrpc"] = "2.0";
  response["result"] = std::move(result);
  response["id"] = id_to_json(id);
  return response;
}

/// Builds one JSON-RPC call object. params is the parsed "params" member;
/// omit_params selects whether the member is emitted at all (empty params
/// text), id std::nullopt makes the call a notification.
[[nodiscard]] Json make_call_object(std::string_view method, Json params, bool omit_params,
                                    const std::optional<RequestId>& id) {
  Json call;
  call["jsonrpc"] = "2.0";
  call["method"] = std::string{method};
  if (!omit_params) {
    call["params"] = std::move(params);
  }
  if (id.has_value()) {
    call["id"] = id_to_json(*id);
  }
  return call;
}

/// Validates Content-Type for JSON-RPC over HTTP: empty is tolerated for
/// convenience, otherwise the media type must be application/json or
/// application/json-rpc (ignoring parameters like ; charset=utf-8).
[[nodiscard]] bool is_json_content_type(std::string_view header) {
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

/// Extracted representation of one item in a single or batch JSON-RPC request.
/// Extracting into plain C++ values BEFORE calling any handler ensures the
/// nlohmann DOM is never alive across a dojio::effio fiber suspension.
struct ParsedItem {
  bool valid = false;
  RpcRequest request;
  RpcError error;
  RequestId error_id{std::monostate{}};
};

[[nodiscard]] ParsedItem extract_request_item(const Json& elem, bool reject_null_request_id,
                                              std::pmr::memory_resource* resource) {
  ParsedItem item;
  if (!elem.is_object()) {
    item.error = RpcError::make(ErrorCode::InvalidRequest, "request must be a JSON object");
    return item;
  }

  // Extract id first (if present) so error responses can echo valid ids.
  if (const auto id_it = find_member(elem, "id"); id_it != elem.end()) {
    // MCP forbids a null request id; JSON-RPC 2.0 permits (but discourages) it.
    if (reject_null_request_id && id_it->is_null()) {
      item.error = RpcError::make(ErrorCode::InvalidRequest, "request 'id' must not be null");
      return item;
    }
    auto parsed_id = id_from_json(*id_it);
    if (!parsed_id.has_value()) {
      item.error = RpcError::make(ErrorCode::InvalidRequest, "invalid 'id' type");
      return item;
    }
    item.request.id = *parsed_id;
    item.error_id = *parsed_id;
  }

  if (!is_json_version_2(elem)) {
    item.error = RpcError::make(ErrorCode::InvalidRequest, "missing or invalid 'jsonrpc' version (expected \"2.0\")");
    return item;
  }

  const auto method_it = find_member(elem, "method");
  if (method_it == elem.end() || !method_it->is_string()) {
    item.error = RpcError::make(ErrorCode::InvalidRequest, "missing or invalid 'method'");
    return item;
  }
  const auto& method_ref = method_it->get_ref<const Json::string_t&>();
  if (method_ref.empty()) {
    item.error = RpcError::make(ErrorCode::InvalidRequest, "missing or invalid 'method'");
    return item;
  }
  item.request.method.assign(method_ref.data(), method_ref.size());

  // Optional "params": must be an array or object per JSON-RPC 2.0 Section 4.2.
  if (const auto params_it = find_member(elem, "params"); params_it != elem.end()) {
    if (!params_it->is_object() && !params_it->is_array()) {
      item.error = RpcError::make(ErrorCode::InvalidParams, "'params' must be an object or array");
      return item;
    }
    const std::pmr::string minified = serialize_json(*params_it, resource);
    item.request.params_json.assign(minified.data(), minified.size());
  }

  item.valid = true;
  return item;
}

[[nodiscard]] std::optional<RpcResponse> parse_response_element(const Json& elem, std::pmr::memory_resource* resource) {
  if (!elem.is_object() || !is_json_version_2(elem)) {
    return std::nullopt;
  }
  const auto id_it = find_member(elem, "id");
  if (id_it == elem.end()) {
    return std::nullopt;
  }
  auto parsed_id = id_from_json(*id_it);
  if (!parsed_id.has_value()) {
    return std::nullopt;
  }

  const auto result_it = find_member(elem, "result");
  const auto error_it = find_member(elem, "error");
  if ((result_it == elem.end()) == (error_it == elem.end())) {
    return std::nullopt; // JSON-RPC 2.0 Section 5: exactly one of result or error MUST be present
  }

  if (result_it != elem.end()) {
    const std::pmr::string minified = serialize_json(*result_it, resource);
    return RpcResponse{*parsed_id, tl::expected<std::string, RpcError>{std::string{minified.data(), minified.size()}}};
  }

  const Json& err = *error_it;
  if (!err.is_object()) {
    return std::nullopt;
  }
  const auto code_it = find_member(err, "code");
  const auto message_it = find_member(err, "message");
  if (code_it == err.end() || message_it == err.end() || !message_it->is_string()) {
    return std::nullopt;
  }
  const auto code = json_int_value(*code_it);
  if (!code.has_value() || *code < std::numeric_limits<std::int32_t>::min() ||
      *code > std::numeric_limits<std::int32_t>::max()) {
    return std::nullopt;
  }
  RpcError rpc_error;
  rpc_error.code = static_cast<std::int32_t>(*code);
  const auto& message_ref = message_it->get_ref<const Json::string_t&>();
  rpc_error.message.assign(message_ref.data(), message_ref.size());
  if (const auto data_it = find_member(err, "data"); data_it != err.end()) {
    const std::pmr::string minified = serialize_json(*data_it, resource);
    rpc_error.data_json = std::string{minified.data(), minified.size()};
  }
  return RpcResponse{*parsed_id, tl::unexpected(std::move(rpc_error))};
}

} // namespace

std::string serialize_id(const RequestId& id) {
  return serialize_to_string(id_to_json(id), std::pmr::get_default_resource());
}

std::optional<std::string> extract_json_string(std::string_view json, std::string_view field) {
  const Json root = parse_json(json);
  const auto it = find_member(root, field);
  if (it == root.end() || !it->is_string()) {
    return std::nullopt;
  }
  const auto& text = it->get_ref<const Json::string_t&>();
  return std::string{text.data(), text.size()};
}

std::optional<std::int64_t> extract_json_int(std::string_view json, std::string_view field) {
  const Json root = parse_json(json);
  const auto it = find_member(root, field);
  if (it == root.end()) {
    return std::nullopt;
  }
  return json_int_value(*it);
}

std::optional<std::string> extract_json_raw(std::string_view json, std::string_view field) {
  const Json root = parse_json(json);
  const auto it = find_member(root, field);
  if (it == root.end()) {
    return std::nullopt;
  }
  return serialize_to_string(*it, std::pmr::get_default_resource());
}

bool is_valid_json(std::string_view json) {
  if (json.empty()) {
    return false;
  }
  return !parse_json(json).is_discarded();
}

JSONRpc2Dispatcher::JSONRpc2Dispatcher(std::string prefix, ServerOptions options)
    : prefix_(std::move(prefix)), options_(options) {
  while (prefix_.size() > 1 && prefix_.back() == '/') {
    prefix_.pop_back();
  }
}

void JSONRpc2Dispatcher::register_method_box(std::string_view name, dojio::BoxPtr<detail::MethodHandlerBase> handler) {
  methods_[std::string{name}] = std::move(handler);
}

bool JSONRpc2Dispatcher::has_method(std::string_view name) const noexcept {
  return methods_.find(std::string{name}) != methods_.end();
}

std::optional<std::string> JSONRpc2Dispatcher::handle_json(std::string_view payload) const {
  if (options_.max_payload_size != 0 && static_cast<std::uint64_t>(payload.size()) > options_.max_payload_size) {
    return serialize_to_string(
        make_error_response(RequestId{std::monostate{}},
                            RpcError::make(ErrorCode::InvalidRequest, "payload exceeds max_payload_size")),
        options_.resource);
  }
  if (payload.empty()) {
    return serialize_to_string(
        make_error_response(RequestId{std::monostate{}}, RpcError::make(ErrorCode::ParseError, "empty JSON payload")),
        options_.resource);
  }

  // Parse the entire payload upfront into plain C++ ParsedItems so the
  // nlohmann DOM is released before any potentially-suspending handler runs.
  bool is_batch = false;
  std::vector<ParsedItem> items;
  {
    const Json root = parse_json(payload);
    if (root.is_discarded()) {
      return serialize_to_string(
          make_error_response(RequestId{std::monostate{}}, RpcError::make(ErrorCode::ParseError, "parse error")),
          options_.resource);
    }
    if (root.is_array()) {
      is_batch = true;
      if (root.empty()) {
        return serialize_to_string(
            make_error_response(RequestId{std::monostate{}},
                                RpcError::make(ErrorCode::InvalidRequest, "empty batch request")),
            options_.resource);
      }
      if (options_.max_batch_size != 0 && root.size() > static_cast<std::size_t>(options_.max_batch_size)) {
        return serialize_to_string(
            make_error_response(RequestId{std::monostate{}},
                                RpcError::make(ErrorCode::InvalidRequest, "batch exceeds max_batch_size")),
            options_.resource);
      }
      items.reserve(root.size());
      for (const auto& elem : root) {
        items.push_back(extract_request_item(elem, options_.reject_null_request_id, options_.resource));
      }
    } else {
      items.push_back(extract_request_item(root, options_.reject_null_request_id, options_.resource));
    }
  }

  auto dispatch_one = [this](const ParsedItem& item) -> std::optional<Json> {
    if (!item.valid) {
      return make_error_response(item.error_id, item.error);
    }
    const auto it = methods_.find(item.request.method);
    if (it == methods_.end() || !it->second) {
      if (item.request.is_notification()) {
        return std::nullopt;
      }
      return make_error_response(*item.request.id,
                                 RpcError::make(ErrorCode::MethodNotFound, "method not found: " + item.request.method));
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
      return make_error_response(*item.request.id, outcome.error());
    }
    // The handler result is raw JSON text: parse it once, both to validate it
    // and to embed it in the response document.
    Json result = outcome->empty() ? Json(nullptr) : parse_json(*outcome);
    if (result.is_discarded()) {
      return make_error_response(*item.request.id,
                                 RpcError::make(ErrorCode::InternalError, "method handler returned invalid JSON"));
    }
    return make_result_response(*item.request.id, std::move(result));
  };

  if (!is_batch) {
    auto response = dispatch_one(items.front());
    if (!response.has_value()) {
      return std::nullopt;
    }
    return serialize_to_string(*response, options_.resource);
  }

  Json batch = Json::array();
  for (const auto& item : items) {
    auto response = dispatch_one(item);
    if (response.has_value()) {
      batch.push_back(std::move(*response));
    }
  }
  if (batch.empty()) {
    return std::nullopt; // all items in the batch were notifications
  }
  return serialize_to_string(batch, options_.resource);
}

dojio::Result<http::ServerResponseBuilder> JSONRpc2Dispatcher::handle(const http::Request& request,
                                                                      std::string_view sub_path) const {
  if (!sub_path.empty()) {
    // The JSON-RPC endpoint is the mount prefix itself; nothing lives beneath it.
    return http::ServerResponseBuilder::text(http::Status::NotFound, "not found\n", "text/plain; charset=utf-8",
                                             options_.resource);
  }
  if (request.method != http::Method::Post) {
    auto response = http::ServerResponseBuilder::json(
        http::Status::MethodNotAllowed,
        serialize_to_string(
            make_error_response(RequestId{std::monostate{}},
                                RpcError::make(ErrorCode::InvalidRequest, "JSON-RPC requires HTTP POST")),
            options_.resource),
        options_.resource);
    response.headers.set(http::header_names::allow, "POST");
    return response;
  }
  const std::string_view content_type = request.header(http::header_names::content_type).value_or("");
  if (!is_json_content_type(content_type)) {
    return http::ServerResponseBuilder::json(
        http::Status::UnsupportedMediaType,
        serialize_to_string(
            make_error_response(RequestId{std::monostate{}},
                                RpcError::make(ErrorCode::InvalidRequest, "Content-Type must be application/json")),
            options_.resource),
        options_.resource);
  }
  const std::string_view body{request.body.data(), request.body.size()};
  if (options_.max_payload_size != 0 && static_cast<std::uint64_t>(body.size()) > options_.max_payload_size) {
    return http::ServerResponseBuilder::json(
        http::Status::PayloadTooLarge,
        serialize_to_string(make_error_response(RequestId{std::monostate{}},
                                                RpcError::make(ErrorCode::InvalidRequest, "payload too large")),
                            options_.resource),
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
  if (method.empty()) {
    return tl::unexpected(make_io_error(-EINVAL));
  }
  Json params;
  if (!params_json.empty()) {
    params = parse_json(params_json);
    if (params.is_discarded()) {
      return tl::unexpected(make_io_error(-EINVAL));
    }
  }
  const RequestId id{next_id_};
  next_id_ += 1;
  const std::string payload = serialize_to_string(make_call_object(method, std::move(params), params_json.empty(), id),
                                                  http_.options().resource);
  auto http_resp = post_json(payload);
  if (!http_resp.has_value()) {
    return tl::unexpected(http_resp.error());
  }
  const std::string_view body{http_resp->body.data(), http_resp->body.size()};
  const Json root = parse_json(body);
  if (root.is_discarded()) {
    return tl::unexpected(make_io_error(-EBADMSG));
  }
  auto parsed = parse_response_element(root, http_.options().resource);
  if (!parsed.has_value()) {
    return tl::unexpected(make_io_error(-EBADMSG));
  }
  // Verify response id matches request id unless server returned null id on parse/invalid-request error.
  const bool id_matches = (parsed->id == id) || (!parsed->ok() && std::holds_alternative<std::monostate>(parsed->id));
  if (!id_matches) {
    return tl::unexpected(make_io_error(-EBADMSG));
  }
  return std::move(*parsed);
}

dojio::Result<void> Client::notify(std::string_view method, std::string_view params_json) {
  if (method.empty()) {
    return tl::unexpected(make_io_error(-EINVAL));
  }
  Json params;
  if (!params_json.empty()) {
    params = parse_json(params_json);
    if (params.is_discarded()) {
      return tl::unexpected(make_io_error(-EINVAL));
    }
  }
  const std::string payload = serialize_to_string(
      make_call_object(method, std::move(params), params_json.empty(), std::nullopt), http_.options().resource);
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
  Json batch = Json::array();
  bool has_non_notification = false;
  for (std::size_t i = 0; i < calls.size(); i += 1) {
    if (calls[i].method.empty()) {
      return tl::unexpected(make_io_error(-EINVAL));
    }
    Json params;
    if (!calls[i].params_json.empty()) {
      params = parse_json(calls[i].params_json);
      if (params.is_discarded()) {
        return tl::unexpected(make_io_error(-EINVAL));
      }
    }
    if (calls[i].notification) {
      batch.push_back(make_call_object(calls[i].method, std::move(params), calls[i].params_json.empty(), std::nullopt));
    } else {
      has_non_notification = true;
      const RequestId id{next_id_};
      next_id_ += 1;
      batch.push_back(make_call_object(calls[i].method, std::move(params), calls[i].params_json.empty(), id));
    }
  }

  const std::string payload = serialize_to_string(batch, http_.options().resource);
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
  const Json root = parse_json(body);
  if (root.is_discarded() || !root.is_array()) {
    return tl::unexpected(make_io_error(-EBADMSG));
  }
  std::vector<RpcResponse> out;
  out.reserve(root.size());
  for (const auto& elem : root) {
    auto parsed = parse_response_element(elem, http_.options().resource);
    if (!parsed.has_value()) {
      return tl::unexpected(make_io_error(-EBADMSG));
    }
    out.push_back(std::move(*parsed));
  }
  return out;
}

} // namespace kiwaii::jsonrpc
