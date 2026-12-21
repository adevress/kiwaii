// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/http/router.hpp>

#include <array>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

#include <dojio/result.hpp>

namespace kiwaii::http {

namespace {

/// Position in a string view, kept as a fixed-size integer (the standard
/// library uses std::size_t; conversions are explicit at that boundary).
using Position = std::uint64_t;

/// Catch-all parameter name used by Router::mount(), namespaced so a collision
/// with a user route pattern is unlikely.
constexpr std::string_view k_mount_param = "kiwaii_mount_rest";

/// Every HTTP method a mount route can be registered for (the Method enum is
/// closed, see parse_method).
constexpr std::array<Method, 19> k_all_methods{
    Method::Get,       Method::Head,    Method::Post,       Method::Put,    Method::Delete,
    Method::Connect,   Method::Options, Method::Trace,      Method::Patch,  Method::Propfind,
    Method::Proppatch, Method::Mkcol,   Method::Copy,       Method::Move,   Method::Lock,
    Method::Unlock,    Method::Acl,     Method::Mkcalendar, Method::Search,
};

/// Extracts the next '/'-delimited segment starting at pos and advances pos.
std::string_view next_segment(std::string_view path, Position& pos) {
  const std::size_t slash = path.find('/', static_cast<std::size_t>(pos));
  const Position slash_pos =
      slash == std::string_view::npos ? static_cast<Position>(path.size()) : static_cast<Position>(slash);
  const std::string_view segment =
      path.substr(static_cast<std::size_t>(pos), static_cast<std::size_t>(slash_pos - pos));
  pos = slash == std::string_view::npos ? static_cast<Position>(path.size()) : static_cast<Position>(slash) + 1;
  return segment;
}

/// Collapses empty segments iteratively so an attacker-controlled run of '/'
/// cannot consume the fiber stack through one recursive call per slash.
Position skip_empty_segments(std::string_view path, Position pos) {
  while (pos < path.size()) {
    Position next = pos;
    const std::string_view segment = next_segment(path, next);
    if (!segment.empty()) {
      break;
    }
    pos = next;
  }
  return pos;
}

/// Splits a mustache placeholder "{{name}}" or "{{name...}}" out of a segment.
/// name is a view into segment. Returns false for a plain (static) segment.
bool parse_placeholder(std::string_view segment, std::string_view& name, bool& catch_all) {
  if (segment.size() < 4 || segment.substr(0, 2) != "{{" || segment.substr(segment.size() - 2) != "}}") {
    return false;
  }
  name = segment.substr(2, segment.size() - 4);
  catch_all = false;
  if (name.size() >= 3 && name.substr(name.size() - 3) == "...") {
    catch_all = true;
    name = name.substr(0, name.size() - 3);
  }
  return true;
}

/// True when a handler is registered for method in entries.
template <class Entries> bool has_method(const Entries& entries, Method method) {
  for (const auto& entry : entries) {
    if (entry.first == method) {
      return true;
    }
  }
  return false;
}

/// Appends the comma-separated Allow value of a node (RFC 9110 section 15.5.6).
void append_allow(const detail::RouteNode& node, std::string& out) {
  const auto add = [&out](Method method) {
    const std::string_view token = to_string(method);
    if (!out.empty()) {
      out += ", ";
    }
    out.append(token.data(), token.size());
  };
  for (const auto& entry : node.handlers) {
    add(entry.first);
  }
  for (const auto& entry : node.catch_all_handlers) {
    add(entry.first);
  }
}

/// Builds a minimal status response, optionally with an Allow header.
ServerResponseBuilder make_status(Status status, std::string_view body, std::pmr::memory_resource* resource,
                                  std::string_view allow = {}) {
  ServerResponseBuilder response = ServerResponseBuilder::text(status, body, "text/plain; charset=utf-8", resource);
  if (!allow.empty()) {
    response.headers.set(header_names::allow, allow);
  }
  return response;
}

/// Recursive trie match with backtracking: static children are tried before the
/// parameter child, and the catch-all terminal is the last resort. Parameter
/// values are bound into params (a std::string_view into path); params is
/// restored to its previous size when a branch fails.
const detail::RouteNode* match_node(const std::pmr::vector<detail::RouteNode>& nodes, const detail::RouteNode* node,
                                    Method method, std::string_view path, Position pos, RouteParams& params) {
  pos = skip_empty_segments(path, pos);
  if (pos >= path.size()) {
    if (has_method(node->handlers, method)) {
      return node; // exact terminal
    }
    if (!node->catch_all_name.empty() && has_method(node->catch_all_handlers, method)) {
      params.push(node->catch_all_name, std::string_view{});
      return node;
    }
    return nullptr;
  }
  Position next = pos;
  const std::string_view segment = next_segment(path, next);
  for (const auto& candidate : node->static_children) {
    if (candidate.segment == segment) {
      const std::uint32_t saved = params.size();
      if (const auto* matched = match_node(nodes, &nodes[candidate.child], method, path, next, params)) {
        return matched;
      }
      params.resize(saved);
    }
  }
  if (node->param_child != detail::RouteNode::k_no_child) {
    const std::uint32_t saved = params.size();
    params.push(node->param_name, segment);
    if (const auto* matched = match_node(nodes, &nodes[node->param_child], method, path, next, params)) {
      return matched;
    }
    params.resize(saved);
  }
  if (!node->catch_all_name.empty() && has_method(node->catch_all_handlers, method)) {
    params.push(node->catch_all_name, path.substr(static_cast<std::size_t>(pos)));
    return node;
  }
  return nullptr;
}

/// Finds a node with a handler for the path, ignoring the method (405 detection).
const detail::RouteNode* any_node(const std::pmr::vector<detail::RouteNode>& nodes, const detail::RouteNode* node,
                                  std::string_view path, Position pos) {
  pos = skip_empty_segments(path, pos);
  if (pos >= path.size()) {
    if (!node->handlers.empty() || !node->catch_all_handlers.empty()) {
      return node;
    }
    return nullptr;
  }
  Position next = pos;
  const std::string_view segment = next_segment(path, next);
  for (const auto& candidate : node->static_children) {
    if (candidate.segment == segment) {
      if (const auto* matched = any_node(nodes, &nodes[candidate.child], path, next)) {
        return matched;
      }
    }
  }
  if (node->param_child != detail::RouteNode::k_no_child) {
    if (const auto* matched = any_node(nodes, &nodes[node->param_child], path, next)) {
      return matched;
    }
  }
  if (!node->catch_all_handlers.empty()) {
    return node;
  }
  return nullptr;
}

} // namespace

Router::Router(std::pmr::memory_resource* resource) : resource_(resource), nodes_(resource), dispatchers_(resource) {
  nodes_.emplace_back(resource);
}

bool Router::add(Method method, std::string_view pattern, dojio::BoxPtr<detail::RouteHandlerBase> handler) {
  std::uint32_t current = 0; // root
  Position pos = 0;
  if (pos < pattern.size() && pattern[pos] == '/') {
    pos += 1;
  }
  std::uint32_t param_count = 0;
  bool catch_all_route = false;
  while (pos < pattern.size()) {
    const std::string_view segment = next_segment(pattern, pos);
    if (segment.empty()) {
      continue; // collapse repeated slashes
    }
    std::string_view name;
    bool catch_all = false;
    if (parse_placeholder(segment, name, catch_all)) {
      if (name.empty()) {
        return false; // "{{}}" or "{{...}}"
      }
      param_count += 1;
      if (param_count > RouteParams::capacity) {
        return false;
      }
      if (catch_all) {
        if (pos < pattern.size()) {
          return false; // a catch-all must be the last segment
        }
        if (!nodes_[current].catch_all_name.empty() && std::string_view{nodes_[current].catch_all_name} != name) {
          return false; // a shared catch-all position must use a consistent name
        }
        nodes_[current].catch_all_name.assign(name.data(), name.size());
        catch_all_route = true;
        break;
      }
      if (nodes_[current].param_child == detail::RouteNode::k_no_child) {
        nodes_[current].param_name.assign(name.data(), name.size());
        nodes_.emplace_back(resource_);
        nodes_[current].param_child = static_cast<std::uint32_t>(nodes_.size() - 1);
      } else if (std::string_view{nodes_[current].param_name} != name) {
        return false; // a shared parameter position must use a consistent name
      }
      current = nodes_[current].param_child;
    } else {
      std::uint32_t child = detail::RouteNode::k_no_child;
      for (const auto& candidate : nodes_[current].static_children) {
        if (candidate.segment == segment) {
          child = candidate.child;
          break;
        }
      }
      if (child == detail::RouteNode::k_no_child) {
        nodes_.emplace_back(resource_);
        child = static_cast<std::uint32_t>(nodes_.size() - 1);
        nodes_[current].static_children.push_back(
            detail::RouteNode::StaticChild{std::pmr::string{segment, resource_}, child});
      }
      current = child;
    }
  }
  auto& handlers = catch_all_route ? nodes_[current].catch_all_handlers : nodes_[current].handlers;
  for (auto& entry : handlers) {
    if (entry.first == method) {
      entry.second = std::move(handler);
      return true;
    }
  }
  handlers.emplace_back(method, std::move(handler));
  route_count_ += 1;
  return true;
}

bool Router::mount_dispatcher(dojio::BoxPtr<detail::DispatcherBase> dispatcher) {
  std::string prefix{dispatcher->prefix()};
  if (prefix.empty() || prefix.front() != '/') {
    return false;
  }
  while (prefix.size() > 1 && prefix.back() == '/') {
    prefix.pop_back();
  }
  if (prefix.find("{{") != std::string::npos) {
    return false; // a mount prefix is a static path, not a route pattern
  }

  std::string pattern = prefix == "/" ? std::string{} : std::move(prefix);
  pattern.append("/{{");
  pattern.append(k_mount_param.data(), k_mount_param.size());
  pattern.append("...}}");

  detail::DispatcherBase* raw = dispatcher.get();
  bool registered = false;
  for (const Method method : k_all_methods) {
    if (!dispatcher->serves(method)) {
      continue;
    }
    const bool ok =
        add(method, pattern,
            [raw](const Request& request, const RouteParams& params) -> dojio::Result<ServerResponseBuilder> {
              return raw->handle(request, params.get(k_mount_param));
            });
    if (!ok) {
      return false;
    }
    registered = true;
  }
  if (!registered) {
    return false; // a dispatcher serving no method cannot be mounted
  }
  dispatchers_.push_back(std::move(dispatcher));
  return true;
}

dojio::Result<ServerResponseBuilder> Router::dispatch(const Request& request) const {
  const std::string_view path = request.path();

  Position pos = 0;
  if (pos < path.size() && path[pos] == '/') {
    pos += 1;
  }

  RouteParams params;
  Method lookup_method = request.method;
  const detail::RouteNode* node = match_node(nodes_, &nodes_[0], lookup_method, path, pos, params);
  if (node == nullptr && request.method == Method::Head) {
    params.clear();
    lookup_method = Method::Get;
    node = match_node(nodes_, &nodes_[0], lookup_method, path, pos, params);
  }
  if (node != nullptr) {
    for (const auto& entry : node->handlers) {
      if (entry.first == lookup_method) {
        return entry.second->call(request, params);
      }
    }
    for (const auto& entry : node->catch_all_handlers) {
      if (entry.first == lookup_method) {
        return entry.second->call(request, params);
      }
    }
  }

  if (const detail::RouteNode* other = any_node(nodes_, &nodes_[0], path, pos)) {
    std::string allow;
    append_allow(*other, allow);
    return make_status(Status::MethodNotAllowed, "405 method not allowed\n", resource_, allow);
  }
  if (not_found_handler_) {
    params.clear();
    return not_found_handler_->call(request, params);
  }
  return make_status(Status::NotFound, "404 not found\n", resource_);
}

} // namespace kiwaii::http
