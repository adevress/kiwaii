// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Fast direct-style HTTP router for the kiwaii server.
///
/// Routes are registered with a method and a path pattern whose parameters use a
/// mustache-style placeholder: "/users/{{id}}/posts/{{post}}". A pattern is split
/// into segments once at registration time into a segment trie (static children
/// plus one parameter child per node), so dispatch walks the trie segment by
/// segment and performs no allocation at all: the bound parameter values are
/// std::string_view views into the request target.
///
/// A trailing "{{name...}}" is a catch-all: it captures the remaining path
/// (possibly several segments, including the empty tail) as a single parameter,
/// which is how prefix routes are expressed ("/static/{{path...}}").
///
/// Matching prefers a static segment over a parameter at every step and
/// backtracks when a static branch dead-ends. The router answers 404 when no
/// route matches and 405 (with an Allow header) when a route matches the path
/// but not the method. Handler callables return ServerResponseBuilder or
/// dojio::Result<ServerResponseBuilder> and may suspend the fiber on direct-style I/O.

#include <array>
#include <charconv>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/result.hpp>

#include <kiwaii/http/dispatcher.hpp>
#include <kiwaii/http/message.hpp>
#include <kiwaii/http/server.hpp>

namespace kiwaii::http {

/// One path parameter bound during dispatch: name and value are views into the
/// route pattern (static storage) and the request target respectively.
struct RouteParam {
  std::string_view name;
  std::string_view value;
};

/// Fixed-capacity list of parameters bound during one dispatch. The capacity is
/// a compile-time constant so binding never allocates; a route with more
/// parameters than the capacity fails to register.
class RouteParams {
public:
  static constexpr std::uint32_t capacity = 8;

  [[nodiscard]] std::uint32_t size() const noexcept { return size_; }
  [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
  [[nodiscard]] const RouteParam& operator[](std::uint32_t index) const noexcept { return params_[index]; }
  [[nodiscard]] std::span<const RouteParam> span() const noexcept {
    return std::span<const RouteParam>{params_.data(), size_};
  }

  /// Value of the parameter named name, or an empty view when absent.
  [[nodiscard]] std::string_view get(std::string_view name) const noexcept {
    for (std::uint32_t i = 0; i < size_; i += 1) {
      if (params_[i].name == name) {
        return params_[i].value;
      }
    }
    return {};
  }

  /// Value of the parameter named name, or std::nullopt when absent.
  [[nodiscard]] std::optional<std::string_view> get_opt(std::string_view name) const noexcept {
    for (std::uint32_t i = 0; i < size_; i += 1) {
      if (params_[i].name == name) {
        return params_[i].value;
      }
    }
    return std::nullopt;
  }

  /// Value of the parameter named name, or fallback when absent.
  [[nodiscard]] std::string_view get_or(std::string_view name, std::string_view fallback) const noexcept {
    const auto found = get_opt(name);
    return found.has_value() ? *found : fallback;
  }

  /// Parses the parameter named name as an unsigned base-10 integer.
  template <class UInt = std::uint64_t>
  [[nodiscard]] std::optional<UInt> get_uint(std::string_view name) const noexcept {
    static_assert(std::is_unsigned_v<UInt>, "get_uint requires an unsigned integer type");
    const auto raw = get_opt(name);
    if (!raw.has_value() || raw->empty()) {
      return std::nullopt;
    }
    UInt value = 0;
    const char* begin = raw->data();
    const char* end = begin + raw->size();
    const auto [ptr, ec] = std::from_chars(begin, end, value, 10);
    if (ec != std::errc{} || ptr != end) {
      return std::nullopt;
    }
    return value;
  }

  /// Parses the parameter named name as a signed base-10 integer.
  template <class SInt = std::int64_t> [[nodiscard]] std::optional<SInt> get_int(std::string_view name) const noexcept {
    static_assert(std::is_signed_v<SInt> && std::is_integral_v<SInt>, "get_int requires a signed integer type");
    const auto raw = get_opt(name);
    if (!raw.has_value() || raw->empty()) {
      return std::nullopt;
    }
    SInt value = 0;
    const char* begin = raw->data();
    const char* end = begin + raw->size();
    const auto [ptr, ec] = std::from_chars(begin, end, value, 10);
    if (ec != std::errc{} || ptr != end) {
      return std::nullopt;
    }
    return value;
  }

  /// True when the parameter named name is present.
  [[nodiscard]] bool contains(std::string_view name) const noexcept {
    for (std::uint32_t i = 0; i < size_; i += 1) {
      if (params_[i].name == name) {
        return true;
      }
    }
    return false;
  }

  void clear() noexcept { size_ = 0; }

  /// Drops parameters beyond size (rolls back a failed trie branch).
  void resize(std::uint32_t size) noexcept {
    if (size < size_) {
      size_ = size;
    }
  }

  /// Binds one parameter; returns false when the capacity is reached.
  bool push(std::string_view name, std::string_view value) noexcept {
    if (size_ >= capacity) {
      return false;
    }
    params_[size_] = RouteParam{name, value};
    size_ += 1;
    return true;
  }

private:
  std::array<RouteParam, capacity> params_{};
  std::uint32_t size_ = 0;
};

namespace detail {

/// Type-erased route handler: invoked as handler(const Request&, const RouteParams&).
struct RouteHandlerBase {
  RouteHandlerBase() = default;
  RouteHandlerBase(const RouteHandlerBase&) = delete;
  RouteHandlerBase& operator=(const RouteHandlerBase&) = delete;
  virtual ~RouteHandlerBase() = default;

  virtual dojio::Result<ServerResponseBuilder> call(const Request& request, const RouteParams& params) = 0;
};

template <class Function> struct RouteHandlerModel final : RouteHandlerBase {
  explicit RouteHandlerModel(Function function) : function_(std::move(function)) {}

  dojio::Result<ServerResponseBuilder> call(const Request& request, const RouteParams& params) override {
    if constexpr (std::is_invocable_v<Function&, const Request&, const RouteParams&>) {
      using Return = std::decay_t<std::invoke_result_t<Function&, const Request&, const RouteParams&>>;
      if constexpr (std::is_same_v<Return, ServerResponseBuilder>) {
        return dojio::Result<ServerResponseBuilder>{function_(request, params)};
      } else {
        static_assert(std::is_same_v<Return, dojio::Result<ServerResponseBuilder>>,
                      "route handler must return ServerResponseBuilder or Result<ServerResponseBuilder>");
        return function_(request, params);
      }
    } else {
      using Return = std::decay_t<std::invoke_result_t<Function&, const Request&>>;
      if constexpr (std::is_same_v<Return, ServerResponseBuilder>) {
        return dojio::Result<ServerResponseBuilder>{function_(request)};
      } else {
        static_assert(std::is_same_v<Return, dojio::Result<ServerResponseBuilder>>,
                      "route handler must return ServerResponseBuilder or Result<ServerResponseBuilder>");
        return function_(request);
      }
    }
  }

  Function function_;
};

/// Wraps function into a BoxPtr-allocated RouteHandlerBase allocated from resource.
template <class Function>
[[nodiscard]] dojio::BoxPtr<RouteHandlerBase> make_route_handler(std::pmr::memory_resource* resource,
                                                                 Function function) {
  static_assert(std::is_invocable_v<Function&, const Request&, const RouteParams&> ||
                    std::is_invocable_v<Function&, const Request&>,
                "route handler must be invocable as (const Request&, const RouteParams&) or (const Request&)");
  std::pmr::polymorphic_allocator<RouteHandlerModel<Function>> allocator{resource};
  return dojio::BoxPtr<RouteHandlerModel<Function>>::make_with_allocator(allocator, std::move(function));
}

/// One node of the segment trie. Children are addressed by index so the nodes
/// can live in a single contiguous vector (reallocation-safe).
struct RouteNode {
  struct StaticChild {
    std::pmr::string segment;
    std::uint32_t child = 0;
  };

  static constexpr std::uint32_t k_no_child = 0xFFFFFFFFu;

  explicit RouteNode(std::pmr::memory_resource* resource)
      : static_children(resource), param_name(resource), catch_all_name(resource), handlers(resource),
        catch_all_handlers(resource) {}

  std::pmr::vector<StaticChild> static_children;
  std::pmr::string param_name;            ///< empty when there is no parameter child
  std::uint32_t param_child = k_no_child; ///< index of the parameter child
  std::pmr::string catch_all_name;        ///< non-empty for a "{{name...}}" terminal
  /// Exact routes terminating at this node (method -> handler).
  std::pmr::vector<std::pair<Method, dojio::BoxPtr<RouteHandlerBase>>> handlers;
  /// Catch-all routes terminating at this node (method -> handler).
  std::pmr::vector<std::pair<Method, dojio::BoxPtr<RouteHandlerBase>>> catch_all_handlers;
};

} // namespace detail

class RouteGroup;

/// Fast, allocation-free-at-dispatch HTTP router.
class Router {
public:
  /// Constructs an empty router; resource backs the route table.
  explicit Router(std::pmr::memory_resource* resource = std::pmr::get_default_resource());

  Router(Router&& other) noexcept = default;
  Router& operator=(Router&& other) noexcept = default;
  Router(const Router&) = delete;
  Router& operator=(const Router&) = delete;

  /// Registers handler for method + pattern. The pattern uses "{{name}}"
  /// placeholders; a trailing "{{name...}}" captures the remaining path.
  /// Returns false (without registering) when the pattern is malformed: a
  /// catch-all that is not the last segment, an empty parameter name, more than
  /// RouteParams::capacity parameters, or a parameter position reused with a
  /// different name.
  template <class Handler> bool add(Method method, std::string_view pattern, Handler handler) {
    return add(method, pattern, detail::make_route_handler(resource_, std::move(handler)));
  }

  /// Registers a type-erased handler. Returns false when the pattern is invalid.
  bool add(Method method, std::string_view pattern, dojio::BoxPtr<detail::RouteHandlerBase> handler);

  /// Convenience registration helpers for all common HTTP methods.
  template <class Handler> bool get(std::string_view pattern, Handler handler) {
    return add(Method::Get, pattern, std::move(handler));
  }
  template <class Handler> bool head(std::string_view pattern, Handler handler) {
    return add(Method::Head, pattern, std::move(handler));
  }
  template <class Handler> bool post(std::string_view pattern, Handler handler) {
    return add(Method::Post, pattern, std::move(handler));
  }
  template <class Handler> bool put(std::string_view pattern, Handler handler) {
    return add(Method::Put, pattern, std::move(handler));
  }
  template <class Handler> bool patch(std::string_view pattern, Handler handler) {
    return add(Method::Patch, pattern, std::move(handler));
  }
  template <class Handler> bool del(std::string_view pattern, Handler handler) {
    return add(Method::Delete, pattern, std::move(handler));
  }
  template <class Handler> bool options(std::string_view pattern, Handler handler) {
    return add(Method::Options, pattern, std::move(handler));
  }

  /// Mounts a sub-server dispatcher under the prefix it carries (its
  /// prefix() method). The dispatcher is moved into the router, which owns it
  /// for the router's lifetime; register its routes/methods before mounting.
  /// One catch-all route per method accepted by dispatcher.serves() is
  /// registered under the prefix, and the dispatcher is invoked as
  /// handle(request, sub_path) with sub_path the raw path remainder after the
  /// prefix (empty when the request targets the prefix itself).
  ///
  /// Returns false without mounting when the prefix is invalid (empty, not
  /// starting with '/', or containing a "{{" placeholder) or when a route
  /// conflicts with the mount point. Mounting two dispatchers at the same
  /// prefix with an overlapping method replaces the earlier handler for that
  /// method.
  template <class Dispatcher>
    requires ServerDispatcher<Dispatcher>
  bool mount(Dispatcher dispatcher) {
    return mount_dispatcher(detail::make_dispatcher(resource_, std::move(dispatcher)));
  }

  /// Returns a prefix-scoped RouteGroup that prepends prefix to every route
  /// registered through it.
  [[nodiscard]] RouteGroup group(std::string_view prefix);

  /// Sets a custom handler invoked when no route matches the request path (404).
  template <class Handler> void set_not_found(Handler handler) {
    not_found_handler_ = detail::make_route_handler(resource_, std::move(handler));
  }

  /// Matches request and returns the selected handler's response, or a
  /// generated 404 / 405 response. For HEAD requests with no explicit HEAD
  /// route, falls back to the matching GET route (the server omits the body).
  /// May suspend through the selected handler.
  [[nodiscard]] dojio::Result<ServerResponseBuilder> dispatch(const Request& request) const;

  /// Callable facade so a Router can be passed directly to HttpServer::serve.
  [[nodiscard]] dojio::Result<ServerResponseBuilder> operator()(const Request& request) const {
    return dispatch(request);
  }

  /// Number of registered (method, pattern) routes.
  [[nodiscard]] std::uint64_t size() const noexcept { return route_count_; }

private:
  bool mount_dispatcher(dojio::BoxPtr<detail::DispatcherBase> dispatcher);

  std::pmr::memory_resource* resource_;
  std::pmr::vector<detail::RouteNode> nodes_;
  /// Mounted dispatchers, owned for the router's lifetime. The catch-all route
  /// handlers registered by mount() hold non-owning pointers to these boxes;
  /// the boxed objects themselves never move.
  std::pmr::vector<dojio::BoxPtr<detail::DispatcherBase>> dispatchers_;
  dojio::BoxPtr<detail::RouteHandlerBase> not_found_handler_;
  std::uint64_t route_count_ = 0;
};

/// Lightweight prefix-scoped view over a Router for grouping routes under a
/// common path prefix (e.g. "/api/v1"). Supports nested groups.
class RouteGroup {
public:
  RouteGroup(Router& router, std::string prefix) : router_(&router), prefix_(normalize_prefix(std::move(prefix))) {}

  template <class Handler> bool add(Method method, std::string_view pattern, Handler handler) {
    return router_->add(method, join_path(prefix_, pattern), std::move(handler));
  }
  template <class Handler> bool get(std::string_view pattern, Handler handler) {
    return add(Method::Get, pattern, std::move(handler));
  }
  template <class Handler> bool head(std::string_view pattern, Handler handler) {
    return add(Method::Head, pattern, std::move(handler));
  }
  template <class Handler> bool post(std::string_view pattern, Handler handler) {
    return add(Method::Post, pattern, std::move(handler));
  }
  template <class Handler> bool put(std::string_view pattern, Handler handler) {
    return add(Method::Put, pattern, std::move(handler));
  }
  template <class Handler> bool patch(std::string_view pattern, Handler handler) {
    return add(Method::Patch, pattern, std::move(handler));
  }
  template <class Handler> bool del(std::string_view pattern, Handler handler) {
    return add(Method::Delete, pattern, std::move(handler));
  }
  template <class Handler> bool options(std::string_view pattern, Handler handler) {
    return add(Method::Options, pattern, std::move(handler));
  }

  /// Creates a nested RouteGroup with an appended path prefix.
  [[nodiscard]] RouteGroup group(std::string_view sub_prefix) {
    return RouteGroup{*router_, join_path(prefix_, sub_prefix)};
  }

  /// Normalized prefix of this group.
  [[nodiscard]] std::string_view prefix() const noexcept { return prefix_; }

private:
  static std::string normalize_prefix(std::string raw) {
    while (!raw.empty() && raw.back() == '/') {
      raw.pop_back();
    }
    if (!raw.empty() && raw.front() != '/') {
      raw.insert(raw.begin(), '/');
    }
    return raw;
  }

  static std::string join_path(std::string_view base, std::string_view sub) {
    while (!sub.empty() && sub.front() == '/') {
      sub.remove_prefix(1);
    }
    if (sub.empty()) {
      return base.empty() ? std::string{"/"} : std::string{base};
    }
    std::string out;
    out.reserve(base.size() + 1 + sub.size());
    out.append(base.data(), base.size());
    out.push_back('/');
    out.append(sub.data(), sub.size());
    return out;
  }

  Router* router_;
  std::string prefix_;
};

inline RouteGroup Router::group(std::string_view prefix) { return RouteGroup{*this, std::string{prefix}}; }

inline dojio::Result<void> HttpServer::serve(Router& router) {
  return serve([&router](const Request& request) { return router.dispatch(request); });
}

} // namespace kiwaii::http
