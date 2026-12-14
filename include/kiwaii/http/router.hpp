#pragma once

/// Fast HTTP router for the kiwaii server.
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
/// Matching prefers a static segment over a parameter at every step. The router
/// answers 404 when no route matches and 405 when a route matches the path but
/// not the method.

#include <array>
#include <cstdint>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/ring_engine.hpp>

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

/// Type-erased route handler: invoked as
/// handler(RingEngine&, ResponseWriter, const Request&, const RouteParams&).
struct RouteHandlerBase {
  RouteHandlerBase() = default;
  RouteHandlerBase(const RouteHandlerBase&) = delete;
  RouteHandlerBase& operator=(const RouteHandlerBase&) = delete;
  virtual ~RouteHandlerBase() = default;

  virtual void call(dojio::RingEngine& ring, ResponseWriter slot, const Request& request,
                    const RouteParams& params) = 0;
};

template <class Function> struct RouteHandlerModel final : RouteHandlerBase {
  explicit RouteHandlerModel(Function function) : function_(std::move(function)) {}

  void call(dojio::RingEngine& ring, ResponseWriter slot, const Request& request, const RouteParams& params) override {
    function_(ring, std::move(slot), request, params);
  }

  Function function_;
};

/// Wraps function into a BoxPtr-allocated RouteHandlerBase allocated from resource.
template <class Function>
[[nodiscard]] dojio::BoxPtr<RouteHandlerBase> make_route_handler(std::pmr::memory_resource* resource,
                                                                 Function function) {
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

  /// Matches request and invokes the matching route handler. Sends a 404 (no
  /// route) or 405 (path matched, method did not) itself when needed.
  void dispatch(dojio::RingEngine& engine, ResponseWriter slot, const Request& request) const;

  /// Number of registered (method, pattern) routes.
  [[nodiscard]] std::uint64_t size() const noexcept { return route_count_; }

private:
  std::pmr::memory_resource* resource_;
  std::pmr::vector<detail::RouteNode> nodes_;
  std::uint64_t route_count_ = 0;
};

} // namespace kiwaii::http
