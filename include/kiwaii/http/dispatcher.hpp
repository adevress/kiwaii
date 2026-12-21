#pragma once

/// ServerDispatcher: the concept of a sub-server that a kiwaii HTTP Router can
/// host under a path prefix.
///
/// A dispatcher is a move-only object that carries its own mount prefix and
/// answers the HTTP requests routed beneath it. Mounting one on a Router
/// (Router::mount) turns an ordinary kiwaii::http::HttpServer into whatever
/// the dispatcher implements: a JSON-RPC 2.0 endpoint
/// (kiwaii::jsonrpc::JSONRpc2Dispatcher), a static file server
/// (kiwaii::http::FileServerDispatcher), or any user-defined sub-server.
///
/// The router registers one catch-all route per HTTP method the dispatcher
/// serves, so the usual routing semantics keep applying: static and parameter
/// routes registered under the same prefix take precedence over the mounted
/// dispatcher, and a request that matches the prefix with an unsupported
/// method is answered 405 with an Allow header by the router itself.
///
/// The handler is invoked as handle(request, sub_path) where sub_path is the
/// raw (still percent-encoded) remainder of the request path after the mount
/// prefix - empty when the request targets the prefix itself. Like every
/// kiwaii handler it is direct-style: it may suspend the connection fiber on
/// dojio::effio I/O before returning the response.

#include <concepts>
#include <memory_resource>
#include <string_view>
#include <type_traits>
#include <utility>

#include <dojio/dojio_memory.hpp>
#include <dojio/result.hpp>

#include <kiwaii/http/message.hpp>

namespace kiwaii::http {

/// Concept validated by the objects accepted by Router::mount().
///
/// A model Dispatcher must be move-constructible and provide:
///   - std::string_view prefix() const: the path prefix it is mounted under
///     (e.g. "/rpc"; must start with '/' and contain no "{{" placeholder).
///   - bool serves(Method) const: true for each HTTP method it handles; the
///     router registers a route for exactly those methods.
///   - dojio::Result<ServerResponseBuilder> handle(const Request&,
///     std::string_view sub_path) const: answers one request routed under the
///     prefix; sub_path is the raw path remainder after the prefix (empty when
///     the request targets the prefix itself). May suspend the fiber.
template <class Dispatcher>
concept ServerDispatcher =
    std::move_constructible<Dispatcher> &&
    requires(const Dispatcher& dispatcher, const Request& request, std::string_view sub_path, Method method) {
      { dispatcher.prefix() } -> std::convertible_to<std::string_view>;
      { dispatcher.serves(method) } -> std::convertible_to<bool>;
      { dispatcher.handle(request, sub_path) } -> std::convertible_to<dojio::Result<ServerResponseBuilder>>;
    };

namespace detail {

/// Type-erased mounted dispatcher (no std::function), same pattern as the
/// route handler erasure.
struct DispatcherBase {
  DispatcherBase() = default;
  DispatcherBase(const DispatcherBase&) = delete;
  DispatcherBase& operator=(const DispatcherBase&) = delete;
  virtual ~DispatcherBase() = default;

  virtual std::string_view prefix() const = 0;
  virtual bool serves(Method method) const = 0;
  virtual dojio::Result<ServerResponseBuilder> handle(const Request& request, std::string_view sub_path) = 0;
};

template <class Dispatcher> struct DispatcherModel final : DispatcherBase {
  explicit DispatcherModel(Dispatcher dispatcher) : dispatcher_(std::move(dispatcher)) {}

  std::string_view prefix() const override { return dispatcher_.prefix(); }
  bool serves(Method method) const override { return dispatcher_.serves(method); }
  dojio::Result<ServerResponseBuilder> handle(const Request& request, std::string_view sub_path) override {
    return dispatcher_.handle(request, sub_path);
  }

  Dispatcher dispatcher_;
};

/// Moves dispatcher into a BoxPtr-allocated DispatcherBase allocated from resource.
template <class Dispatcher>
[[nodiscard]] dojio::BoxPtr<DispatcherBase> make_dispatcher(std::pmr::memory_resource* resource,
                                                            Dispatcher dispatcher) {
  static_assert(ServerDispatcher<Dispatcher>, "mount() requires a ServerDispatcher model");
  std::pmr::polymorphic_allocator<DispatcherModel<Dispatcher>> allocator{resource};
  return dojio::BoxPtr<DispatcherModel<Dispatcher>>::make_with_allocator(allocator, std::move(dispatcher));
}

} // namespace detail

} // namespace kiwaii::http
