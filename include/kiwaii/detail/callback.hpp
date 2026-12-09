#pragma once

/// Owning, type-erased completion callbacks for the kiwaii operation API.
///
/// dojio rule #2 and #4: kiwaii never uses std::function (allocation, indirect
/// call overhead) nor std::shared_ptr (atomic reference counting) between
/// callbacks. A concrete callback is wrapped in a dojio::BoxPtr-allocated model
/// and dispatched through a small virtual interface, so the callback keeps its
/// concrete type at the dojio::RingEngine::submit boundary while a session can
/// still store heterogeneous completions (e.g. a pipeline of client requests).
///
/// The model is allocated from the std::pmr memory resource the operation was
/// prepared with, so every callback allocation of one operation is routed to
/// the caller's arena.

#include <memory_resource>
#include <utility>

#include <dojio/dojio_memory.hpp>
#include <dojio/ring_engine.hpp>

namespace kiwaii::detail {

/// Owning completion callback invoked as callback(RingEngine&, Result).
///
/// The concrete lambda is stored in CallbackModel; the virtual interface lets a
/// session queue callbacks of different concrete types.
template <class Result> struct Callback {
  Callback() = default;
  Callback(const Callback&) = delete;
  Callback& operator=(const Callback&) = delete;
  virtual ~Callback() = default;

  /// Invokes the wrapped callback.
  virtual void operator()(dojio::RingEngine& ring, Result result) = 0;
};

/// Concrete model of Callback holding the user lambda by value.
template <class Result, class Function> struct CallbackModel final : Callback<Result> {
  explicit CallbackModel(Function function) : function_(std::move(function)) {}

  void operator()(dojio::RingEngine& ring, Result result) override { function_(ring, std::move(result)); }

  Function function_;
};

/// Wraps function into a BoxPtr-allocated Callback allocated from resource.
template <class Result, class Function>
[[nodiscard]] dojio::BoxPtr<Callback<Result>> make_callback(std::pmr::memory_resource* resource, Function function) {
  std::pmr::polymorphic_allocator<CallbackModel<Result, Function>> allocator{resource};
  return dojio::BoxPtr<CallbackModel<Result, Function>>::make_with_allocator(allocator, std::move(function));
}

} // namespace kiwaii::detail
