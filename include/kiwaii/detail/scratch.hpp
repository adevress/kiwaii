#pragma once

/// Per-request scratch memory used by the client and the DNS resolver.
///
/// Every HTTP and DNS request carries a movable state holding a 16 KiB
/// monotonic_buffer_resource. Header parsing / serialization and the other
/// per-request scratch allocations are served from that buffer; when it is
/// exhausted the arena falls back to the upstream resource (the session cache's
/// pool), whose own fallback is the global allocator.
///
/// monotonic_buffer_resource is neither movable nor copyable (it points into its
/// inline buffer), so a ScratchArena is always held behind a stable address
/// (e.g. a std::unique_ptr) and the owning handle is moved instead.

#include <array>
#include <cstddef>
#include <memory_resource>

namespace kiwaii::detail {

/// Size of the inline scratch buffer of one request (16 KiB).
inline constexpr std::size_t k_scratch_size = 16 * 1024;

/// A 16 KiB monotonic scratch arena whose upstream is the resource passed to
/// the constructor (default: the process default resource).
class ScratchArena {
public:
  explicit ScratchArena(std::pmr::memory_resource* upstream = std::pmr::get_default_resource())
      : buffer_{}, resource_(buffer_.data(), buffer_.size(), upstream) {}

  ScratchArena(const ScratchArena&) = delete;
  ScratchArena& operator=(const ScratchArena&) = delete;
  ScratchArena(ScratchArena&&) = delete;
  ScratchArena& operator=(ScratchArena&&) = delete;
  ~ScratchArena() = default;

  /// The resource that serves the request's scratch allocations.
  [[nodiscard]] std::pmr::memory_resource* resource() noexcept { return &resource_; }

  /// Returns the whole buffer to the arena (the next request reuses it).
  void release() { resource_.release(); }

private:
  std::array<std::byte, k_scratch_size> buffer_;
  std::pmr::monotonic_buffer_resource resource_;
};

} // namespace kiwaii::detail
