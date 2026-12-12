#pragma once

/// Per-request scratch state shared by the HTTP client and the DNS resolver.
///
/// Every submitted request owns a RequestState: a movable value holding a 16 KiB
/// monotonic buffer used for the header / message serialization and parsing
/// operations of that request. The buffer falls back to the allocator of the
/// session / resolver cache it was submitted with, which in turn falls back to
/// the global allocator, so a request never touches the global allocator for its
/// small header work.
///
/// The state is a value: it is moved from reactor callback to reactor callback
/// instead of being referenced by a long-lived session object.

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <memory_resource>

namespace kiwaii::detail {

/// Size of the per-request monotonic buffer: enough for a typical header
/// section and its serialization without falling back to the cache allocator.
inline constexpr std::size_t k_request_state_buffer_size = 16 * 1024;

/// Movable per-request scratch arena over a 16 KiB monotonic buffer.
class RequestState {
public:
  explicit RequestState(std::pmr::memory_resource* fallback = std::pmr::get_default_resource())
      : buffer_(std::make_unique<Buffer>()), fallback_(fallback),
        arena_(std::make_unique<std::pmr::monotonic_buffer_resource>(buffer_->bytes.data(), buffer_->bytes.size(),
                                                                     fallback)) {}

  // The buffer and the arena are heap allocated, so a move keeps every pointer
  // handed out by resource() valid and does not require rebuilding the arena.
  RequestState(RequestState&&) noexcept = default;
  RequestState& operator=(RequestState&&) noexcept = default;
  RequestState(const RequestState&) = delete;
  RequestState& operator=(const RequestState&) = delete;
  ~RequestState() = default;

  /// True when the state still owns its buffer (false after being moved from).
  [[nodiscard]] bool valid() const noexcept { return static_cast<bool>(arena_); }

  /// Arena used by the header and parsing operations of this request.
  [[nodiscard]] std::pmr::memory_resource* resource() const noexcept {
    return arena_ ? static_cast<std::pmr::memory_resource*>(arena_.get()) : fallback_;
  }

  /// Fallback of the monotonic buffer (the cache allocator).
  [[nodiscard]] std::pmr::memory_resource* fallback() const noexcept { return fallback_; }

private:
  /// The 16 KiB buffer, correctly aligned for any allocation the arena serves.
  struct Buffer {
    // user-provided default constructor: value-initializing the holder does not
    // zero the 16 KiB buffer, which is written before it is ever read
    Buffer() noexcept {}
    alignas(std::max_align_t) std::array<std::byte, k_request_state_buffer_size> bytes;
  };

  std::unique_ptr<Buffer> buffer_;
  std::pmr::memory_resource* fallback_ = nullptr;
  std::unique_ptr<std::pmr::monotonic_buffer_resource> arena_;
};

} // namespace kiwaii::detail
