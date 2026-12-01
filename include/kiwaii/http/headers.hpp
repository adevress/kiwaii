#pragma once

/// Ordered collection of HTTP header fields with case-insensitive field names
/// (RFC 9110 section 5.1: field names are case-insensitive).
///
/// The stored names and values are allocated with a std::pmr::memory_resource:
/// a caller can route every header allocation to its own arena by constructing
/// the collection (or the message that owns it) with that resource.

#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kiwaii::http {

/// Case-insensitive comparison of two HTTP header field names.
[[nodiscard]] bool header_name_equals(std::string_view a, std::string_view b);

/// Ordered collection of HTTP header fields.
///
/// Field names are compared case-insensitively but stored with the case they
/// were inserted with. Multiple fields with the same name are preserved
/// (RFC 9110 section 5.2 allows combining them with commas).
class Headers {
public:
  using String = std::pmr::string;
  using Entry = std::pair<String, String>;
  using Container = std::pmr::vector<Entry>;

  Headers() = default;
  /// Constructs an empty collection whose fields are allocated with resource.
  explicit Headers(std::pmr::memory_resource* resource) : entries_(resource) {}

  /// Memory resource backing the stored fields.
  [[nodiscard]] std::pmr::memory_resource* resource() const { return entries_.get_allocator().resource(); }

  [[nodiscard]] bool empty() const { return entries_.empty(); }
  /// Number of stored fields.
  [[nodiscard]] std::uint64_t size() const { return static_cast<std::uint64_t>(entries_.size()); }
  void clear() { entries_.clear(); }

  /// Appends a field, keeping any existing field with the same name.
  void add(std::string_view name, std::string_view value);
  /// Replaces every field with the same name by a single field.
  void set(std::string_view name, std::string_view value);
  /// First field value with the given name, if any.
  [[nodiscard]] std::optional<std::string_view> get(std::string_view name) const;
  /// All field values with the given name (allocated with resource()).
  [[nodiscard]] std::pmr::vector<std::string_view> get_all(std::string_view name) const;
  /// True when at least one field with the given name exists.
  [[nodiscard]] bool contains(std::string_view name) const { return get(name).has_value(); }
  /// Removes every field with the given name; returns true when at least one was removed.
  bool erase(std::string_view name);

  [[nodiscard]] Container::iterator begin() { return entries_.begin(); }
  [[nodiscard]] Container::iterator end() { return entries_.end(); }
  [[nodiscard]] Container::const_iterator begin() const { return entries_.begin(); }
  [[nodiscard]] Container::const_iterator end() const { return entries_.end(); }

private:
  Container entries_;
};

} // namespace kiwaii::http
