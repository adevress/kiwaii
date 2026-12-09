#pragma once

/// Ordered collection of HTTP header fields with case-insensitive field names
/// (RFC 9110 section 5.1: field names are case-insensitive).
///
/// The stored names and values are allocated with a std::pmr::memory_resource:
/// a caller can route every header allocation to its own arena by constructing
/// the collection (or the message that owns it) with that resource.
///
/// Each stored field also caches a 32-bit hash of its lowercased name. The hash
/// lets add/get/erase skip fields that cannot match and keeps the collection
/// free of two fields with the same name (the hash is only a filter: a real
/// collision is resolved by comparing the names).

#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace kiwaii::http {

/// Case-insensitive comparison of two HTTP header field names.
[[nodiscard]] bool header_name_equals(std::string_view a, std::string_view b);

/// True when name is a valid HTTP field name (a non-empty RFC 9110 section
/// 5.6.2 token). Serializers must not emit a field whose name is not valid.
[[nodiscard]] bool is_valid_header_name(std::string_view name);

/// True when value is safe to put on the wire: no CR, LF or NUL, and every
/// character is an RFC 9110 section 5.5 field-value character. Serializers must
/// not emit a field whose value is not valid, otherwise an attacker-controlled
/// value (e.g. reflected by a handler) could inject a header or split the
/// response (response splitting / request smuggling).
[[nodiscard]] bool is_valid_header_value(std::string_view value);

/// Ordered collection of HTTP header fields.
///
/// Field names are compared case-insensitively but stored with the case they
/// were inserted with. add() and set() keep the collection free of two fields
/// with the same name; append() is the low-level operation that preserves
/// repeated fields (used while parsing the wire, RFC 9110 section 5.2).
class Headers {
public:
  using String = std::pmr::string;
  /// Field name, field value and the cached hash of the lowercased name.
  using Entry = std::tuple<String, String, std::uint32_t>;
  using Container = std::pmr::vector<Entry>;

  Headers() = default;
  /// Constructs an empty collection whose fields are allocated with resource.
  /// estimated_number_of_headers is a capacity hint forwarded to reserve().
  explicit Headers(std::pmr::memory_resource* resource, std::uint64_t estimated_number_of_headers = 0)
      : entries_(resource) {
    if (estimated_number_of_headers != 0) {
      entries_.reserve(static_cast<std::size_t>(estimated_number_of_headers));
    }
  }

  /// Headers owns its fields; the collection is movable but not copyable, so
  /// moving it never duplicates the stored strings.
  Headers(const Headers&) = delete;
  Headers& operator=(const Headers&) = delete;
  Headers(Headers&&) = default;
  Headers& operator=(Headers&&) = default;
  ~Headers() = default;

  /// Memory resource backing the stored fields.
  [[nodiscard]] std::pmr::memory_resource* resource() const { return entries_.get_allocator().resource(); }

  [[nodiscard]] bool empty() const { return entries_.empty(); }
  /// Number of stored fields.
  [[nodiscard]] std::uint64_t size() const { return static_cast<std::uint64_t>(entries_.size()); }
  /// Number of fields the collection can hold without reallocating.
  [[nodiscard]] std::uint64_t capacity() const { return static_cast<std::uint64_t>(entries_.capacity()); }
  void clear() { entries_.clear(); }

  /// Inserts a field, or replaces the value of the existing field with the same
  /// (case-insensitive) name. A different name whose 32-bit hash collides is
  /// appended, so no two fields ever share a name.
  void add(std::string_view name, std::string_view value);
  /// Appends a field without replacing an existing one, preserving repeated
  /// fields. Used by the parser, where duplicates are meaningful.
  void append(std::string_view name, std::string_view value);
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
