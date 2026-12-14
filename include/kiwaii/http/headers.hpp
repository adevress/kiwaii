#pragma once

/// HTTP header fields, split by responsibility:
///  - HeadersReader is the read side: a parsed, immutable view of the header
///    section of a received message, built from the whole header text blob with
///    HeadersReader::create();
///  - HeadersWriter is the write side: a builder that accumulates fields and
///    serializes them with finalize().
///
/// Field names are compared case-insensitively (RFC 9110 section 5.1). Every
/// stored name / value is allocated with a std::pmr::memory_resource, so a
/// caller can route the header allocations to its own arena.
///
/// Both types cache a 32-bit hash of the lowercased name so lookups skip fields
/// that cannot match. The hash is only a filter: a real collision is resolved by
/// comparing the names.

#include <cstdint>
#include <memory>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include <dojio/result.hpp>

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

/// Immutable, parsed view of the header section of a received message.
///
/// The reader owns the whole header text blob it was created from and stores
/// one (name, value, hash) entry per field as views into it, so parsing a
/// message never copies a field twice. The field names are compared
/// case-insensitively.
///
/// create() rejects a field that is malformed, carries a forbidden character
/// (CR, LF, NUL or any non field-value byte: header injection) or duplicates
/// the name of an already parsed field (the two fields would be ambiguous).
class HeadersReader {
public:
  using String = std::pmr::string;
  /// One parsed field: the owned name and value and the cached hash of the
  /// lowercased name.
  using Entry = std::tuple<String, String, std::uint32_t>;
  using Container = std::pmr::vector<Entry>;

  /// Constructs an empty reader backed by the process default resource.
  HeadersReader();
  HeadersReader(HeadersReader&& other) noexcept;
  HeadersReader& operator=(HeadersReader&& other) noexcept;
  HeadersReader(const HeadersReader&) = delete;
  HeadersReader& operator=(const HeadersReader&) = delete;
  ~HeadersReader();

  /// Parses the entire header text blob of a received message (each field is
  /// one "name: value" line, terminated by CRLF or LF) into a reader. Returns
  /// an error (IoError{-EBADMSG}) when a field is malformed, carries a forbidden
  /// byte or duplicates another field's name.
  [[nodiscard]] static dojio::Result<HeadersReader> create(std::pmr::string blob);
  /// Copies blob into resource and parses it (same contract).
  [[nodiscard]] static dojio::Result<HeadersReader> create(std::string_view blob, std::pmr::memory_resource* resource);

  /// Memory resource backing the parsed entries.
  [[nodiscard]] std::pmr::memory_resource* resource() const { return entries_->get_allocator().resource(); }

  [[nodiscard]] bool empty() const { return entries_->empty(); }
  /// Number of stored fields.
  [[nodiscard]] std::uint64_t size() const { return static_cast<std::uint64_t>(entries_->size()); }

  /// Value of the first field with the given (case-insensitive) name, if any.
  [[nodiscard]] std::optional<std::string_view> get(std::string_view name) const;
  /// True when at least one field with the given name exists.
  [[nodiscard]] bool contains(std::string_view name) const { return get(name).has_value(); }

  [[nodiscard]] Container::const_iterator begin() const { return entries_->begin(); }
  [[nodiscard]] Container::const_iterator end() const { return entries_->end(); }

private:
  explicit HeadersReader(std::pmr::memory_resource* resource);

  /// The entries are held behind a pointer so that moving a reader never
  /// changes their allocator (a std::pmr container move assignment would).
  std::unique_ptr<Container> entries_;
};

/// Builder of an outgoing header section.
///
/// Each field is stored as a (name, value, hash) tuple allocated with the
/// builder's resource. add()/set() replace an existing field with the same
/// name; append() preserves repeated fields. finalize() serializes the field
/// lines ("name: value\r\n") and fails when two fields share a name or when a
/// name / value is not safe to put on the wire.
class HeadersWriter {
public:
  using String = std::pmr::string;
  /// Field name, field value and the cached hash of the lowercased name.
  using Entry = std::tuple<String, String, std::uint32_t>;
  using Container = std::pmr::vector<Entry>;

  HeadersWriter() = default;
  /// Constructs an empty builder whose fields are allocated with resource.
  /// estimated_number_of_headers is a capacity hint forwarded to reserve().
  explicit HeadersWriter(std::pmr::memory_resource* resource, std::uint64_t estimated_number_of_headers = 0)
      : entries_(resource) {
    if (estimated_number_of_headers != 0) {
      entries_.reserve(static_cast<std::size_t>(estimated_number_of_headers));
    }
  }

  /// Creates an empty builder backed by resource (a named factory for the
  /// operation API, where a builder is a value operation field).
  [[nodiscard]] static HeadersWriter create(std::pmr::memory_resource* resource = std::pmr::get_default_resource(),
                                            std::uint64_t estimated_number_of_headers = 0) {
    return HeadersWriter{resource, estimated_number_of_headers};
  }

  /// HeadersWriter owns its fields; the builder is movable but not copyable, so
  /// moving it never duplicates the stored strings.
  HeadersWriter(const HeadersWriter&) = delete;
  HeadersWriter& operator=(const HeadersWriter&) = delete;
  HeadersWriter(HeadersWriter&&) = default;
  HeadersWriter& operator=(HeadersWriter&&) = default;
  ~HeadersWriter() = default;

  /// Memory resource backing the stored fields and the finalized blob.
  [[nodiscard]] std::pmr::memory_resource* resource() const { return entries_.get_allocator().resource(); }

  [[nodiscard]] bool empty() const { return entries_.empty(); }
  /// Number of stored fields.
  [[nodiscard]] std::uint64_t size() const { return static_cast<std::uint64_t>(entries_.size()); }
  /// Number of fields the builder can hold without reallocating.
  [[nodiscard]] std::uint64_t capacity() const { return static_cast<std::uint64_t>(entries_.capacity()); }
  void clear() { entries_.clear(); }

  /// Inserts a field, or replaces the value of the existing field with the same
  /// (case-insensitive) name. A different name whose 32-bit hash collides is
  /// appended, so no two fields ever share a name.
  void add(std::string_view name, std::string_view value);
  /// Appends a field without replacing an existing one, preserving repeated
  /// fields. finalize() then reports the duplicate as an error.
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

  /// Serializes every field as "name: value\r\n" (the caller terminates the
  /// header section with the empty line). Fails with IoError{-EBADMSG} when two
  /// fields share a name or when a name / value is not safe on the wire.
  [[nodiscard]] dojio::Result<std::pmr::string> finalize() const;

private:
  Container entries_;
};

} // namespace kiwaii::http
