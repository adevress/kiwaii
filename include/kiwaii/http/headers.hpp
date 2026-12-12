#pragma once

/// HTTP header field handling, split by direction:
///
///  - HeadersReader is the immutable view of a header section that was received
///    on the wire. It is created from the whole header text blob of a message
///    (create()), validates it, and answers lookups by (case-insensitive) field
///    name. A field name that appears twice is a hard error: the reader never
///    exposes an ambiguous message.
///  - HeadersWriter is the builder used for a header section that is about to be
///    sent. Fields are stored as (name, value, hash) tuples and finalize() turns
///    them into the wire-format text blob, rejecting duplicate fields and any
///    name or value that could inject a field or split the message.
///
/// Both classes allocate through a std::pmr::memory_resource: the reader keeps
/// the text blob it was created from and a small offset index, the writer keeps
/// its fields. Field names are compared case-insensitively (RFC 9110 section
/// 5.1) and every stored field caches the 32-bit hash of its lowercased name so
/// a lookup can skip fields that cannot match.

#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include <tl/expected.hpp>

namespace kiwaii::http {

/// Case-insensitive comparison of two HTTP header field names.
[[nodiscard]] bool header_name_equals(std::string_view a, std::string_view b);

/// True when name is a valid HTTP field name (a non-empty RFC 9110 section
/// 5.6.2 token).
[[nodiscard]] bool is_valid_header_name(std::string_view name);

/// True when value is safe to put on the wire: no CR, LF or NUL, and every
/// character is an RFC 9110 section 5.5 field-value character. Serializers must
/// not emit a field whose value is not valid, otherwise an attacker-controlled
/// value (e.g. reflected by a handler) could inject a header or split the
/// response (response splitting / request smuggling).
[[nodiscard]] bool is_valid_header_value(std::string_view value);

/// Why a header section could not be parsed or serialized.
enum class HeaderError : std::uint8_t {
  None = 0,
  MissingColon, // a line does not contain a ':' separating name and value
  InvalidName,  // the field name is not an RFC 9110 token
  InvalidValue, // the field value contains a forbidden character
  Injection,    // CR, LF or NUL in a name or value (header/response splitting)
  ObsFold,      // a continuation line starting with SP/HTAB (RFC 9112 section 5.2)
  Duplicate,    // two fields share the same (case-insensitive) name
  Malformed,    // a bare CR/LF, an empty line in the middle, or a stray byte
  TooLarge,     // the header blob does not fit the offset index
};

/// Short human readable description of a HeaderError.
[[nodiscard]] std::string_view text_for_error(HeaderError error);

/// One field of a header section, as a pair of views into the owning storage.
struct HeaderField {
  std::string_view name;
  std::string_view value;
};

/// Immutable, validated view of a received header section.
///
/// The object owns the text blob it was created from plus a compact index of
/// (offset, length) pairs into that blob, so it survives a move without
/// invalidating the returned views.
class HeadersReader {
public:
  HeadersReader() = default;
  HeadersReader(HeadersReader&& other) noexcept = default;
  HeadersReader& operator=(HeadersReader&& other) noexcept = default;
  HeadersReader(const HeadersReader&) = delete;
  HeadersReader& operator=(const HeadersReader&) = delete;
  ~HeadersReader() = default;

  /// Parses a complete header section ("name: value\r\n" lines, no blank line
  /// separating it from the body required). The blob is validated: invalid
  /// names/values, obs-fold, bare CR/LF and duplicate field names are errors.
  /// index_resource backs the offset index; it defaults to the blob allocator.
  [[nodiscard]] static tl::expected<HeadersReader, HeaderError>
  create(std::pmr::string blob, std::pmr::memory_resource* index_resource = nullptr);

  /// Copies header_block into a pmr::string allocated with resource and parses
  /// it (convenience for callers that do not own a pmr::string yet).
  [[nodiscard]] static tl::expected<HeadersReader, HeaderError>
  parse(std::string_view header_block, std::pmr::memory_resource* resource = std::pmr::get_default_resource());

  /// Memory resource backing the text blob.
  [[nodiscard]] std::pmr::memory_resource* resource() const { return blob_.get_allocator().resource(); }

  [[nodiscard]] bool empty() const { return entries_.empty(); }
  /// Number of stored fields (never two with the same name).
  [[nodiscard]] std::uint64_t size() const { return static_cast<std::uint64_t>(entries_.size()); }
  /// The whole text blob the reader was created from.
  [[nodiscard]] std::string_view blob() const { return blob_; }

  /// Value of the field with the given (case-insensitive) name, if present.
  [[nodiscard]] std::optional<std::string_view> get(std::string_view name) const;
  /// True when a field with the given name exists.
  [[nodiscard]] bool contains(std::string_view name) const { return get(name).has_value(); }

  /// Field at index i (0 <= i < size()).
  [[nodiscard]] HeaderField at(std::uint64_t index) const;

  class const_iterator {
  public:
    using value_type = HeaderField;
    using difference_type = std::ptrdiff_t;
    using iterator_category = std::forward_iterator_tag;

    const_iterator() = default;
    const_iterator(const HeadersReader* reader, std::uint64_t index) : reader_(reader), index_(index) {}

    [[nodiscard]] HeaderField operator*() const { return reader_->at(index_); }
    const_iterator& operator++() {
      index_ += 1;
      return *this;
    }
    const_iterator operator++(int) {
      const_iterator copy = *this;
      index_ += 1;
      return copy;
    }
    [[nodiscard]] bool operator==(const const_iterator& other) const { return index_ == other.index_; }
    [[nodiscard]] bool operator!=(const const_iterator& other) const { return index_ != other.index_; }

  private:
    const HeadersReader* reader_ = nullptr;
    std::uint64_t index_ = 0;
  };

  [[nodiscard]] const_iterator begin() const { return const_iterator{this, 0}; }
  [[nodiscard]] const_iterator end() const { return const_iterator{this, size()}; }

private:
  /// One field: offsets and lengths into blob_ plus the hash of the lowercased name.
  struct Entry {
    std::uint32_t name_offset = 0;
    std::uint32_t name_size = 0;
    std::uint32_t value_offset = 0;
    std::uint32_t value_size = 0;
    std::uint32_t hash = 0;
  };

  HeadersReader(std::pmr::string blob, std::pmr::vector<Entry> entries)
      : blob_(std::move(blob)), entries_(std::move(entries)) {}

  [[nodiscard]] std::string_view slice(std::uint32_t offset, std::uint32_t size) const {
    return std::string_view{blob_}.substr(offset, size);
  }

  std::pmr::string blob_;
  std::pmr::vector<Entry> entries_;
};

/// Builder of an outgoing header section.
///
/// Fields are stored in insertion order as (name, value, lowercased-name hash)
/// tuples. add() replaces the value of an existing field, append() keeps
/// repeated fields, finalize() validates the whole section and serializes it.
class HeadersWriter {
public:
  /// Field name, field value and the cached hash of the lowercased name.
  using Entry = std::tuple<std::pmr::string, std::pmr::string, std::uint32_t>;
  using Container = std::pmr::vector<Entry>;

  HeadersWriter() = default;
  /// Creates an empty writer whose fields are allocated with resource.
  /// estimated_number_of_headers is a capacity hint forwarded to reserve().
  [[nodiscard]] static HeadersWriter create(std::pmr::memory_resource* resource,
                                            std::uint64_t estimated_number_of_headers = 0);

  HeadersWriter(HeadersWriter&&) noexcept = default;
  HeadersWriter& operator=(HeadersWriter&&) noexcept = default;
  HeadersWriter(const HeadersWriter&) = delete;
  HeadersWriter& operator=(const HeadersWriter&) = delete;
  ~HeadersWriter() = default;

  /// Memory resource backing the stored fields.
  [[nodiscard]] std::pmr::memory_resource* resource() const { return entries_.get_allocator().resource(); }

  [[nodiscard]] bool empty() const { return entries_.empty(); }
  /// Number of stored fields.
  [[nodiscard]] std::uint64_t size() const { return static_cast<std::uint64_t>(entries_.size()); }
  /// Number of fields the writer can hold without reallocating.
  [[nodiscard]] std::uint64_t capacity() const { return static_cast<std::uint64_t>(entries_.capacity()); }
  void clear() { entries_.clear(); }

  /// Inserts a field, or replaces the value of the existing field with the same
  /// (case-insensitive) name.
  void add(std::string_view name, std::string_view value);
  /// Appends a field without replacing an existing one (duplicates are kept
  /// until finalize(), which then reports them).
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

  /// Serializes the fields as "name: value\r\n" lines (no terminating blank
  /// line). Fails with Duplicate when two fields share a name, InvalidName /
  /// InvalidValue / Injection when a field cannot be put on the wire.
  [[nodiscard]] tl::expected<std::pmr::string, HeaderError> finalize() const;

  [[nodiscard]] Container::iterator begin() { return entries_.begin(); }
  [[nodiscard]] Container::iterator end() { return entries_.end(); }
  [[nodiscard]] Container::const_iterator begin() const { return entries_.begin(); }
  [[nodiscard]] Container::const_iterator end() const { return entries_.end(); }

private:
  explicit HeadersWriter(std::pmr::memory_resource* resource) : entries_(resource) {}

  Container entries_;
};

} // namespace kiwaii::http
