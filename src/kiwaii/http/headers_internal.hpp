#pragma once

/// Internal helpers shared by the HeadersReader/HeadersWriter implementation and its unit tests.
/// This header is not installed and is not part of the public kiwaii API.

#include <cstdint>
#include <string_view>

namespace kiwaii::http::detail {

/// 32-bit hash of a field name (ASCII case-insensitive: the name is lowercased
/// before hashing). Used as a lookup filter inside HeadersReader and HeadersWriter.
[[nodiscard]] std::uint32_t header_name_hash(std::string_view name);

} // namespace kiwaii::http::detail
