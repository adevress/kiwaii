#pragma once

/// JSON string escaping helpers.
///
/// escape_json_string() neutralises the characters that cannot appear raw in a
/// JSON string literal (quote, backslash and C0 control characters); UTF-8
/// bytes at or above 0x20 are passed through unchanged. quote_json() wraps the
/// escaped content in double quotes.

#include <string>
#include <string_view>

namespace kiwaii {

/// Escapes input for safe embedding inside a JSON string literal (without surrounding quotes).
[[nodiscard]] std::string escape_json_string(std::string_view input);

/// Returns input wrapped in JSON double quotes with proper escaping.
[[nodiscard]] std::string quote_json(std::string_view input);

} // namespace kiwaii
