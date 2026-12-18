// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// HTTP content codings (RFC 9110 section 8.4) implemented with zlib:
/// gzip (RFC 1952), x-gzip (alias) and deflate (RFC 1950 zlib stream, with a
/// raw-deflate fallback on decode as deployed in the wild).

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <dojio/result.hpp>

namespace kiwaii::http {

/// Content codings understood by kiwaii.
enum class Encoding : std::uint8_t { Identity, Gzip, XGzip, Deflate };

/// Parses a single content-coding token (case-insensitive); nullopt when unknown.
[[nodiscard]] std::optional<Encoding> parse_encoding(std::string_view token);

/// Wire name of a content coding ("identity", "gzip", "x-gzip", "deflate").
[[nodiscard]] std::string_view to_string(Encoding encoding);

/// Picks the best content coding offered by an Accept-Encoding header value
/// (RFC 9110 section 12.5.3, q-values honored). Returns nullopt when only
/// identity is acceptable (or the header is absent), meaning: do not compress.
[[nodiscard]] std::optional<Encoding> select_encoding(std::string_view accept_encoding);

/// gzip-compresses data (RFC 1952 wrapper). max_output limits the result size (0 = unlimited).
[[nodiscard]] dojio::Result<std::string> gzip_compress(std::string_view data, std::int32_t level = 6,
                                                       std::uint64_t max_output = 0);
/// deflate-compresses data as a zlib stream (RFC 1950), as Content-Encoding: deflate specifies.
[[nodiscard]] dojio::Result<std::string> deflate_compress(std::string_view data, std::int32_t level = 6,
                                                          std::uint64_t max_output = 0);
/// Decompresses a gzip stream (zlib wrapper auto-detected as well).
[[nodiscard]] dojio::Result<std::string> gzip_decompress(std::string_view data, std::uint64_t max_output = 0);
/// Decompresses a deflate stream: zlib-wrapped (RFC 1950) first, raw (RFC 1951) as fallback.
[[nodiscard]] dojio::Result<std::string> deflate_decompress(std::string_view data, std::uint64_t max_output = 0);

/// Compresses data with the given encoding (Identity returns a copy).
[[nodiscard]] dojio::Result<std::string> compress(Encoding encoding, std::string_view data, std::int32_t level = 6,
                                                  std::uint64_t max_output = 0);
/// Decompresses data with the given encoding (Identity returns a copy).
[[nodiscard]] dojio::Result<std::string> decompress(Encoding encoding, std::string_view data,
                                                    std::uint64_t max_output = 0);

} // namespace kiwaii::http
