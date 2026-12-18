// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Domain name handling for the kiwaii DNS resolver: presentation-format
/// validation, encoding to the RFC 1035 wire format, and decoding of
/// (possibly compressed) wire names.

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <dojio/result.hpp>

namespace kiwaii::dns {

/// Maximum length of a domain name in wire format (RFC 1035 section 2.3.4).
inline constexpr std::uint64_t max_name_length = 255;
/// Maximum length of a single label (RFC 1035 section 2.3.4).
inline constexpr std::uint64_t max_label_length = 63;

/// ASCII-lowercases a domain name (DNS comparisons are case-insensitive,
/// RFC 4343) and strips one trailing dot.
[[nodiscard]] std::string normalize_name(std::string_view name);

/// True when name is a syntactically valid presentation-format domain name:
/// non-empty labels of 1..63 bytes, total wire length within max_name_length.
[[nodiscard]] bool is_valid_name(std::string_view name);

/// Encodes a presentation-format name ("www.example.com", "example.com.",
/// or "." for the root) into the RFC 1035 wire format (length-prefixed labels
/// terminated by a zero-length root label).
[[nodiscard]] dojio::Result<std::vector<std::uint8_t>> encode_name(std::string_view name);

/// Decodes a wire-format name starting at offset, following compression
/// pointers (RFC 1035 section 4.1.4). offset is advanced past the name in the
/// containing message, not past the bytes a compression pointer targets.
[[nodiscard]] dojio::Result<std::string> decode_name(std::span<const std::uint8_t> message, std::uint64_t& offset);

/// Converts an uncompressed wire-format name to presentation form.
[[nodiscard]] dojio::Result<std::string> wire_to_presentation(std::span<const std::uint8_t> wire);

} // namespace kiwaii::dns
