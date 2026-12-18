// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Escaping helpers for building HTTP response bodies and links.
///
/// append_html_escaped() / html_escape() neutralise the HTML metacharacters so
/// attacker-controlled text (a file name, a request target) can be embedded as
/// element text or in a double-quoted attribute value without breaking out of
/// its context. They are NOT safe for <script>/<style> content, event-handler or
/// unquoted attributes, CSS/JS contexts, or as a URL sanitizer; escape exactly
/// once, at the output boundary (never re-escape pre-escaped text).
///
/// append_percent_encoded() / percent_encode() percent-encode every byte outside
/// the URL-unreserved set, so a path segment can be used inside a URI without
/// ambiguity: no '/', '?', '#', '"', '%' or non-ASCII byte survives, and a
/// consumer that splits on '/' before decoding cannot be tricked into seeing a
/// separator. A '.' stays literal, so "." and ".." are not neutralised as
/// dot-segments; a caller that must not emit them should reject or re-encode
/// those values.

#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>

namespace kiwaii::http {

/// Appends text to out with the HTML metacharacters (& < > " ') escaped.
void append_html_escaped(std::pmr::string& out, std::string_view text);

/// Returns text with the HTML metacharacters escaped, allocated from resource.
[[nodiscard]] std::pmr::string html_escape(std::string_view text,
                                           std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Appends text to out with every byte outside the URL-unreserved set
/// (A-Z a-z 0-9 - _ . ~) percent-encoded as %XX.
void append_percent_encoded(std::pmr::string& out, std::string_view text);

/// Returns text with every byte outside the URL-unreserved set percent-encoded,
/// allocated from resource.
[[nodiscard]] std::pmr::string percent_encode(std::string_view text,
                                              std::pmr::memory_resource* resource = std::pmr::get_default_resource());

/// Appends percent-decoded text to out. Returns false (leaving out unchanged)
/// if text contains a truncated or invalid %XX escape sequence.
[[nodiscard]] bool append_percent_decoded(std::pmr::string& out, std::string_view text);

/// Returns percent-decoded text allocated from resource, or std::nullopt if
/// text contains a truncated or invalid %XX escape sequence.
[[nodiscard]] std::optional<std::pmr::string>
percent_decode(std::string_view text, std::pmr::memory_resource* resource = std::pmr::get_default_resource());

} // namespace kiwaii::http
