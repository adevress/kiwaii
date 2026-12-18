// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Multipart message bodies (RFC 2046 section 5.1, RFC 7578): parsing of
/// multipart/form-data request bodies and serialization of upload bodies.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <dojio/result.hpp>
#include <kiwaii/http/headers.hpp>

namespace kiwaii::http {

/// A parsed Content-Type header value: media type plus parameters.
struct ContentType {
  std::string type;                                        // lowercased, e.g. "multipart/form-data"
  std::vector<std::pair<std::string, std::string>> params; // lowercased parameter names

  /// Parameter value with the given (case-insensitive) name, if any.
  [[nodiscard]] std::optional<std::string_view> param(std::string_view name) const;
};

/// Parses a Content-Type header value, e.g. `multipart/form-data; boundary=abc`.
[[nodiscard]] std::optional<ContentType> parse_content_type(std::string_view value);

/// One part of a multipart body: its parsed header fields and its content.
struct MultipartPart {
  HeadersReader headers;
  std::string data;

  /// "name" parameter of the Content-Disposition field (form field name).
  [[nodiscard]] std::optional<std::string> name() const;
  /// "filename" parameter of the Content-Disposition field, if any.
  [[nodiscard]] std::optional<std::string> filename() const;
  /// Part Content-Type, if any.
  [[nodiscard]] std::optional<std::string_view> content_type() const;
};

/// Builds a part (with a parsed header reader) carrying a Content-Disposition
/// (form name / optional filename) and an optional Content-Type, for
/// build_multipart_body().
[[nodiscard]] MultipartPart make_multipart_part(std::string_view name, std::string_view filename = {},
                                                std::string_view content_type = {});

/// A parsed multipart body.
struct MultipartForm {
  std::vector<MultipartPart> parts;

  /// First part with the given form field name, if any.
  [[nodiscard]] const MultipartPart* find(std::string_view name) const;
};

/// Limits applied while parsing a multipart body.
struct MultipartOptions {
  /// Maximum number of parts in one body. Zero means no parts are accepted.
  std::uint64_t max_parts = 1024;
  /// Maximum number of header fields in each part. Zero means no headers are accepted.
  std::uint64_t max_headers_per_part = 128;
  /// Maximum cumulative size of all part header sections in bytes. Zero disables this byte limit.
  std::uint64_t max_header_bytes = 64 * 1024;
};

/// Parses a multipart body with the given boundary and default limits.
/// Fails with IoError{-EBADMSG} on malformed input, IoError{-EINVAL} on an
/// invalid boundary, and IoError{-EFBIG} when a configured limit is exceeded.
[[nodiscard]] dojio::Result<MultipartForm> parse_multipart(std::string_view body, std::string_view boundary);

/// Parses a multipart body with caller-provided limits.
[[nodiscard]] dojio::Result<MultipartForm> parse_multipart(std::string_view body, std::string_view boundary,
                                                           const MultipartOptions& options);

/// Extracts the boundary from a Content-Type header value and parses the body
/// with default limits. Fails with IoError{-EINVAL} when the boundary is missing.
[[nodiscard]] dojio::Result<MultipartForm> parse_multipart_body(std::string_view content_type, std::string_view body);

/// Extracts the boundary and parses the body with caller-provided limits.
[[nodiscard]] dojio::Result<MultipartForm> parse_multipart_body(std::string_view content_type, std::string_view body,
                                                                const MultipartOptions& options);

/// Serializes parts into a multipart/form-data body with the given boundary
/// (used by clients to build upload bodies). Part headers are generated from
/// name/filename/content_type.
[[nodiscard]] std::string build_multipart_body(std::string_view boundary, const std::vector<MultipartPart>& parts);

} // namespace kiwaii::http
