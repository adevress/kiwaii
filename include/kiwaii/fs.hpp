// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Confined filesystem helpers for serving a document root: request-target to
/// relative-path resolution and symlink-safe opening beneath an open root.
///
/// Both helpers reject every escape from the document root, including
/// percent-encoded traversal, backslash and NUL bytes, dot-prefixed components,
/// and symbolic links at any path component (not just the last one).

#include <optional>
#include <string>
#include <string_view>

#include <dojio/result.hpp>
#include <dojio/socket.hpp>

namespace kiwaii::fs {

/// Resolves a request target against the document root: percent-decodes each
/// segment, drops empty and "." segments, and rejects "..", encoded slashes,
/// backslashes, NUL bytes and dot-prefixed components. Returns the relative
/// path ("" for the root itself), or std::nullopt when the target is rejected.
[[nodiscard]] std::optional<std::string> safe_relative_path(std::string_view target);

/// Opens relative beneath the open directory root, refusing to follow a
/// symbolic link at any component: intermediate components are opened with
/// O_DIRECTORY | O_NOFOLLOW (relative to the previously opened directory) and
/// the final component with O_NOFOLLOW | O_NONBLOCK. relative must come from
/// safe_relative_path() (no "..", no leading or trailing '/'); "" and "."
/// open the root directory itself.
///
/// Returns the opened descriptor, or the underlying error (ELOOP for a symlink
/// component, ENOENT, ENOTDIR, ...). Must be called from an effio fiber.
[[nodiscard]] dojio::Result<dojio::FileDescriptor> open_beneath(dojio::FileDescriptor root, std::string_view relative);

} // namespace kiwaii::fs
