// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// MIME (media type) resolution for the files an HTTP server sends.
///
/// mime_type() maps a file to the media type a Content-Type header should carry:
/// the name overload derives it from the file extension, the descriptor overload
/// resolves the name of an already-open file through /proc/self/fd and reports a
/// directory as "inode/directory".

#include <string_view>

#include <dojio/fd.hpp>

namespace kiwaii::http {

/// Media type of a file name or path, derived from its extension
/// (case-insensitive). A name without an extension, or with an unknown one,
/// maps to "application/octet-stream".
[[nodiscard]] std::string_view mime_type(std::string_view name);

/// Media type of an already-open file, derived from its descriptor (Linux /
/// procfs only): the descriptor's path is resolved through /proc/self/fd and its
/// extension mapped like mime_type(std::string_view). A descriptor that refers
/// to a directory maps to "inode/directory"; when the path cannot be resolved
/// the media type falls back to "application/octet-stream".
///
/// The result reflects the descriptor's path at call time, so it is racy against
/// a concurrent rename or fd reuse: when the name is already known, prefer the
/// mime_type(std::string_view) overload with the path captured at open time.
[[nodiscard]] std::string_view mime_type(dojio::FileDescriptor fd);

} // namespace kiwaii::http
