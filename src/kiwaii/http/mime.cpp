// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/http/mime.hpp>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

#include <fmt/format.h>
#include <kiwaii/http/headers.hpp>

#include <sys/stat.h>
#include <unistd.h>

namespace kiwaii::http {

namespace {

struct ExtensionMime {
  std::string_view extension;
  std::string_view mime;
};

constexpr std::array<ExtensionMime, 34> k_mime_table = {{
    // text
    {"html", "text/html; charset=utf-8"},
    {"htm", "text/html; charset=utf-8"},
    {"css", "text/css; charset=utf-8"},
    {"js", "text/javascript; charset=utf-8"},
    {"mjs", "text/javascript; charset=utf-8"},
    {"txt", "text/plain; charset=utf-8"},
    {"log", "text/plain; charset=utf-8"},
    {"md", "text/markdown; charset=utf-8"},
    {"markdown", "text/markdown; charset=utf-8"},
    {"csv", "text/csv; charset=utf-8"},
    {"xml", "application/xml"},
    // structured data and documents
    {"json", "application/json"},
    {"pdf", "application/pdf"},
    {"wasm", "application/wasm"},
    {"zip", "application/zip"},
    {"gz", "application/gzip"},
    {"tar", "application/x-tar"},
    // images
    {"png", "image/png"},
    {"jpg", "image/jpeg"},
    {"jpeg", "image/jpeg"},
    {"gif", "image/gif"},
    {"svg", "image/svg+xml"},
    {"webp", "image/webp"},
    {"bmp", "image/bmp"},
    {"ico", "image/vnd.microsoft.icon"},
    // audio / video
    {"mp3", "audio/mpeg"},
    {"ogg", "audio/ogg"},
    {"wav", "audio/wav"},
    {"mp4", "video/mp4"},
    {"webm", "video/webm"},
    // fonts
    {"woff", "font/woff"},
    {"woff2", "font/woff2"},
    {"ttf", "font/ttf"},
    {"otf", "font/otf"},
}};

/// Media type of an extension (without the leading dot), matched case-insensitively.
[[nodiscard]] std::string_view mime_type_for_extension(std::string_view extension) {
  for (const auto& entry : k_mime_table) {
    if (header_name_equals(extension, entry.extension)) {
      return entry.mime;
    }
  }
  return "application/octet-stream";
}

/// The extension of a name (the text after the last dot of its basename), or an
/// empty view when the name has none. A leading dot (a hidden file) is not an
/// extension, and a dot in a parent directory does not count.
[[nodiscard]] std::string_view extension_of(std::string_view name) {
  const std::uint64_t separator = static_cast<std::uint64_t>(name.rfind('/'));
  std::string_view basename = name;
  if (separator != static_cast<std::uint64_t>(std::string_view::npos)) {
    basename = name.substr(static_cast<std::uint64_t>(separator + 1));
  }
  const std::uint64_t dot = static_cast<std::uint64_t>(basename.rfind('.'));
  if (dot == static_cast<std::uint64_t>(std::string_view::npos) || dot == 0) {
    return {};
  }
  return basename.substr(static_cast<std::uint64_t>(dot + 1));
}

} // namespace

std::string_view mime_type(std::string_view name) {
  const std::string_view extension = extension_of(name);
  if (extension.empty()) {
    return "application/octet-stream";
  }
  return mime_type_for_extension(extension);
}

std::string_view mime_type(dojio::FileDescriptor fd) {
  if (!fd) {
    return "application/octet-stream";
  }
  struct stat info{};
  if (::fstat(fd.value(), &info) == 0 && S_ISDIR(info.st_mode)) { // C API boundary
    return "inode/directory";
  }
  // resolve the descriptor's path through the procfs symbolic link
  const std::string link = fmt::format("/proc/self/fd/{}", fd.value());
  std::array<char, 4096> buffer{};
  const ssize_t length = ::readlink(link.c_str(), buffer.data(), buffer.size()); // C API boundary
  if (length <= 0 || static_cast<std::uint64_t>(length) >= static_cast<std::uint64_t>(buffer.size())) {
    return "application/octet-stream"; // unreadable, or truncated (a path longer than the buffer)
  }
  std::string_view resolved{buffer.data(), static_cast<std::uint64_t>(length)};
  // an unlinked-but-open file resolves as "<path> (deleted)": drop the suffix
  constexpr std::string_view deleted_suffix = " (deleted)";
  if (resolved.size() > deleted_suffix.size() && resolved.ends_with(deleted_suffix)) {
    resolved.remove_suffix(deleted_suffix.size());
  }
  return mime_type(resolved);
}

} // namespace kiwaii::http
