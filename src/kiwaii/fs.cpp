// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/fs.hpp>

#include <fcntl.h>

#include <cerrno>
#include <cstdint>

#include <dojio/dojio.hpp>

#include <kiwaii/http/escape.hpp>

namespace kiwaii::fs {

namespace {

constexpr std::int32_t k_directory_flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
constexpr std::int32_t k_entry_flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;

} // namespace

std::optional<std::string> safe_relative_path(std::string_view target) {
  std::string relative;
  std::uint64_t i = 0;
  const std::uint64_t size = static_cast<std::uint64_t>(target.size());
  while (i < size) {
    while (i < size && target[static_cast<std::size_t>(i)] == '/') {
      i += 1;
    }
    const std::uint64_t start = i;
    while (i < size && target[static_cast<std::size_t>(i)] != '/') {
      i += 1;
    }
    const std::string_view raw = target.substr(static_cast<std::size_t>(start), static_cast<std::size_t>(i - start));
    if (raw.empty()) {
      continue;
    }
    const std::optional<std::pmr::string> segment = http::percent_decode(raw);
    if (!segment.has_value()) {
      return std::nullopt;
    }
    if (*segment == ".") {
      continue;
    }
    if (segment->find('/') != std::pmr::string::npos || segment->find('\0') != std::pmr::string::npos ||
        segment->find('\\') != std::pmr::string::npos || segment->front() == '.') {
      return std::nullopt;
    }
    if (!relative.empty()) {
      relative += '/';
    }
    relative.append(segment->data(), segment->size());
  }
  return relative;
}

dojio::Result<dojio::FileDescriptor> open_beneath(dojio::FileDescriptor root, std::string_view relative) {
  if (relative.empty() || relative == ".") {
    auto opened = dojio::effio::open_at(root, ".", k_directory_flags);
    if (!opened.has_value()) {
      return tl::unexpected(opened.error());
    }
    return opened->fd;
  }
  dojio::FileDescriptor current = root;
  bool owns_current = false;
  std::uint64_t pos = 0;
  const std::uint64_t size = static_cast<std::uint64_t>(relative.size());
  while (pos < size) {
    const auto slash = relative.find('/', static_cast<std::size_t>(pos));
    const std::uint64_t end = slash == std::string_view::npos ? size : static_cast<std::uint64_t>(slash);
    const std::string_view segment =
        relative.substr(static_cast<std::size_t>(pos), static_cast<std::size_t>(end - pos));
    const std::uint64_t next = end + 1;
    const bool last =
        next >= size || relative.find_first_not_of('/', static_cast<std::size_t>(next)) == std::string_view::npos;
    if (segment == ".." || segment.find('\\') != std::string_view::npos ||
        segment.find('\0') != std::string_view::npos) {
      if (owns_current) {
        static_cast<void>(dojio::effio::close(current));
      }
      return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
    }
    if (!segment.empty()) {
      if (last) {
        auto opened = dojio::effio::open_at(current, segment, k_entry_flags);
        if (owns_current) {
          static_cast<void>(dojio::effio::close(current));
        }
        if (!opened.has_value()) {
          return tl::unexpected(opened.error());
        }
        return opened->fd;
      }
      // every intermediate component must be a real directory: O_NOFOLLOW
      // rejects a symbolic link with ELOOP and O_DIRECTORY a non-directory
      auto opened = dojio::effio::open_at(current, segment, k_directory_flags);
      if (owns_current) {
        static_cast<void>(dojio::effio::close(current));
      }
      if (!opened.has_value()) {
        return tl::unexpected(opened.error());
      }
      current = opened->fd;
      owns_current = true;
    }
    pos = next;
  }
  if (owns_current) {
    static_cast<void>(dojio::effio::close(current));
  }
  return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOENT}});
}

} // namespace kiwaii::fs
