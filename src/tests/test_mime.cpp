// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <system_error>

#include <dojio/fd.hpp>

#include <kiwaii/http/mime.hpp>

namespace http = kiwaii::http;

TEST_CASE("mime_type: extension mapping") {
  CHECK(http::mime_type("index.html") == "text/html; charset=utf-8");
  CHECK(http::mime_type("style.CSS") == "text/css; charset=utf-8");
  CHECK(http::mime_type("app.js") == "text/javascript; charset=utf-8");
  CHECK(http::mime_type("data.json") == "application/json");
  CHECK(http::mime_type("image.png") == "image/png");
  CHECK(http::mime_type("photo.JPEG") == "image/jpeg");
  CHECK(http::mime_type("archive.tar.gz") == "application/gzip");
  CHECK(http::mime_type("/a/b/file.txt") == "text/plain; charset=utf-8");
  CHECK(http::mime_type("font.woff2") == "font/woff2");
}

TEST_CASE("mime_type: unknown or missing extension") {
  CHECK(http::mime_type("README") == "application/octet-stream");
  CHECK(http::mime_type(".bashrc") == "application/octet-stream");
  CHECK(http::mime_type("trailing.") == "application/octet-stream");
  CHECK(http::mime_type("weird.unknownext") == "application/octet-stream");
  CHECK(http::mime_type("/a.b/file") == "application/octet-stream");
  // a hidden file is extension-less whatever its directory
  CHECK(http::mime_type("/a/.html") == "application/octet-stream");
  CHECK(http::mime_type("dir/.svg") == "application/octet-stream");
  CHECK(http::mime_type("") == "application/octet-stream");
}

TEST_CASE("mime_type: from a file descriptor") {
  const std::filesystem::path path =
      std::filesystem::temp_directory_path() / ("kiwaii_mime_" + std::to_string(::getpid()) + ".html");
  const std::int32_t created =
      static_cast<std::int32_t>(::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, static_cast<mode_t>(0644)));
  REQUIRE(created >= 0);
  ::close(created); // C API boundary

  const std::int32_t fd = static_cast<std::int32_t>(::open(path.c_str(), O_RDONLY)); // C API boundary
  REQUIRE(fd >= 0);
  CHECK(http::mime_type(dojio::FileDescriptor{fd}) == "text/html; charset=utf-8");
  ::close(fd); // C API boundary

  std::error_code error;
  std::filesystem::remove(path, error);
}

TEST_CASE("mime_type: directory descriptor") {
  const std::int32_t fd = static_cast<std::int32_t>(::open("/tmp", O_RDONLY | O_DIRECTORY)); // C API boundary
  REQUIRE(fd >= 0);
  CHECK(http::mime_type(dojio::FileDescriptor{fd}) == "inode/directory");
  ::close(fd); // C API boundary
}

TEST_CASE("mime_type: invalid descriptor") {
  CHECK(http::mime_type(dojio::FileDescriptor{}) == "application/octet-stream");
}
