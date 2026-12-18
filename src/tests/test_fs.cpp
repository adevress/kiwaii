// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <filesystem>
#include <fstream>
#include <string>
#include <variant>

#include <dojio/dojio.hpp>

#include <kiwaii/fs.hpp>

namespace fs = kiwaii::fs;

TEST_CASE("fs: safe_relative_path decodes segments and rejects traversal") {
  const auto root = fs::safe_relative_path("/");
  REQUIRE(root.has_value());
  CHECK(root->empty());
  const auto nested = fs::safe_relative_path("/a/b.txt");
  REQUIRE(nested.has_value());
  CHECK(*nested == "a/b.txt");
  const auto decoded = fs::safe_relative_path("/a/%20b");
  REQUIRE(decoded.has_value());
  CHECK(*decoded == "a/ b");
  const auto dot = fs::safe_relative_path("/a/./b");
  REQUIRE(dot.has_value());
  CHECK(*dot == "a/b");

  CHECK_FALSE(fs::safe_relative_path("/../etc/passwd").has_value());
  CHECK_FALSE(fs::safe_relative_path("/a/%2e%2e/b").has_value());
  CHECK_FALSE(fs::safe_relative_path("/a%2fb").has_value());
  CHECK_FALSE(fs::safe_relative_path("/.hidden").has_value());
  CHECK_FALSE(fs::safe_relative_path("/a%00b").has_value());
  CHECK_FALSE(fs::safe_relative_path("/a%zz").has_value());
}

TEST_CASE("fs: open_beneath refuses symbolic links at any path component") {
  namespace stdfs = std::filesystem;
  const stdfs::path base = stdfs::temp_directory_path() / ("kiwaii_fs_" + std::to_string(::getpid()));
  stdfs::remove_all(base);
  stdfs::create_directories(base / "dir");
  stdfs::create_directories(base / "outside");
  {
    std::ofstream{base / "dir" / "file.txt"} << "hello";
  }
  {
    std::ofstream{base / "outside" / "secret.txt"} << "secret";
  }
  ::symlink((base / "outside").c_str(), (base / "dir" / "link").c_str());                    // intermediate symlink
  ::symlink((base / "outside" / "secret.txt").c_str(), (base / "dir" / "filelink").c_str()); // final symlink

  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 64}}, [&]() {
    auto root_opened = dojio::effio::open(base.string(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    REQUIRE(root_opened.has_value());
    const dojio::FileDescriptor root = root_opened->fd;

    auto file = fs::open_beneath(root, "dir/file.txt");
    REQUIRE(file.has_value());
    CHECK(static_cast<bool>(*file));
    auto info = dojio::effio::fstat(*file);
    REQUIRE(info.has_value());
    CHECK(S_ISREG(info->st_mode));
    static_cast<void>(dojio::effio::close(*file));

    auto directory = fs::open_beneath(root, "dir");
    REQUIRE(directory.has_value());
    info = dojio::effio::fstat(*directory);
    REQUIRE(info.has_value());
    CHECK(S_ISDIR(info->st_mode));
    static_cast<void>(dojio::effio::close(*directory));

    auto root_again = fs::open_beneath(root, "");
    REQUIRE(root_again.has_value());
    static_cast<void>(dojio::effio::close(*root_again));

    auto through_link = fs::open_beneath(root, "dir/link/secret.txt");
    REQUIRE_FALSE(through_link.has_value());
    REQUIRE(std::holds_alternative<dojio::IoError>(through_link.error()));
    // O_DIRECTORY | O_NOFOLLOW on a symlink reports ENOTDIR on Linux
    CHECK(std::get<dojio::IoError>(through_link.error()).value == -ENOTDIR);

    auto final_link = fs::open_beneath(root, "dir/filelink");
    REQUIRE_FALSE(final_link.has_value());
    REQUIRE(std::holds_alternative<dojio::IoError>(final_link.error()));
    CHECK(std::get<dojio::IoError>(final_link.error()).value == -ELOOP);

    auto missing = fs::open_beneath(root, "dir/missing.txt");
    REQUIRE_FALSE(missing.has_value());
    REQUIRE(std::holds_alternative<dojio::IoError>(missing.error()));
    CHECK(std::get<dojio::IoError>(missing.error()).value == -ENOENT);

    auto traversal = fs::open_beneath(root, "..");
    REQUIRE_FALSE(traversal.has_value());
    REQUIRE(std::holds_alternative<dojio::IoError>(traversal.error()));
    CHECK(std::get<dojio::IoError>(traversal.error()).value == -EINVAL);

    auto nested_traversal = fs::open_beneath(root, "dir/../outside/secret.txt");
    REQUIRE_FALSE(nested_traversal.has_value());
    REQUIRE(std::holds_alternative<dojio::IoError>(nested_traversal.error()));
    CHECK(std::get<dojio::IoError>(nested_traversal.error()).value == -EINVAL);

    static_cast<void>(dojio::effio::close(root));
  });
  REQUIRE(run.has_value());
  stdfs::remove_all(base);
}
