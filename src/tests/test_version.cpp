#include <doctest/doctest.h>

#include <kiwaii/version.hpp>

#include <cstdint>

TEST_CASE("version reflects the VERSION file") {
  const auto [major, minor, patch] = kiwaii::version();
  CHECK(major == 0);
  CHECK(minor == 1);
  CHECK(patch == 0);
}
