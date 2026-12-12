#pragma once

/// Library version introspection.
///
/// The version is read from the repository VERSION file at configure time and
/// baked into the library, so the values returned here always match the one
/// CMake reports to project(), package.nix and the installed kiwaii.pc.

#include <cstdint>
#include <tuple>

namespace kiwaii {

/// Version of the library as a (major, minor, patch) tuple.
[[nodiscard]] std::tuple<std::uint8_t, std::uint8_t, std::uint8_t> version();

} // namespace kiwaii
