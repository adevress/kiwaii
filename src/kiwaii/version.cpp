#include <kiwaii/version.hpp>

#include <cstdint>
#include <tuple>

// The values come from the repository VERSION file, parsed by CMake and passed
// to the library as compile definitions (see the top-level CMakeLists.txt).
#ifndef KIWAII_VERSION_MAJOR
#error "KIWAII_VERSION_MAJOR is not defined; build through the kiwaii CMake project"
#endif
#ifndef KIWAII_VERSION_MINOR
#error "KIWAII_VERSION_MINOR is not defined; build through the kiwaii CMake project"
#endif
#ifndef KIWAII_VERSION_PATCH
#error "KIWAII_VERSION_PATCH is not defined; build through the kiwaii CMake project"
#endif

namespace kiwaii {

std::tuple<std::uint8_t, std::uint8_t, std::uint8_t> version() {
  return {static_cast<std::uint8_t>(KIWAII_VERSION_MAJOR),
          static_cast<std::uint8_t>(KIWAII_VERSION_MINOR),
          static_cast<std::uint8_t>(KIWAII_VERSION_PATCH)};
}

} // namespace kiwaii
