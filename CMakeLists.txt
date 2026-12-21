cmake_minimum_required(VERSION 3.22)

# the project version is read from the VERSION file so the CMake build, the
# generated pkg-config file and the nix derivation share a single source of
# truth. project() requires a numeric x.y.z version, anything else is an error.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" KIWAII_VERSION LIMIT_COUNT 1)
string(STRIP "${KIWAII_VERSION}" KIWAII_VERSION)
if(NOT KIWAII_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
message(FATAL_ERROR
    "VERSION must contain a single numeric version (x.y.z), got '${KIWAII_VERSION}'")
endif()

project(kiwaii VERSION ${KIWAII_VERSION} LANGUAGES CXX)

include(CTest)
include(FetchContent)
include(GNUInstallDirs)

option(KIWAII_SANITIZER_ADDRESS "Enable AddressSanitizer for testing and debug" OFF)
option(KIWAII_SANITIZER_MEMORY "Enable MemorySanitizer for testing and debug (clang + instrumented libc++)" OFF)
option(KIWAII_SANITIZER_UNDEFINED "Enable UndefinedBehaviorSanitizer for testing and debug" OFF)
option(KIWAII_LTO_OPT "Enable LTO optimization" ON)
option(KIWAII_ENABLE_JSON_RPC "Enable JSON-RPC 2.0 client and server support (requires nlohmann_json)" OFF)

# the Address and Memory sanitizers install incompatible runtimes and cannot be
# linked into the same binary
if(KIWAII_SANITIZER_ADDRESS AND KIWAII_SANITIZER_MEMORY)
message(FATAL_ERROR
    "KIWAII_SANITIZER_ADDRESS and KIWAII_SANITIZER_MEMORY cannot be enabled together: "
    "the AddressSanitizer and MemorySanitizer runtimes are mutually exclusive")
endif()

# MemorySanitizer only exists in clang
if(KIWAII_SANITIZER_MEMORY AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
message(FATAL_ERROR "KIWAII_SANITIZER_MEMORY requires clang")
endif()

set(KIWAII_ANY_SANITIZER OFF)
if(KIWAII_SANITIZER_ADDRESS OR KIWAII_SANITIZER_MEMORY OR KIWAII_SANITIZER_UNDEFINED)
set(KIWAII_ANY_SANITIZER ON)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS TRUE)

if(NOT CMAKE_BUILD_TYPE)
set(CMAKE_BUILD_TYPE "RelWithDebInfo")
endif()

list(APPEND KIWAII_COMMON_FLAGS
    "-Wall"
    "-Wextra"
    "-Wno-missing-field-initializers"
    "-Werror=conversion"
    "-Wformat-security"
    "-Wshadow"
    "-fno-omit-frame-pointer"
    "-fwrapv"
)

# Link-time optimization is disabled while a sanitizer is enabled: the two work
# together on recent toolchains, but mixing them makes the sanitizer reports much
# harder to read and is not worth the risk on a debug/testing build.
if(KIWAII_LTO_OPT AND KIWAII_ANY_SANITIZER)
message(STATUS "LTO disabled because a sanitizer is enabled")
elseif(KIWAII_LTO_OPT)
list(APPEND KIWAII_COMMON_FLAGS
    "-flto"
)
endif()

# every sanitizer build aborts on the first error instead of recovering, so the
# test suite fails as soon as something is detected
if(KIWAII_ANY_SANITIZER)
list(APPEND KIWAII_COMMON_FLAGS
    "-fno-sanitize-recover=all"
)
endif()

# AddressSanitizer catches address and memory errors (out-of-bounds accesses,
# use-after-free, double-free, ...) and, on Linux, comes with the LeakSanitizer
# enabled by default so leaks are reported at exit as well. use-after-scope turns
# on the stack lifetime tracking that is off by default for performance reasons.
if(KIWAII_SANITIZER_ADDRESS)
list(APPEND KIWAII_COMMON_FLAGS
    "-fsanitize=address"
    "-fsanitize-address-use-after-scope"
)
list(APPEND KIWAII_COMMON_LINK_FLAGS
    "-fsanitize=address"
)
endif()

# MemorySanitizer catches reads of uninitialized memory. It is clang-only and
# requires every translation unit, including the C++ standard library, to be
# instrumented; track-origins keeps the allocation site that produced the
# uninitialized value in the report.
if(KIWAII_SANITIZER_MEMORY)
list(APPEND KIWAII_COMMON_FLAGS
    "-fsanitize=memory"
    "-fsanitize-memory-track-origins=2"
)
list(APPEND KIWAII_COMMON_LINK_FLAGS
    "-fsanitize=memory"
)
endif()

# UndefinedBehaviorSanitizer catches undefined behavior. It is configured to
# abort on the first offence so the test suite fails instead of silently
# continuing past the offending operation.
if(KIWAII_SANITIZER_UNDEFINED)
list(APPEND KIWAII_COMMON_FLAGS
    "-fsanitize=undefined"
)
list(APPEND KIWAII_COMMON_LINK_FLAGS
    "-fsanitize=undefined"
)
endif()

find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)

# zlib backs the content codings and OpenSSL the HTTPS client. Both are
# external dependencies, so per the packaging guidelines they are resolved
# through their pkg-config files (zlib.pc, libssl.pc, libcrypto.pc).
pkg_check_modules(ZLIB REQUIRED IMPORTED_TARGET zlib)
pkg_check_modules(OPENSSL REQUIRED IMPORTED_TARGET libssl libcrypto)
set(KIWAII_ZLIB_TARGET PkgConfig::ZLIB)
set(KIWAII_OPENSSL_TARGET PkgConfig::OPENSSL)

##
## External dependencies: dojio, libfmt and tl::expected
##
## dojio (the effio/io_uring runtime, main branch) and libfmt are resolved through pkg-config;
## tl::expected is resolved through its CMake package because its header is part
## of the kiwaii public headers. kiwaii bundles none of them.
##

# dojio: the asynchronous effio/io_uring runtime kiwaii is built on
pkg_check_modules(DOJIO REQUIRED IMPORTED_TARGET dojio)
set(KIWAII_DOJIO_TARGET PkgConfig::DOJIO)

# fmt: used by the library implementation only
pkg_check_modules(FMT REQUIRED IMPORTED_TARGET fmt)
set(KIWAII_FMT_TARGET PkgConfig::FMT)

# tl::expected: used by the public headers
find_package(tl-expected REQUIRED)
set(KIWAII_TL_EXPECTED_TARGET tl::expected)

# nlohmann_json: optional private dependency used only when JSON-RPC 2.0 is
# enabled. It is header-only and included by the implementation only (no
# nlohmann type appears in the public headers), so it is resolved through its
# pkg-config file for the build but adds nothing to link against.
set(KIWAII_PC_PRIVATE_REQUIRES "fmt zlib libssl libcrypto")
set(KIWAII_NLOHMANN_JSON_TARGET "")
if(KIWAII_ENABLE_JSON_RPC)
pkg_check_modules(NLOHMANN_JSON REQUIRED IMPORTED_TARGET nlohmann_json)
set(KIWAII_NLOHMANN_JSON_TARGET PkgConfig::NLOHMANN_JSON)
endif()

##
## Build/test-only tools: doctest (unit tests), nanobench (benchmarks) and
## cxxopts (the kwi CLI). They are not installed with kiwaii, so they are pulled
## with FetchContent. A sibling ../dojio checkout's already fetched sources are
## reused when present, which also lets the build run offline.
##

set(_kiwaii_dojio_deps "${PROJECT_SOURCE_DIR}/../dojio/build-agent/_deps")
if(EXISTS "${_kiwaii_dojio_deps}/doctest-src/CMakeLists.txt")
set(FETCHCONTENT_SOURCE_DIR_DOCTEST "${_kiwaii_dojio_deps}/doctest-src" CACHE PATH "doctest sources" FORCE)
set(FETCHCONTENT_SOURCE_DIR_NANOBENCH "${_kiwaii_dojio_deps}/nanobench-src" CACHE PATH "nanobench sources" FORCE)
endif()

set(DOCTEST_NO_INSTALL ON CACHE BOOL "do not install doctest with kiwaii" FORCE)
FetchContent_Declare(doctest
    GIT_REPOSITORY https://github.com/onqtam/doctest.git
    GIT_TAG master
)

FetchContent_Declare(nanobench
    GIT_REPOSITORY https://github.com/martinus/nanobench.git
    GIT_TAG v4.3.11
    GIT_SHALLOW TRUE
)

set(KIWAII_CXXOPTS_REPOSITORY "https://github.com/jarro2783/cxxopts.git" CACHE STRING "cxxopts git repository")
set(KIWAII_CXXOPTS_TAG "v3.2.1" CACHE STRING "cxxopts git tag")

set(CXXOPTS_BUILD_EXAMPLES OFF CACHE BOOL "do not build cxxopts examples" FORCE)
set(CXXOPTS_BUILD_TESTS OFF CACHE BOOL "do not build cxxopts tests" FORCE)
set(CXXOPTS_ENABLE_INSTALL OFF CACHE BOOL "do not install cxxopts" FORCE)

FetchContent_Declare(cxxopts
    GIT_REPOSITORY "${KIWAII_CXXOPTS_REPOSITORY}"
    GIT_TAG "${KIWAII_CXXOPTS_TAG}"
    GIT_SHALLOW TRUE
)

FetchContent_MakeAvailable(doctest nanobench cxxopts)

add_subdirectory(src)
add_subdirectory(demo)

##
## install: public headers, library and pkg-config
##
## kiwaii ships pkg-config metadata only (like dojio). The .pc separates the
## public dependency (dojio, pulled in by the public headers) from the private
## ones (fmt, zlib and OpenSSL): `pkg-config --static --libs kiwaii` adds the
## libraries the static libkiwaii.a needs, while plain `pkg-config --libs`
## would be enough for a shared build. tl::expected is resolved through its
## CMake package and has no pkg-config file of its own.
##

install(TARGETS kiwaii
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
install(DIRECTORY ${PROJECT_SOURCE_DIR}/include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

configure_file(kiwaii.pc.in ${CMAKE_CURRENT_BINARY_DIR}/kiwaii.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/kiwaii.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
