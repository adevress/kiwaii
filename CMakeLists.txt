cmake_minimum_required(VERSION 3.22)
project(kiwaii VERSION 0.1.0 LANGUAGES CXX)

include(CTest)
include(FetchContent)
include(GNUInstallDirs)

option(KIWAII_SANITIZER_ADDRESS "Enable AddressSanitizer for testing and debug" OFF)
option(KIWAII_SANITIZER_MEMORY "Enable MemorySanitizer for testing and debug (clang + instrumented libc++)" OFF)
option(KIWAII_SANITIZER_UNDEFINED "Enable UndefinedBehaviorSanitizer for testing and debug" OFF)
option(KIWAII_LTO_OPT "Enable LTO optimization" ON)
option(KIWAII_EXTERNAL_DOJII "Resolve dojio through pkg-config instead of FetchContent" OFF)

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
find_package(ZLIB REQUIRED)

# OpenSSL backs the HTTPS client. On a Nix system without a dev shell the
# headers and libraries only live in the store: when the regular lookup fails,
# locate a matching -dev output (headers) and runtime output (libraries).
find_package(OpenSSL QUIET)
if(NOT OpenSSL_FOUND)
file(GLOB _kiwaii_openssl_dev "/nix/store/*-openssl-*-dev")
list(SORT _kiwaii_openssl_dev)
foreach(_dev IN LISTS _kiwaii_openssl_dev)
if(NOT EXISTS "${_dev}/include/openssl/ssl.h" OR NOT EXISTS "${_dev}/lib/pkgconfig/openssl.pc")
continue()
endif()
# the .pc file points at the runtime output built for this host architecture
file(READ "${_dev}/lib/pkgconfig/openssl.pc" _kiwaii_openssl_pc)
string(REGEX MATCH "prefix=([^\n]+)" _kiwaii_openssl_prefix_match "${_kiwaii_openssl_pc}")
set(_kiwaii_openssl_prefix "${CMAKE_MATCH_1}")
if(NOT EXISTS "${_kiwaii_openssl_prefix}/lib/libssl.so" OR NOT EXISTS "${_kiwaii_openssl_prefix}/lib/libcrypto.so")
continue()
endif()
set(OPENSSL_ROOT_DIR "${_kiwaii_openssl_prefix}" CACHE PATH "OpenSSL runtime output" FORCE)
set(OPENSSL_INCLUDE_DIR "${_dev}/include" CACHE PATH "OpenSSL include directory" FORCE)
set(OPENSSL_SSL_LIBRARY "${_kiwaii_openssl_prefix}/lib/libssl.so" CACHE FILEPATH "OpenSSL SSL library" FORCE)
set(OPENSSL_CRYPTO_LIBRARY "${_kiwaii_openssl_prefix}/lib/libcrypto.so" CACHE FILEPATH "OpenSSL crypto library" FORCE)
break()
endforeach()
find_package(OpenSSL REQUIRED)
endif()

##
## dojio dependency: the asynchronous io_uring runtime kiwaii is built on.
##
## By default dojio is pulled with FetchContent. When a sibling ../dojio checkout
## exists it is reused as the FetchContent source directory (the standard
## FETCHCONTENT_SOURCE_DIR_<NAME> override), which also lets the build run
## offline. Otherwise the pinned upstream repository is cloned.
##
## With -DKIWAII_EXTERNAL_DOJII=ON dojio is resolved through pkg-config
## (dojio.pc) instead, so an already installed dojio is used and nothing is
## fetched or built for it. fmt, doctest and nanobench keep using FetchContent:
## dojio does not export them (it embeds fmt header-only), yet kiwaii and its
## tests/benchmarks need their targets.
##

if(KIWAII_EXTERNAL_DOJII)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(DOJIO REQUIRED IMPORTED_TARGET dojio)
    set(KIWAII_DOJIO_TARGET PkgConfig::DOJIO)
else()
    set(KIWAII_DOJIO_REPOSITORY "https://github.com/radiostreams/dojio.git" CACHE STRING "dojio git repository")
    # pinned to the latest dojio main (override with -DKIWAII_DOJIO_TAG=main for a rolling build)
    set(KIWAII_DOJIO_TAG "af71d1b31d5ac776011ac86de5a2de25b9ee0a5b" CACHE STRING "dojio git tag / commit")

    if(EXISTS "${PROJECT_SOURCE_DIR}/../dojio/CMakeLists.txt")
    set(FETCHCONTENT_SOURCE_DIR_DOJIO "${PROJECT_SOURCE_DIR}/../dojio" CACHE PATH "dojio source tree" FORCE)
    endif()

    FetchContent_Declare(dojio
        GIT_REPOSITORY "${KIWAII_DOJIO_REPOSITORY}"
        GIT_TAG "${KIWAII_DOJIO_TAG}"
    )

    set(KIWAII_DOJIO_TARGET dojio)
endif()

# reuse dojio's already-fetched dependency sources when they are present, so a
# build next to a configured ../dojio checkout also configures offline
set(_kiwaii_dojio_deps "${PROJECT_SOURCE_DIR}/../dojio/build-agent/_deps")
if(EXISTS "${_kiwaii_dojio_deps}/fmt-src/CMakeLists.txt")
set(FETCHCONTENT_SOURCE_DIR_FMT "${_kiwaii_dojio_deps}/fmt-src" CACHE PATH "fmt sources" FORCE)
set(FETCHCONTENT_SOURCE_DIR_DOCTEST "${_kiwaii_dojio_deps}/doctest-src" CACHE PATH "doctest sources" FORCE)
set(FETCHCONTENT_SOURCE_DIR_NANOBENCH "${_kiwaii_dojio_deps}/nanobench-src" CACHE PATH "nanobench sources" FORCE)
set(FETCHCONTENT_SOURCE_DIR_TL_EXPECTED "${_kiwaii_dojio_deps}/tl_expected-src" CACHE PATH "tl::expected sources" FORCE)
endif()

# fmt, doctest and nanobench are header-only build/test tools. dojio fetches
# them when it is built; with an external dojio kiwaii fetches them itself
# (same versions as ../dojio/external/CMakeLists.txt).
if(KIWAII_EXTERNAL_DOJII)
    set(FMT_INSTALL OFF CACHE BOOL "do not install fmt with kiwaii" FORCE)
    set(FMT_TEST OFF CACHE BOOL "disable fmt tests" FORCE)
    FetchContent_Declare(fmt
        GIT_REPOSITORY https://github.com/fmtlib/fmt.git
        GIT_TAG 12.1.0
    )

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
endif()

##
## cxxopts: command line option parsing for the kwi CLI.
##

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

if(KIWAII_EXTERNAL_DOJII)
    FetchContent_MakeAvailable(fmt doctest nanobench cxxopts)
    # dojio embeds fmt header-only; keep kiwaii's own fmt use header-only too so
    # the installed library stays self-contained and needs no libfmt at link time
    target_compile_definitions(fmt INTERFACE FMT_HEADER_ONLY)
else()
    FetchContent_MakeAvailable(dojio cxxopts)
endif()

add_subdirectory(src)
add_subdirectory(demo)

##
## install: public headers, library and pkg-config
##
## kiwaii ships pkg-config metadata only (like dojio). The .pc separates the
## public dependency (dojio, pulled in by the public headers) from the private
## ones (zlib and OpenSSL): `pkg-config --static --libs kiwaii` adds the
## libraries the static libkiwaii.a needs, while plain `pkg-config --libs`
## would be enough for a shared build.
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
