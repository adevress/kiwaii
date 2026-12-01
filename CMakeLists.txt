cmake_minimum_required(VERSION 3.22)
project(kiwaii VERSION 0.1.0 LANGUAGES CXX)

include(CTest)
include(FetchContent)

option(KIWAII_SANITIZER "Enable the sanitizer for testing and debug" OFF)
option(KIWAII_LTO_OPT "Enable LTO optimization" ON)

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

if(KIWAII_LTO_OPT)
list(APPEND KIWAII_COMMON_FLAGS
    "-flto"
)
endif()

if(KIWAII_SANITIZER)
list(APPEND KIWAII_COMMON_FLAGS
    "-fsanitize=address"
    "-fsanitize=undefined"
)
list(APPEND KIWAII_COMMON_LINK_FLAGS
    "-fsanitize=address"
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
## dojio is pulled with FetchContent. When a sibling ../dojio checkout exists it
## is reused as the FetchContent source directory (the standard
## FETCHCONTENT_SOURCE_DIR_<NAME> override), which also lets the build run
## offline. Otherwise the pinned upstream repository is cloned.
##

set(KIWAII_DOJIO_REPOSITORY "https://github.com/radiostreams/dojio.git" CACHE STRING "dojio git repository")
# pinned to the latest dojio main (override with -DKIWAII_DOJIO_TAG=main for a rolling build)
set(KIWAII_DOJIO_TAG "339796f9721071d574b18157f9720f4339b69639" CACHE STRING "dojio git tag / commit")

if(EXISTS "${PROJECT_SOURCE_DIR}/../dojio/CMakeLists.txt")
set(FETCHCONTENT_SOURCE_DIR_DOJIO "${PROJECT_SOURCE_DIR}/../dojio" CACHE PATH "dojio source tree" FORCE)
endif()

FetchContent_Declare(dojio
    GIT_REPOSITORY "${KIWAII_DOJIO_REPOSITORY}"
    GIT_TAG "${KIWAII_DOJIO_TAG}"
)

# reuse dojio's already-fetched dependencies when they are present, so a build
# next to a configured ../dojio checkout also configures offline
set(_kiwaii_dojio_deps "${PROJECT_SOURCE_DIR}/../dojio/build-agent/_deps")
if(EXISTS "${_kiwaii_dojio_deps}/fmt-src/CMakeLists.txt")
set(FETCHCONTENT_SOURCE_DIR_FMT "${_kiwaii_dojio_deps}/fmt-src" CACHE PATH "fmt sources" FORCE)
set(FETCHCONTENT_SOURCE_DIR_DOCTEST "${_kiwaii_dojio_deps}/doctest-src" CACHE PATH "doctest sources" FORCE)
set(FETCHCONTENT_SOURCE_DIR_NANOBENCH "${_kiwaii_dojio_deps}/nanobench-src" CACHE PATH "nanobench sources" FORCE)
set(FETCHCONTENT_SOURCE_DIR_TL_EXPECTED "${_kiwaii_dojio_deps}/tl_expected-src" CACHE PATH "tl::expected sources" FORCE)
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

FetchContent_MakeAvailable(dojio cxxopts)

add_subdirectory(src)
add_subdirectory(demo)
