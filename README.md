<p align="center">
  Kiwaii - Asynchronous HTTP/1.1 server and client built on the dojio io_uring runtime
</p>

[![gcc](https://img.shields.io/github/check-runs/adevress/kiwaii/master?nameFilter=gcc%20build%20%2B%20tests%20%2B%20benches&label=gcc)](https://github.com/adevress/kiwaii/actions/workflows/ci.yml)
[![clang](https://img.shields.io/github/check-runs/adevress/kiwaii/master?nameFilter=clang%20build%20%2B%20tests%20%2B%20benches&label=clang)](https://github.com/adevress/kiwaii/actions/workflows/ci.yml)
[![format](https://img.shields.io/github/check-runs/adevress/kiwaii/master?nameFilter=nix-format%20check&label=format)](https://github.com/adevress/kiwaii/actions/workflows/ci.yml)
[![asan](https://img.shields.io/github/check-runs/adevress/kiwaii/master?nameFilter=address%20sanitizer%20build%20%2B%20tests&label=asan)](https://github.com/adevress/kiwaii/actions/workflows/ci.yml)
[![ubsan](https://img.shields.io/github/check-runs/adevress/kiwaii/master?nameFilter=undefined%20sanitizer%20build%20%2B%20tests&label=ubsan)](https://github.com/adevress/kiwaii/actions/workflows/ci.yml)

## Summary

`Kiwaii` is an asynchronous HTTP/1.1 server and client library for Modern C++,
built on top of the [dojio](https://github.com/adevress/dojio) `io_uring`
runtime. It follows dojio's *value based*, *share-nothing* design: every
connection lives on a single-threaded ring and no locks are taken on the hot
path.

Kiwaii provides:

- An asynchronous HTTP/1.1 server (pipelining, chunked transfer encoding,
  multipart).
- An asynchronous HTTP/1.1 client with HTTPS support through OpenSSL.
- An asynchronous DNS resolver parsing `resolv.conf`.
- Content codings (`gzip` / `deflate`) backed by zlib.

## Requirements

- Linux with `io_uring` (dojio's runtime).
- A C++20 compiler (gcc or clang).
- CMake 3.22 or newer, Ninja, pkg-config.
- zlib and OpenSSL for the content codings and the HTTPS client.

## Building

The build directory is `build-agent` by convention:

```sh
mkdir -p build-agent
cd build-agent
cmake -G Ninja ../
ninja -v
```

dojio is pulled automatically with CMake `FetchContent`. When a sibling
`../dojio` checkout exists it is reused as the FetchContent source directory, so
the build also works offline. To link an already installed dojio through
pkg-config instead, pass `-DKIWAII_EXTERNAL_DOJII=ON`.

### Tests and benchmarks

```sh
ctest --test-dir build-agent -V
./build-agent/src/kiwaii_benchmarks
```

Tests are written with [doctest](https://github.com/doctest/doctest) and
benchmarks with [nanobench](https://github.com/martinus/nanobench).

### Sanitizers

The test suite can be built and run under AddressSanitizer or
UndefinedBehaviorSanitizer with the CMake options `KIWAII_SANITIZER_ADDRESS` and
`KIWAII_SANITIZER_UNDEFINED`. The Nix-wrapped helpers run both against a pinned
toolchain:

```sh
task nix-sanitizer-address
task nix-sanitizer-undefined
```

## Nix

Every CI job runs inside Nix shells pinned to a single nixpkgs revision (see
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) and `Taskfile.yml`), so
gcc, clang and the sanitizer builds are reproducible without a global
toolchain:

```sh
nix shell github:NixOS/nixpkgs/5646423bfac84ec68dfc60f2a322e627ef0d6a95#gcc \
           github:NixOS/nixpkgs/5646423bfac84ec68dfc60f2a322e627ef0d6a95#cmake \
           github:NixOS/nixpkgs/5646423bfac84ec68dfc60f2a322e627ef0d6a95#ninja \
           github:NixOS/nixpkgs/5646423bfac84ec68dfc60f2a322e627ef0d6a95#git \
           --command sh -c 'cmake -G Ninja -S . -B build-agent && cmake --build build-agent && ctest --test-dir build-agent --output-on-failure'
```

## Formatting

Formatting is enforced by CI with clang-format 18 from the pinned nixpkgs:

```sh
task nix-format
task nix-check-format
```
