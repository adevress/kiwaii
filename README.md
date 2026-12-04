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

dojio, fmt, zlib and OpenSSL are resolved through pkg-config, so an installed
dojio is required. The Nix workflow (`nix develop` or `nix build`) provides it
automatically; otherwise install dojio from its own repository (for example
with `nix build .#dojio` there). The test-only dependencies (doctest, nanobench
and cxxopts) are still fetched with CMake `FetchContent`, and a sibling
`../dojio` checkout's already fetched sources are reused when present.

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

The repository ships a Nix flake (`flake.nix`, `package.nix`, `default.nix`)
based on the **nixos-25.11** package collection. `dependencies.nix` owns the
pinned nixpkgs point and `package.nix` only receives dependencies as lambda
arguments. dojio 0.4.0 is consumed as a pre-built dependency from its own
upstream flake recipe (`dojio.packages.<system>.dojio`), not rebuilt from a
source checkout here. The clang-based packages use the upstream
`dojio-clang` variant, whose non-LTO objects are linkable by clang. Neither the
flake nor the CI hard-codes a list of `nix shell` packages.

```sh
# build the library with the default (gcc) toolchain
nix build .#kiwaii

# clang and sanitizer variants (all built with clang)
nix build .#kiwaii-clang
nix build .#kiwaii-asan
nix build .#kiwaii-ubsan

# development shell: gcc, clang, clang-format, cmake, ninja, zlib, OpenSSL and
# every FetchContent dependency (exported through FETCHCONTENT_SOURCE_DIR_*)
nix develop
```

From inside the development shell the usual tasks are available:

```sh
task check-format
bash scripts/run-build.sh gcc g++
bash scripts/run-build.sh clang clang++
bash scripts/run-sanitizer.sh address
bash scripts/run-sanitizer.sh undefined
```

For non-flake workflows, `default.nix` returns the union of the nixpkgs package
collection with the locally defined `kiwaii` target added on top, so the same
`kiwaii` derivation as the flake is available together with every nixpkgs
package. Since dojio is not part of nixpkgs, pass the pre-built derivation from
dojio's upstream recipe explicitly (or import dojio's flake as an overlay so
that `pkgs.dojio` exists):

```sh
nix-build -A kiwaii --arg dojio /path/to/dojio-result
nix-build -A kiwaii --arg nixpkgs /path/to/nixpkgs --arg dojio /path/to/dojio-result
```

## Formatting

Formatting is enforced by CI with clang-format 18 from the pinned nixpkgs:

```sh
task nix-format
task nix-check-format
```
