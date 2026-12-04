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

The repository ships a Nix flake (`flake.nix`, `package.nix`, `default.nix`)
based on the **nixos-25.11** package collection. All build dependencies are
resolved in one place, `dependencies.nix`, which owns the pinned nixpkgs point
and provides only the dependencies that nixpkgs does not already contain -- in
this case `dojio`, taken from the last version published on GitHub. The
`package.nix` recipe only receives dependencies as lambda arguments. Neither
the flake nor the CI hard-codes a list of `nix shell` packages.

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
package:

```sh
nix-build -A kiwaii
nix-build -A kiwaii --arg nixpkgs /path/to/nixpkgs
```

## Formatting

Formatting is enforced by CI with clang-format 18 from the pinned nixpkgs:

```sh
task nix-format
task nix-check-format
```
