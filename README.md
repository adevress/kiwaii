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
  multipart) with a fast segment-trie router.
- An asynchronous HTTP/1.1 client with HTTPS support through OpenSSL.
- An asynchronous DNS resolver parsing `resolv.conf`.
- Content codings (`gzip` / `deflate`) backed by zlib.

## Operation API

Every asynchronous action follows dojio's operation model. A `prepare_*`
function builds a value operation, and a free `submit(engine, operation,
callback)` drives it; the callback is invoked as `callback(dojio::RingEngine&,
dojio::Result<Object>)`:

```cpp
// client: connect then send a request, all without blocking
submit(engine, http::prepare_tcp_stream(dojio::Ipv4Endpoint::loopback(port)),
       [&](dojio::RingEngine& ring, dojio::Result<http::ClientConnection> connected) {
         submit(ring, *connected, http::prepare_request(http::make_request(http::Method::Get, url)),
                [](dojio::RingEngine&, dojio::Result<http::Response> response) { /* ... */ });
       });

// server: listen, then dispatch through the router
http::Router router;
router.add(http::Method::Get, "/users/{{id}}",
           [](dojio::RingEngine& ring, http::ResponseSlot slot, const http::Request&,
              const http::RouteParams& params) {
             submit(ring, slot, http::prepare_reply(http::Response::make(http::Status::Ok, params.get("id"))),
                    [](dojio::RingEngine&, dojio::Result<void>) {});
           });
submit(engine, http::prepare_listen(dojio::Ipv4Endpoint::loopback(0)),
       [&](dojio::RingEngine& ring, dojio::Result<http::HttpServer> listener) {
         submit(ring, *listener, http::prepare_accept(router_dispatch), [](dojio::RingEngine&, dojio::Result<void>) {});
       });
```

Shared connection state is held in a `dojio::SharedValue` session handle
(`ClientConnection` / `HttpServer` / `ResponseSlot` / `dns::Resolver`); the
operation API never uses `std::function`, `std::shared_ptr` or a blocking call
for its own callbacks (the only remaining `std::function` on the request path is
the optional `ServerOptions::body_limit` policy hook).
The server parses every request out of a `dojio::RegisteredBuffer` borrowed from
a `dojio::RegisteredMemoryPool`, so the hot path performs no per-request
allocation for request parsing. The legacy object-oriented classes
(`HttpClient`, `HttpServer`, `Resolver`) remain available as thin adapters.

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
arguments. dojio 0.7.2 (the latest tagged release) is consumed as a pre-built
dependency from its own upstream flake recipe (`dojio.packages.<system>.dojio`),
not rebuilt from a source checkout here. The clang-based packages use the
upstream `dojio-clang` variant, whose non-LTO objects are linkable by clang.
Neither the flake nor the CI hard-codes a list of `nix shell` packages.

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
