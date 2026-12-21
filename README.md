<p align="center">
  Kiwaii - Modern Asynchronous Web toolkit for C++
</p>

[![gcc](https://img.shields.io/github/check-runs/adevress/kiwaii/master?nameFilter=gcc%20build%20%2B%20tests%20%2B%20benches&label=gcc)](https://github.com/adevress/kiwaii/actions/workflows/ci.yml)
[![clang](https://img.shields.io/github/check-runs/adevress/kiwaii/master?nameFilter=clang%20build%20%2B%20tests%20%2B%20benches&label=clang)](https://github.com/adevress/kiwaii/actions/workflows/ci.yml)
[![format](https://img.shields.io/github/check-runs/adevress/kiwaii/master?nameFilter=nix-format%20check&label=format)](https://github.com/adevress/kiwaii/actions/workflows/ci.yml)
[![asan](https://img.shields.io/github/check-runs/adevress/kiwaii/master?nameFilter=address%20sanitizer%20build%20%2B%20tests&label=asan)](https://github.com/adevress/kiwaii/actions/workflows/ci.yml)
[![ubsan](https://img.shields.io/github/check-runs/adevress/kiwaii/master?nameFilter=undefined%20sanitizer%20build%20%2B%20tests&label=ubsan)](https://github.com/adevress/kiwaii/actions/workflows/ci.yml)

<p align="center">
  <img src="misc/kiwai-logo.png" alt="Kiwaii logo" width="128" />
</p>

## Summary

`Kiwaii` is a direct-style asynchronous Web toolkit for C++, built entirely on
the [`Dojio`](https://github.com/radiostreams/dojio) `effio` effect-handler API
(the `main` branch). The calling thread already runs inside a
`dojio::effio` fiber: every HTTP/DNS/file operation is an ordinary function that
suspends the fiber until the asynchronous I/O completes and returns its result
by value.

There are **no completion callbacks, no operation handles, no
`std::function` and no blocking I/O** in the kiwaii API or implementation. The
I/O underneath remains fully asynchronous through `io_uring`.

Kiwaii provides:

- A direct-style HTTP/1.1 & HTTPS (TLS 1.3 by default) server (fiber per
  connection, pipelining, keep-alive, chunked bodies, streaming file/pull-based
  bodies, multipart, compression negotiation, strict anti-smuggling parsing,
  timeouts and size limits) with a fast segment-trie router and prefix groups.
- A direct-style HTTP/1.1 client (keep-alive pool, explicit pipelined
  connections, Content-Length/chunked/read-until-close bodies, transparent
  gzip/deflate decoding, HTTPS with certificate verification, size limits and
  timeouts).
- Optional JSON-RPC 2.0 client and server dispatcher (`-DKIWAII_ENABLE_JSON_RPC=ON`,
  powered by `nlohmann_json`): `jsonrpc::JSONRpc2Dispatcher` implements the
  `http::ServerDispatcher` concept, so any `HttpServer` becomes a JSON-RPC 2.0
  endpoint by mounting it on its `Router` (including MCP / Streamable HTTP
  support). `http::FileServerDispatcher` uses the same concept to serve a
  directory tree under an arbitrary prefix.
- A direct-style DNS transport client (UDP with retries, TCP fallback on
  truncation, transaction/question validation) and a caching resolver with
  resolv.conf search semantics.
- Content codings (`gzip` / `deflate`), TLS sessions over memory BIOs, URL
  parsing, MIME types and escaping helpers.

## Requirements

- Linux with `io_uring` (dojio's runtime).
- A C++20 compiler (gcc or clang).
- CMake 3.22 or newer, Ninja, pkg-config.
- The `dojio` `main` branch (the flake pins it automatically).
- zlib and OpenSSL for content codings and HTTPS.
- `nlohmann_json` (optional, required only when `-DKIWAII_ENABLE_JSON_RPC=ON`).

## API

All functions below must be called from inside a `dojio::effio` fiber (for
example under `dojio::effio::run(...)` or a `dojio::effio::FiberScheduler`).

### HTTP server

```cpp
#include <dojio/dojio.hpp>
#include <kiwaii/kiwaii.hpp>

auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [] {
  auto server = kiwaii::http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(8080));
  if (!server.has_value()) {
    return 1;
  }
  kiwaii::http::Router router;
  router.get("/ping", [](const kiwaii::http::Request&) {
    kiwaii::http::ServerResponseBuilder response;
    response.body = "pong";
    return response;
  });
  router.get("/users/{{id}}", [](const kiwaii::http::Request&,
                                 const kiwaii::http::RouteParams& params) {
    kiwaii::http::ServerResponseBuilder response;
    response.body = std::string{"user "} + std::string{params.get("id")};
    return response;
  });
  auto served = server->serve(router); // returns on stop() or scope cancellation
  return served.has_value() ? 0 : 1;
});
```

A handler is any callable `Response(const Request&)` or
`Result<Response>(const Request&)`. Because it runs in a direct-style fiber, it
may perform file, socket or timer I/O with `dojio::effio` before returning:

```cpp
server->serve([](const kiwaii::http::Request&) -> dojio::Result<kiwaii::http::ServerResponseBuilder> {
  kiwaii::http::ServerResponseBuilder response;
  auto opened = dojio::effio::open("/etc/hostname", O_RDONLY);
  if (!opened.has_value()) {
    response.status = kiwaii::http::Status::NotFound;
    response.body = "not found\n";
    return response;
  }
  auto info = dojio::effio::fstat(opened->fd);
  if (!info.has_value()) {
    response.status = kiwaii::http::Status::InternalServerError;
    response.body = "stat error\n";
    return response;
  }
  // The server streams the descriptor and closes it after sending.
  response.headers.set(kiwaii::http::header_names::content_type, "text/plain");
  response.body.emplace<kiwaii::http::ServerResponseBuilder::FileBody>(
      kiwaii::http::ServerResponseBuilder::FileBody{opened->fd, 0, static_cast<std::uint64_t>(info->st_size)});
  return response;
});
```

`server.stop()` stops the accept loop and cancels active connection fibers on
the same scheduler thread. `ServerResponseBuilder::body` is a `std::variant` of
`std::pmr::string`, `std::pmr::vector<std::byte>`, `ServerResponseBuilder::FileBody`,
or `dojio::BoxPtr<BodySource>`, with fixed-length or chunked framing.

### TLS (HTTPS) server

`HttpServer::listen_tls()` starts the same direct-style server over TLS 1.3 by
default using `TlsServerOptions` (inheriting from `ServerOptions`):

```cpp
kiwaii::http::TlsServerOptions tls_opts;
tls_opts.cert_file = "/path/to/fullchain.pem";
tls_opts.key_file = "/path/to/privkey.pem";
// tls_opts.min_version defaults to kiwaii::tls::ProtocolVersion::Tls1_3
auto server = kiwaii::http::HttpServer::listen_tls(dojio::Ipv4Endpoint::loopback(8443), std::move(tls_opts));
```

Certificates can also be provided in memory (`cert_pem` / `key_pem`).

### JSON-RPC 2.0 (optional)

Enable with `-DKIWAII_ENABLE_JSON_RPC=ON` (automatically enabled in the Nix
package):

```cpp
#include <kiwaii/jsonrpc/jsonrpc.hpp>

kiwaii::jsonrpc::Server rpc;
rpc.register_method("hello", [](const kiwaii::jsonrpc::RpcRequest& req) -> std::string {
  const auto name = kiwaii::jsonrpc::extract_json_string(req.params_json, "name").value_or("world");
  return "{\"greeting\":" + kiwaii::jsonrpc::quote_json("hello, " + name + "!") + "}";
});

kiwaii::http::Router router;
router.get("/health", [](const kiwaii::http::Request&) {
  return kiwaii::http::ServerResponseBuilder::text(kiwaii::http::Status::Ok, "ok");
});
rpc.mount(router, "/rpc"); // co-lives with regular HTTP routes
```

### HTTP client

```cpp
auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 256}}, [] {
  auto client = kiwaii::http::Client::create();
  if (!client.has_value()) {
    return 1;
  }
  auto response = client->get("http://127.0.0.1:8080/ping");
  if (!response.has_value()) {
    return 1;
  }
  return response->body == "pong" ? 0 : 1;
});
```

Direct pipelining is available on an explicit connection:

```cpp
auto client = kiwaii::http::Client::create();
auto connection = client->open(url);
std::vector<kiwaii::http::ClientRequestBuilder> requests; // filled with GET requests
auto responses = connection->pipeline(requests);   // one coalesced write, ordered responses
```

The idle keep-alive pool, DNS resolution, TLS handshake and transparent
gzip/deflate decoding are handled internally, all in direct style.

### DNS client and resolver

```cpp
auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 256}}, [] {
  auto resolver = kiwaii::dns::Resolver::create(); // reads /etc/resolv.conf with effio when needed
  if (!resolver.has_value()) {
    return 1;
  }
  auto records = resolver->resolve("example.com", kiwaii::dns::RecordType::A);
  auto endpoints = resolver->lookup_host("example.com", 443);
  static_cast<void>(records);
  static_cast<void>(endpoints);
  return 0;
});
```

`kiwaii::dns::Client` exposes a transport-level query against explicit
nameservers (UDP with retries and TCP fallback on truncation).

## Security

Defaults are conservative:

- Request/response header and body size limits, including a finite
  decompressed-response/request cap; connection and output-buffer caps.
- Header/read/body/write timeouts and a slow-body minimum rate (set to 0
  explicitly to disable on controlled benchmark peers).
- Strict HTTP/1.1 parsing: conflicting framing (CL+TE), duplicate conflicting
  Content-Length, obs-fold, missing/duplicate Host and invalid chunks are
  rejected; response/request header serialization filters invalid names/values
  (no CRLF injection/response splitting).
- DNS responses validate transaction id (CSPRNG-keyed SipHash PRF), echoed
  question, and answer owner/CNAME chains; resolver cache uses a keyed SipHash
  table with bounded entry and record caps.
- TLS defaults to TLS 1.3 on the server, disables renegotiation, releases idle
  buffers, and verifies peer certificates and hostnames / IP SANs on the client.
- Filesystem helpers reject path traversal and intermediate symlink escapes in
  the demos.

See [`misc/SECURITY_ANALYSIS.md`](misc/SECURITY_ANALYSIS.md) for the full
security audit report and remaining architectural recommendations.

## Building

The build directory is `build-agent` by convention:

```sh
mkdir -p build-agent
cd build-agent
cmake -G Ninja ../
ninja -v
```

dojio, fmt, zlib and OpenSSL are resolved through pkg-config, so an installed
dojio `main` build is required. The Nix workflow (`nix develop` or
`nix build`) provides it automatically; otherwise install dojio from its
`main` branch. The test-only dependencies (doctest, nanobench and
cxxopts) are fetched with CMake `FetchContent`, and a sibling `../dojio`
checkout's already fetched sources are reused when present.

### Tests and benchmarks

```sh
ctest --test-dir build-agent -V
./build-agent/src/kiwaii_benchmarks
```

Tests are written with [doctest](https://github.com/onqtam/doctest) and
benchmarks with [nanobench](https://github.com/martinus/nanobench).

### Demos

- `demo_http_ping_pong`: single-core direct-style HTTP/1.1 server with pipelined
  keep-alive clients. It validates every response and reports wall-clock
  throughput and throughput per server CPU second. The default configuration
  exceeds 2 million HTTP ping/pong requests per second on one server core:

```sh
./build-agent/demo/demo_http_ping_pong
```

- `demo_http_file_server`: direct-style static file server with streaming file
  responses and effect-generator directory listings:

```sh
./build-agent/demo/demo_http_file_server -d . -p 8080
```

- `demo_http_router_pets`: REST API demo showcasing `Router`, `RouteGroup`
  prefix scoping, path/query/body parameters (`POST`, `PUT`, `GET`, `HEAD`,
  `DELETE`), and typed `RouteParams`:

```sh
./build-agent/demo/demo_http_router_pets --self-test
./build-agent/demo/demo_http_router_pets --port 8080 --prefix /api/v1
```

- `demo_jsonrpc_hello_10k` (requires `-DKIWAII_ENABLE_JSON_RPC=ON`): two-thread
  JSON-RPC 2.0 client/server benchmark executing 10,000 hello-world RPC calls:

```sh
./build-agent/demo/demo_jsonrpc_hello_10k --requests 10000
```

- `demo_mcp_hello_server` (requires `-DKIWAII_ENABLE_JSON_RPC=ON`): MCP
  (Model Context Protocol) Streamable HTTP hello-world server exposing
  `initialize`, `ping`, `tools/list`, `tools/call` (`hello`, `add`,
  `server_stats`), `resources/list`, and `resources/read` at `POST /mcp`:

```sh
./build-agent/demo/demo_mcp_hello_server --self-test
./build-agent/demo/demo_mcp_hello_server --port 8088
```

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
arguments. The `dojio` flake input follows the `main` branch; its
upstream recipe provides `dojio` and `dojio-clang` packages, consumed as
pre-built dependencies rather than rebuilt here.

```sh
# build the library with the default (gcc) toolchain
nix build .#kiwaii

# clang and sanitizer variants (all built with clang)
nix build .#kiwaii-clang
nix build .#kiwaii-asan
nix build .#kiwaii-ubsan

# development shell: gcc, clang, clang-format, cmake, ninja, zlib, OpenSSL and
# every FetchContent dependency
nix develop
```

From inside the development shell:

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

## License

Kiwaii is licensed under the [Mozilla Public License 2.0](LICENSE). Every
source and header file carries the MPL 2.0 notice; see `LICENSE` for the full
license text.
