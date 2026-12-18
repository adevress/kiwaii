# Maintainer Review Questions

Open design questions surfaced during implementation, security auditing, and
cleanup that involve public API choices or behavioral trade-offs:

1. **Naming of `HttpServer::listen_tls`:**
   - Implemented as `HttpServer::listen_tls(...)` to match `HttpServer::listen(...)` and `misc/CODE_GUIDELINES.md` (snake_case functions). Would you prefer to keep `listen_tls` only, or also provide any alias?

2. **Rich Error Diagnostics from `HttpServer::listen_tls`:**
   - Currently `HttpServer::listen_tls` returns `dojio::Result<HttpServer>` (matching `listen`), mapping OpenSSL certificate/key load failures to `IoError{-EINVAL}`, while `kiwaii::tls::Context::create_server()` returns `tl::expected<..., std::string>` with the full OpenSSL diagnostic. Would you like an overload `HttpServer::listen_tls(endpoint, dojio::SharedValue<tls::Context>, ServerOptions)` so callers can pre-validate certificates and inspect exact OpenSSL error strings before binding?

3. **Default Value of `KIWAII_ENABLE_JSON_RPC` in CMake:**
   - Currently `KIWAII_ENABLE_JSON_RPC` defaults to `OFF` in `CMakeLists.txt` (so plain CMake builds without `simdjson` work out of the box and JSON-RPC only compiles when explicitly enabled), while `package.nix` and CI scripts enable `-DKIWAII_ENABLE_JSON_RPC=ON`. Does that match your desired default?

4. **`HttpServer::serve(Router&)` Const-Correctness:**
   - `Router::dispatch()` is `const`, yet `HttpServer::serve(Router&)` takes a non-const reference. Should we add a `const Router&` overload in the next API update?

5. **Safe Non-Zero Default for `compression.hpp` `max_output`:**
   - Standalone `gzip_decompress()`, `deflate_decompress()`, and `decompress()` currently default `max_output = 0` (unlimited), which is a zip-bomb hazard if called directly on untrusted inputs (`HttpServer` and `Client` already pass bounded caps). Should we change the default to e.g. `16 * 1024 * 1024` (16 MiB) in the next minor release?

6. **Internet-Exposed Server Protections (`ServerOptions` / `ClientOptions`):**
   - Would you like to prioritize any of the following next:
     - Per-IP connection caps (`max_connections_per_ip`) and rate limiting in `HttpServer`
     - Opt-in SSRF private-IP blocking in `http::ClientOptions`
     - TLS certificate hot-reload / SNI multi-cert selection / OCSP stapling
     - `Host` / `Origin` allowlist middleware for localhost MCP / JSON-RPC servers (DNS rebinding protection)

7. **Router `HEAD` Fallback & `Allow` Header:**
   - `Router::dispatch()` now falls back to `GET` on `HEAD` requests when no explicit `HEAD` handler is registered, while `405 Allow` still lists only explicitly registered methods (preserving existing test expectations). Should `405 Allow` automatically include `HEAD` whenever `GET` is registered?
