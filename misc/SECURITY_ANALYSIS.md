# Kiwaii Security Analysis Report

This document summarizes an extensive security audit of **Kiwaii** under the
threat model that programs built with Kiwaii (HTTP/HTTPS servers, HTTP/HTTPS
clients, DNS resolvers, JSON-RPC 2.0 / MCP services) are directly exposed to
hostile traffic on the public internet.

---

## 1. Non-Disruptive Vulnerabilities Fixed in This Branch

All findings below were fixed without breaking Kiwaii's public API and are
covered by regression tests in `src/tests/test_security.cpp`.

### HTTP Framing & Parser (`src/kiwaii/http/parser.cpp`, `include/kiwaii/http/parser.hpp`)
- **[High] Request/Response Smuggling (CWE-444):**
  - Rejected duplicate `Transfer-Encoding: chunked, chunked` and `Transfer-Encoding` on HTTP/1.0 in both `RequestParser` and `ResponseParser`.
  - Stripped conflicting `Content-Length` headers in `ResponseParser` when `Transfer-Encoding` overrides `Content-Length` per RFC 9112 §6.3 so downstream consumers cannot be desynchronized.
  - Enforced strict CRLF after chunk data (`CState::DataEnd` / `CState::DataEndLf`) and rejected bare CR / control characters in chunk-size and chunk-extension lines.
- **[High] Chunk-Size Line Limit Bypass & Extension Overhead DoS (CWE-400):**
  - Enforced `k_max_chunk_line` on complete lines (previously only checked on partial lines).
  - Added a cumulative 64 KiB cap on ignored chunk extensions and eager `max_body_size` enforcement before reading chunk data.
- **[High] Unbounded `1xx` Interim Response Flood (CWE-400 / CWE-835):**
  - Capped interim `1xx` responses in `ResponseParser` at 16 per exchange so a hostile server cannot pin a client fiber indefinitely.
- **[Medium] Header Count DoS, Host Validation, Trailer Syntax Bypass, Sticky Error State:**
  - Capped headers at 512 per request/response head.
  - Validated `Host` header syntax (`uri-host [ ":" port ]`), rejected multiple `Host` headers on HTTP/1.0, and rejected non-ASCII bytes in `request-target`.
  - Validated trailer field syntax before dropping forbidden trailers and expanded the forbidden trailer list per RFC 9110 §6.5.1.
  - Added sticky `State::Error` in `RequestParser`/`ResponseParser` and `BodyReader::take_body()` to avoid 2x body copy peak RAM.

### HTTP Headers & SipHash (`src/kiwaii/http/headers.cpp`, `include/kiwaii/siphash.hpp`)
- **[High] Header Injection Bypass in `HeadersReader::create_from_writer()` (CWE-113):**
  - Validated every `(name, value)` with `is_valid_header_name` / `is_valid_header_value` before constructing `HeadersReader`.
- **[High] Upfront Memory Amplification in `HeadersReader::create()` (CWE-770):**
  - Capped initial `entries_.reserve()` on raw blobs so a 64 KiB `\n`-only payload cannot trigger ~5 MiB upfront reservation before failing line 1.
- **[Low] `siphash24_with` Overflow/Sign-Extension Hygiene:**
  - Replaced `offset + 8U <= size` with `size - offset >= 8U` and cast bytes through `std::uint8_t`.

### HTTP Router (`src/kiwaii/http/router.cpp`)
- **[High] Stack Overflow Crash DoS via Repeated Slashes (CWE-674):**
  - Replaced recursive empty-segment handling in `match_node()` and `any_node()` with an iterative slash-collapsing loop, bounding stack depth strictly by registered route depth regardless of attacker URL input.

### HTTP Server & Client (`src/kiwaii/http/server.cpp`, `src/kiwaii/http/client.cpp`)
- **[Medium] Streamed Response `Connection: close` Ignored (`server.cpp`):**
  - Updated `serialize_head_only()` to set `close_after = true` when a handler sets `Connection: close`.
  - Protected `body_read_timeout` minimum-rate multiplication against `uint64_t` overflow using `unsigned __int128`.
- **[High] Unbounded Idle Pool Map Growth (`client.cpp`):**
  - Erased empty origin buckets from `Client::Impl::idle` so contacting many distinct origins cannot leak map entries forever.
- **[Medium] Slow-Drip Response & Handshake Timeout Bypass (`client.cpp`):**
  - Enforced an overall deadline across `Connection::Impl::receive_response()` and `tls_connect()` instead of resetting `request_timeout` on every `recv()`.
  - Tightened `valid_host()` and `valid_request_target()` to reject `@`, `?`, `#`, `\`, and non-ASCII bytes.

### TLS (`src/kiwaii/tls/tls.cpp`)
- **[High] TLS 1.2 Client Renegotiation DoS & Idle Memory Amplification:**
  - Enabled `SSL_OP_NO_RENEGOTIATION` and `SSL_MODE_RELEASE_BUFFERS` on both client and server `SSL_CTX`.
- **[High] IP Literal SNI & Hostname Verification (RFC 6066 / RFC 6125):**
  - Detected IPv4/IPv6 literals via `inet_pton()`, validating against IP SANs via `X509_VERIFY_PARAM_set1_ip_asc()` instead of sending illegal IP literals in SNI.
- **[Low] OpenSSL `int` Length Clamp:**
  - Clamped `SSL_read`, `SSL_write`, `BIO_read`, and `BIO_write` lengths to `INT_MAX` at C API boundaries.

### Compression, Multipart & URL (`compression.cpp`, `multipart.cpp`, `url.cpp`)
- **[High] Zlib `uInt` Truncation, Upfront Allocation & Trailing-Byte Desync (`compression.cpp`):**
  - Chunked `avail_in`/`avail_out` to `<= UINT32_MAX`, streamed `compress_once()` respecting `max_output`, fixed `max_output == UINT64_MAX` wraparound, handled concatenated RFC 1952 gzip members up to a 16-member cap, and rejected unexpected trailing garbage.
  - Hardened `Accept-Encoding` `q=` parsing so malformed `q=` parameters cannot silently default to `1.0`.
- **[High] Multipart Parameter Injection, Part-Flood DoS & Boundary Collision (`multipart.cpp`):**
  - Rewrote `parse_params()` to respect RFC 9110 quoted strings and escapes when splitting on `;`.
  - Escaped `name`/`filename` via `append_quoted()` in `make_multipart_part()` and stripped all CTL bytes.
  - Enforced RFC 2046 §5.1.1 boundary validation, capped part count (1024), total part header bytes (64 KiB), and headers per part (128), rejected boundary collisions in `build_multipart_body()`, and made `ContentType::param()` case-insensitive.
- **[High] URL Authority Confusion & Fragment Leakage (`url.cpp`):**
  - Stripped `#fragment` before constructing `target`, terminated authority at `'/'` or `'?'`, and rejected `'@'` (userinfo), `'\\'`, multiple `':'`, and non-ASCII bytes.

### DNS Stack (`name.cpp`, `message.cpp`, `client.cpp`, `resolver.cpp`, `resolv_conf.cpp`)
- **[High] 800,000x Memory Amplification in `parse_message()` (CWE-770):**
  - Validated `qdcount`/`ancount`/`nscount`/`arcount` against minimum wire sizes (`5` / `11` bytes) and capped total RRs at 1024 before `vector::reserve()`.
- **[High] Predictable TXID (`xorshift64*`) & Retry Reuse (CWE-338):**
  - Replaced `xorshift64*` with a SipHash-2-4 PRF keyed from `getrandom(2)` and generated a fresh TXID on every `(nameserver, attempt)`.
- **[High] O(N²) Allocation DoS on Trickled TCP DNS (`client.cpp`):**
  - Reused a single `IoBuffer` in `recv_exact()`.
- **[High] DNS Answer Owner / CNAME-Chain Validation (`resolver.cpp`, `message.cpp`):**
  - Restricted `A`/`AAAA` parsing to `RecordClass::In` and filtered cached/returned answers against the query name and verified CNAME chain (depth cap 8, cycle detection).
- **[High] Wire Label `.` Injection & CNAME RDATA Overrun (`name.cpp`, `message.cpp`):**
  - Rejected literal `'.'` and `'\\'` inside wire labels, fixed off-by-one wire length (`total = 1`), rejected trailing bytes in `wire_to_presentation()`, and clamped `CNAME`/`NS`/`PTR` RDATA decoding to `rdata_start + rdlength`.
- **[High] Cache Hash-Flooding DoS & Unbounded Per-Entry Size (`resolver.cpp`):**
  - Replaced unseeded FNV-1a with `getrandom(2)`-keyed SipHash-2-4, capped cached records per entry at 64, normalized `options.search`, and treated TTLs `>= 2^31` as `0` per RFC 2181 §8.
- **[Medium] `resolv.conf` Integer Overflow & Stray UDP Packet DoS (`resolv_conf.cpp`, `client.cpp`):**
  - Replaced `std::strtoul` with strict `std::from_chars` clamped to glibc bounds (`timeout` 1..30s, `attempts` 1..5), capped nameserver/search counts, re-validated options after `load_resolv_conf()`, used `close_fd()` safely, and looped past up to 16 stray/spoofed UDP datagrams per attempt.

### Demos (`demo/http_file_server.cpp`)
- **[High] Intermediate Symlink Traversal Escape (CWE-59):**
  - Replaced single-shot `open_at(root, path, ... O_NOFOLLOW)` (which only checks the final path component) with segment-by-segment `open_at(..., O_NOFOLLOW | O_DIRECTORY)` traversal.

---

## 2. Remaining Findings Requiring API / Architectural Changes or Deployment Controls

The following issues could not be changed silently without altering public API
signatures, breaking legitimate use cases (e.g., intranet/localhost access), or
introducing larger architectural subsystems. They are recommended for a future
version or deployment hardening:

1. **Default `max_output = 0` (Unlimited) in Standalone Compression Helpers (`include/kiwaii/http/compression.hpp`):**
   - `gzip_decompress()`, `deflate_decompress()`, and `decompress()` default `max_output` to `0` (unlimited). `HttpServer` and `Client` already pass bounded limits (1 MiB / 16 MiB), but direct library callers who omit `max_output` remain exposed to zip bombs.
   - *Recommendation:* Require an explicit `max_output` or change the default to a safe cap (e.g., 16 MiB) in the next minor release.

2. **Per-IP Connection Limits & Rate Limiting (`HttpServer`):**
   - `ServerOptions::max_connections` is a global cap (default 1024). A single hostile IP can occupy all 1024 connection slots (connection-table exhaustion) even with timeouts enabled.
   - *Recommendation:* Track accepted peer IP addresses (and optionally trusted `X-Forwarded-For` behind reverse proxies) with configurable `max_connections_per_ip` and token-bucket rate limiting.

3. **HTTP Client SSRF Protection (`http::ClientOptions`):**
   - When a Kiwaii service fetches user-supplied URLs, DNS can resolve to loopback (`127.0.0.0/8`, `::1`), link-local/cloud metadata (`169.254.169.254`), or RFC 1918 private networks (including via DNS rebinding).
   - *Recommendation:* Add an opt-in `ClientOptions::block_private_ips` / IP-filter callback evaluated *after* DNS resolution right before `connect()`.

4. **DNS Transport Security (DoT / DoH / DNSSEC):**
   - `kiwaii::dns` uses plaintext UDP/TCP port 53 without DNSSEC signature validation. On untrusted networks, on-path attackers can still forge answers.
   - *Recommendation:* Deploy against a trusted local validating stub resolver (e.g., `systemd-resolved` / `unbound` on `127.0.0.53`) or add DNS-over-TLS (`DoT`) support on top of `kiwaii::tls`.

5. **TLS Operational Hardening (`TlsServerOptions` / `HttpServer`):**
   - **Certificate hot-reload & OCSP stapling:** Rotating certificates currently requires restarting the `HttpServer` instance.
   - **TLS 1.3 session ticket key rotation:** OpenSSL generates a random per-`SSL_CTX` ticket key at startup; long-lived internet servers should periodically rotate ticket keys (or set `SSL_OP_NO_TICKET` when stateless resumption is unneeded) to preserve forward secrecy.
   - **HTTP Strict Transport Security (HSTS):** Applications serving internet HTTPS via `HttpServer::listen_tls()` should emit `Strict-Transport-Security: max-age=63072000; includeSubDomains` when appropriate.

6. **Localhost MCP / JSON-RPC DNS Rebinding & Authentication (`jsonrpc::Server`):**
   - Internet-exposed JSON-RPC / MCP endpoints require authentication (e.g., Bearer token / mTLS via `TlsServerOptions::require_client_cert`).
   - Localhost-bound MCP servers (`127.0.0.1`) accessed by browser-adjacent tools should validate the HTTP `Host` and `Origin` headers to prevent DNS rebinding attacks.

7. **`HeadersReader` / `HeadersWriter` Lookup Complexity:**
   - Lookups currently scan `entries_` linearly. With the new 512-header cap this is fast and bounded against CPU DoS, but applications handling hundreds of headers per request with repeated lookups could benefit from a SipHash-indexed lookup table inside `HeadersReader`.
