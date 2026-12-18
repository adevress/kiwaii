// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// HTTP header fields, split by responsibility:
///  - HeadersReader is the read side: a parsed, immutable view of the header
///    section of a received message, built from the whole header text blob with
///    HeadersReader::create();
///  - HeadersWriter is the write side: a builder that accumulates fields and
///    serializes them with finalize().
///
/// Field names are compared case-insensitively (RFC 9110 section 5.1) and a
/// name may repeat (RFC 9110 section 5.2): get() returns the first value, and
/// get_all() returns every value of a repeated field. Every stored name / value
/// is allocated with a std::pmr::memory_resource, so a caller can route the
/// header allocations to its own arena.

#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <dojio/result.hpp>

namespace kiwaii::http {

class HeadersWriter;

/// Canonical spellings of the well-known HTTP field names.
///
/// Field names are case-insensitive (RFC 9110 section 5.1), but a message reads
/// better with the registered CamelCase spelling, so every field the library
/// sends uses one of these constants instead of a literal. Each constant is the
/// field name as registered with IANA (RFC 9110 section 18.2 and the registry
/// it points to), so `header_names::content_type` is "Content-Type" and never
/// "content-type".
///
/// The constants are views over string literals with static storage duration, so
/// they are safe to use as a template argument, a default argument or a member
/// initializer; use them for the field name of every append() / set() / get()
/// call and for every name compared with header_name_equals().
namespace header_names {

// ------------------------------------------------------ framing and connection

/// Connection options of a message (RFC 9110 section 7.6.1).
inline constexpr std::string_view connection = "Connection";
/// Size of the message body in bytes (RFC 9110 section 8.6).
inline constexpr std::string_view content_length = "Content-Length";
/// Transfer codings applied to the body (RFC 9112 section 6.1).
inline constexpr std::string_view transfer_encoding = "Transfer-Encoding";
/// Transfer codings the client accepts (RFC 9110 section 10.1.4).
inline constexpr std::string_view te = "TE";
/// Fields in the trailer section (RFC 9110 section 6.6.2).
inline constexpr std::string_view trailer = "Trailer";
/// Requested protocol upgrade (RFC 9110 section 7.8).
inline constexpr std::string_view upgrade = "Upgrade";
/// Parameters of a persistent connection (obsolete; RFC 2068 section 19.7.1).
inline constexpr std::string_view keep_alive = "Keep-Alive";
/// Intermediaries a message went through (RFC 9110 section 7.6.3).
inline constexpr std::string_view via = "Via";

// ------------------------------------------------- request target and client

/// Authority of the target resource (RFC 9110 section 7.2).
inline constexpr std::string_view host = "Host";
/// Identity of the client (RFC 9110 section 10.1.5).
inline constexpr std::string_view user_agent = "User-Agent";
/// Absolute form of the target, following redirects (RFC 9110 section 10.1.3).
inline constexpr std::string_view referer = "Referer";
/// Mailbox of the requesting user (RFC 9110 section 10.1.2).
inline constexpr std::string_view from = "From";
/// Origin that caused a cross-origin request (RFC 6454 section 7).
inline constexpr std::string_view origin = "Origin";
/// Cap on the number of intermediaries a request may traverse (RFC 9110
/// section 7.6.2).
inline constexpr std::string_view max_forwards = "Max-Forwards";
/// Proxy-chained client information (RFC 7239 section 4).
inline constexpr std::string_view forwarded = "Forwarded";

// ------------------------------------------- negotiation and representation

/// Media types the client accepts (RFC 9110 section 12.5.1).
inline constexpr std::string_view accept = "Accept";
/// Character sets the client accepts (RFC 9110 section 12.5.2).
inline constexpr std::string_view accept_charset = "Accept-Charset";
/// Content codings the client accepts (RFC 9110 section 12.5.3).
inline constexpr std::string_view accept_encoding = "Accept-Encoding";
/// Natural languages the client accepts (RFC 9110 section 12.5.4).
inline constexpr std::string_view accept_language = "Accept-Language";
/// Range units the server supports on the target resource (RFC 9110
/// section 14.3).
inline constexpr std::string_view accept_ranges = "Accept-Ranges";
/// Patch document formats the server accepts (RFC 5789 section 3.1).
inline constexpr std::string_view accept_patch = "Accept-Patch";
/// Media types the server accepts in a POST (de-facto standard).
inline constexpr std::string_view accept_post = "Accept-Post";
/// Media type and parameters of the body (RFC 9110 section 8.3).
inline constexpr std::string_view content_type = "Content-Type";
/// Content codings applied to the body (RFC 9110 section 8.4.1).
inline constexpr std::string_view content_encoding = "Content-Encoding";
/// Natural languages of the body (RFC 9110 section 8.5).
inline constexpr std::string_view content_language = "Content-Language";
/// Alternative URI of the body (RFC 9110 section 8.7).
inline constexpr std::string_view content_location = "Content-Location";
/// Byte range carried by a 206 response (RFC 9110 section 14.4).
inline constexpr std::string_view content_range = "Content-Range";
/// How the body is meant to be displayed (RFC 6266 section 4.2).
inline constexpr std::string_view content_disposition = "Content-Disposition";

// ------------------------------------------------------------- byte ranges

/// Byte range requested by the client (RFC 9110 section 14.2).
inline constexpr std::string_view range = "Range";
/// Validator that guards a range request (RFC 9110 section 13.1.5).
inline constexpr std::string_view if_range = "If-Range";

// ----------------------------------------------- conditional and validators

/// Entity tag the target must match (RFC 9110 section 13.1.1).
inline constexpr std::string_view if_match = "If-Match";
/// Entity tag the target must not match (RFC 9110 section 13.1.2).
inline constexpr std::string_view if_none_match = "If-None-Match";
/// The target must not have changed since this date (RFC 9110 section 13.1.3).
inline constexpr std::string_view if_modified_since = "If-Modified-Since";
/// The target must not have changed since this date (RFC 9110 section 13.1.4).
inline constexpr std::string_view if_unmodified_since = "If-Unmodified-Since";
/// Entity tag of the selected representation (RFC 9110 section 8.8.3).
inline constexpr std::string_view etag = "ETag";
/// Modification date of the selected representation (RFC 9110 section 8.8.2).
inline constexpr std::string_view last_modified = "Last-Modified";

// ------------------------------------------------------------------ caching

/// Directives of the caching model (RFC 9111 section 5.2).
inline constexpr std::string_view cache_control = "Cache-Control";
/// Age of the representation in a cache (RFC 9111 section 5.1).
inline constexpr std::string_view age = "Age";
/// Origination date of the message (RFC 9110 section 6.6.1).
inline constexpr std::string_view date = "Date";
/// Date after which the representation is stale (RFC 9111 section 5.3).
inline constexpr std::string_view expires = "Expires";
/// Legacy cache directive (RFC 9111 section 5.4).
inline constexpr std::string_view pragma = "Pragma";
/// Fields that made the response selection vary (RFC 9110 section 12.5.5).
inline constexpr std::string_view vary = "Vary";
/// Cache extension allowing a stale representation to be served while it is
/// revalidated (RFC 5861 section 3).
inline constexpr std::string_view stale_while_revalidate = "Stale-While-Revalidate";

// ------------------------------------------ redirects, errors and authn/authz

/// URI of the target resource after a redirect (RFC 9110 section 10.2.2).
inline constexpr std::string_view location = "Location";
/// Methods supported on the target resource (RFC 9110 section 10.2.1).
inline constexpr std::string_view allow = "Allow";
/// Delay before retrying the request (RFC 9110 section 10.2.3).
inline constexpr std::string_view retry_after = "Retry-After";
/// Software handling the request (RFC 9110 section 10.2.4).
inline constexpr std::string_view server = "Server";
/// Additional warning about the response (RFC 9111 section 5.5).
inline constexpr std::string_view warning = "Warning";
/// Credentials of the requester (RFC 9110 section 11.6.2).
inline constexpr std::string_view authorization = "Authorization";
/// Credentials of the requester for a proxy (RFC 9110 section 11.7.2).
inline constexpr std::string_view proxy_authorization = "Proxy-Authorization";
/// Authentication challenges of the target resource (RFC 9110 section 11.6.1).
inline constexpr std::string_view www_authenticate = "WWW-Authenticate";
/// Authentication challenges of the proxy (RFC 9110 section 11.7.1).
inline constexpr std::string_view proxy_authenticate = "Proxy-Authenticate";

// ------------------------------------------------------------------ cookies

/// Cookies carried by a request (RFC 6265 section 5.4).
inline constexpr std::string_view cookie = "Cookie";
/// Cookie stored by the client (RFC 6265 section 5.2).
inline constexpr std::string_view set_cookie = "Set-Cookie";

// ------------------------------------------------------- request body intent

/// Client expectations of the server (RFC 9110 section 10.1.1).
inline constexpr std::string_view expect = "Expect";

// -------------------------------------------- cross-origin resource sharing

/// Origins allowed by a CORS response (Fetch standard).
inline constexpr std::string_view access_control_allow_origin = "Access-Control-Allow-Origin";
/// Methods allowed by a CORS response (Fetch standard).
inline constexpr std::string_view access_control_allow_methods = "Access-Control-Allow-Methods";
/// Request fields allowed by a CORS response (Fetch standard).
inline constexpr std::string_view access_control_allow_headers = "Access-Control-Allow-Headers";
/// Response fields exposed to a CORS client (Fetch standard).
inline constexpr std::string_view access_control_expose_headers = "Access-Control-Expose-Headers";
/// Whether a CORS response may carry credentials (Fetch standard).
inline constexpr std::string_view access_control_allow_credentials = "Access-Control-Allow-Credentials";
/// Lifetime of a preflight result (Fetch standard).
inline constexpr std::string_view access_control_max_age = "Access-Control-Max-Age";
/// Method of the actual preflighted request (Fetch standard).
inline constexpr std::string_view access_control_request_method = "Access-Control-Request-Method";
/// Request fields of the actual preflighted request (Fetch standard).
inline constexpr std::string_view access_control_request_headers = "Access-Control-Request-Headers";

// ------------------------------------------------- policy and hardening

/// Content restrictions of the user agent (CSP Level 3).
inline constexpr std::string_view content_security_policy = "Content-Security-Policy";
/// Report-only variant of the content security policy (CSP Level 3).
inline constexpr std::string_view content_security_policy_report_only = "Content-Security-Policy-Report-Only";
/// HTTPS enforcement policy (RFC 6797 section 6.1).
inline constexpr std::string_view strict_transport_security = "Strict-Transport-Security";
/// Referrer information policy (Referrer Policy).
inline constexpr std::string_view referrer_policy = "Referrer-Policy";
/// Permissions policy of the document (Permissions Policy).
inline constexpr std::string_view permissions_policy = "Permissions-Policy";
/// Opt out of MIME type sniffing (Fetch standard).
inline constexpr std::string_view x_content_type_options = "X-Content-Type-Options";
/// Framing policy of the document (RFC 7034 section 2.1).
inline constexpr std::string_view x_frame_options = "X-Frame-Options";
/// Legacy XSS filtering policy (no longer standardised).
inline constexpr std::string_view x_xss_protection = "X-XSS-Protection";
/// Isolation policy of the embedding context (HTML standard).
inline constexpr std::string_view cross_origin_embedder_policy = "Cross-Origin-Embedder-Policy";
/// Isolation policy of the opener context (HTML standard).
inline constexpr std::string_view cross_origin_opener_policy = "Cross-Origin-Opener-Policy";
/// Resource sharing policy of the document (Fetch standard).
inline constexpr std::string_view cross_origin_resource_policy = "Cross-Origin-Resource-Policy";
/// Whether resources may be loaded over insecure transport (CSP Level 3).
inline constexpr std::string_view upgrade_insecure_requests = "Upgrade-Insecure-Requests";

// ------------------------------------- reverse proxies and load balancers

/// Client address as seen by a reverse proxy (de-facto standard).
inline constexpr std::string_view x_forwarded_for = "X-Forwarded-For";
/// Original Host as seen by a reverse proxy (de-facto standard).
inline constexpr std::string_view x_forwarded_host = "X-Forwarded-Host";
/// Original scheme as seen by a reverse proxy (de-facto standard).
inline constexpr std::string_view x_forwarded_proto = "X-Forwarded-Proto";
/// Original port as seen by a reverse proxy (de-facto standard).
inline constexpr std::string_view x_forwarded_port = "X-Forwarded-Port";
/// Original client address as set by a reverse proxy (de-facto standard).
inline constexpr std::string_view x_real_ip = "X-Real-IP";
/// Correlation identifier echoed through a request (de-facto standard).
inline constexpr std::string_view x_request_id = "X-Request-ID";

// -------------------------------------------------- WebSocket handshake

/// WebSocket key of the opening handshake (RFC 6455 section 4.1).
inline constexpr std::string_view sec_websocket_key = "Sec-WebSocket-Key";
/// WebSocket handshake proof of acceptance (RFC 6455 section 4.1).
inline constexpr std::string_view sec_websocket_accept = "Sec-WebSocket-Accept";
/// WebSocket version of the opening handshake (RFC 6455 section 4.1).
inline constexpr std::string_view sec_websocket_version = "Sec-WebSocket-Version";
/// WebSocket subprotocols of the opening handshake (RFC 6455 section 4.1).
inline constexpr std::string_view sec_websocket_protocol = "Sec-WebSocket-Protocol";
/// WebSocket extensions of the opening handshake (RFC 6455 section 4.1).
inline constexpr std::string_view sec_websocket_extensions = "Sec-WebSocket-Extensions";

// -------------------------------------------------------------------- misc

/// Alternative services of the origin (RFC 7838 section 3).
inline constexpr std::string_view alt_svc = "Alt-Svc";
/// Do-not-track preference of the client (W3C Tracking Preference Expression).
inline constexpr std::string_view dnt = "DNT";
/// Links between the target resource and other resources (RFC 8288 section 3).
inline constexpr std::string_view link = "Link";
/// Client-side redirect delay (de-facto standard).
inline constexpr std::string_view refresh = "Refresh";
/// Timing metrics of a response (Server Timing).
inline constexpr std::string_view server_timing = "Server-Timing";
/// Origins allowed to read timing metrics (Resource Timing).
inline constexpr std::string_view timing_allow_origin = "Timing-Allow-Origin";
/// Scope of a service worker registration (Service Workers).
inline constexpr std::string_view service_worker_allowed = "Service-Worker-Allowed";

} // namespace header_names

/// Case-insensitive comparison of two HTTP header field names.
[[nodiscard]] bool header_name_equals(std::string_view a, std::string_view b);

/// True when name is a valid HTTP field name (a non-empty RFC 9110 section
/// 5.6.2 token). Serializers must not emit a field whose name is not valid.
[[nodiscard]] bool is_valid_header_name(std::string_view name);

/// True when value is safe to put on the wire: no CR, LF or NUL, and every
/// character is an RFC 9110 section 5.5 field-value character. Serializers must
/// not emit a field whose value is not valid, otherwise an attacker-controlled
/// value (e.g. reflected by a handler) could inject a header or split the
/// response (response splitting / request smuggling).
[[nodiscard]] bool is_valid_header_value(std::string_view value);

/// Immutable, parsed view of the header section of a received message.
///
/// create() parses the whole header text blob into one (name, value) entry per
/// field, copying each name and value into owned strings allocated from the
/// blob's memory resource. A field name may repeat; get() returns the first
/// matching value and get_all() every one of them.
///
/// create() rejects a field that is malformed or carries a forbidden character
/// (CR, LF, NUL or any non field-value byte: header injection). A field name or
/// value has no separate per-field length cap: its length is bounded by the
/// header section size limit the caller enforces (max_header_size in the
/// parser) and by the per-section field count cap (max_header_fields).
class HeadersReader {
public:
  /// One parsed field: the owned name and value.
  using Entry = std::pair<std::pmr::string, std::pmr::string>;
  using Container = std::pmr::vector<Entry>;

  /// Constructs an empty reader backed by the process default resource.
  HeadersReader();
  HeadersReader(HeadersReader&& other) noexcept;
  HeadersReader& operator=(HeadersReader&& other) noexcept;
  HeadersReader(const HeadersReader&) = delete;
  HeadersReader& operator=(const HeadersReader&) = delete;
  ~HeadersReader();

  /// Parses the entire header text blob of a received message (each field is
  /// one "name: value" line, terminated by CRLF or LF) into a reader. Returns
  /// an error (IoError{-EBADMSG}) when a field is malformed or carries a
  /// forbidden byte.
  [[nodiscard]] static dojio::Result<HeadersReader> create(std::pmr::string blob);
  /// Copies blob into resource and parses it (same contract).
  [[nodiscard]] static dojio::Result<HeadersReader> create(std::string_view blob, std::pmr::memory_resource* resource);
  /// Moves the already-validated fields of a writer into a reader without a
  /// serialize/reparse round trip. The reader uses the writer's resource.
  [[nodiscard]] static dojio::Result<HeadersReader> create_from_writer(HeadersWriter&& writer);

  /// Memory resource backing the parsed entries.
  [[nodiscard]] std::pmr::memory_resource* resource() const { return entries_.get_allocator().resource(); }

  [[nodiscard]] bool empty() const { return entries_.empty(); }
  /// Number of stored fields.
  [[nodiscard]] std::uint64_t size() const { return static_cast<std::uint64_t>(entries_.size()); }

  /// Value of the first field with the given (case-insensitive) name, if any.
  [[nodiscard]] std::optional<std::string_view> get(std::string_view name) const;
  /// All values of the fields with the given name (allocated with resource()).
  [[nodiscard]] std::pmr::vector<std::string_view> get_all(std::string_view name) const;
  /// True when at least one field with the given name exists.
  [[nodiscard]] bool contains(std::string_view name) const { return get(name).has_value(); }

  [[nodiscard]] Container::const_iterator begin() const { return entries_.begin(); }
  [[nodiscard]] Container::const_iterator end() const { return entries_.end(); }

private:
  explicit HeadersReader(std::pmr::memory_resource* resource);

  Container entries_;
};

/// Builder of an outgoing header section.
///
/// Each field is stored as an owned (name, value) pair allocated with the
/// builder's resource; a name may repeat. finalize() serializes the field lines
/// ("name: value\r\n") and fails when a name / value is not safe to put on the
/// wire.
class HeadersWriter {
public:
  using String = std::pmr::string;
  /// Field name and field value.
  using Entry = std::pair<String, String>;
  using Container = std::pmr::vector<Entry>;

  HeadersWriter() = default;
  /// Constructs an empty builder whose fields are allocated with resource.
  /// estimated_number_of_headers is a capacity hint forwarded to reserve().
  explicit HeadersWriter(std::pmr::memory_resource* resource, std::uint64_t estimated_number_of_headers = 0)
      : entries_(resource) {
    if (estimated_number_of_headers != 0) {
      entries_.reserve(static_cast<std::size_t>(estimated_number_of_headers));
    }
  }

  /// Creates an empty builder backed by resource (a named factory for the
  /// operation API, where a builder is a value operation field).
  [[nodiscard]] static HeadersWriter create(std::pmr::memory_resource* resource = std::pmr::get_default_resource(),
                                            std::uint64_t estimated_number_of_headers = 0) {
    return HeadersWriter{resource, estimated_number_of_headers};
  }

  /// HeadersWriter owns its fields; the builder is movable but not copyable, so
  /// moving it never duplicates the stored strings.
  HeadersWriter(const HeadersWriter&) = delete;
  HeadersWriter& operator=(const HeadersWriter&) = delete;
  HeadersWriter(HeadersWriter&&) = default;
  HeadersWriter& operator=(HeadersWriter&&) = default;
  ~HeadersWriter() = default;

  /// Memory resource backing the stored fields and the finalized blob.
  [[nodiscard]] std::pmr::memory_resource* resource() const { return entries_.get_allocator().resource(); }

  [[nodiscard]] bool empty() const { return entries_.empty(); }
  /// Number of stored fields.
  [[nodiscard]] std::uint64_t size() const { return static_cast<std::uint64_t>(entries_.size()); }
  /// Number of fields the builder can hold without reallocating.
  [[nodiscard]] std::uint64_t capacity() const { return static_cast<std::uint64_t>(entries_.capacity()); }
  void clear() { entries_.clear(); }

  /// Appends a field; a name may repeat.
  void append(std::string_view name, std::string_view value);
  /// Replaces every field with the same name by a single field.
  void set(std::string_view name, std::string_view value);
  /// First field value with the given name, if any.
  [[nodiscard]] std::optional<std::string_view> get(std::string_view name) const;
  /// All field values with the given name (allocated with resource()).
  [[nodiscard]] std::pmr::vector<std::string_view> get_all(std::string_view name) const;
  /// True when at least one field with the given name exists.
  [[nodiscard]] bool contains(std::string_view name) const { return get(name).has_value(); }
  /// Removes every field with the given name; returns true when at least one was removed.
  bool erase(std::string_view name);

  [[nodiscard]] Container::iterator begin() { return entries_.begin(); }
  [[nodiscard]] Container::iterator end() { return entries_.end(); }
  [[nodiscard]] Container::const_iterator begin() const { return entries_.begin(); }
  [[nodiscard]] Container::const_iterator end() const { return entries_.end(); }

  /// Serializes every field as "name: value\r\n" (the caller terminates the
  /// header section with the empty line). Fails with IoError{-EBADMSG} when a
  /// name / value is not safe on the wire.
  [[nodiscard]] dojio::Result<std::pmr::string> finalize() const;

private:
  friend class HeadersReader;
  Container entries_;
};

} // namespace kiwaii::http
