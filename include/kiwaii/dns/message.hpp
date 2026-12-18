// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// DNS message encoding and decoding (RFC 1035, RFC 3596, RFC 1035 section
/// 3.3): query building and full response parsing for A, AAAA, CNAME and TXT
/// records, with name decompression.

#include <array>
#include <bitset>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <dojio/result.hpp>

namespace kiwaii::dns {

/// DNS resource record types (RFC 1035, RFC 3596, RFC 6895).
enum class RecordType : std::uint16_t {
  A = 1,
  Ns = 2,
  Cname = 5,
  Soa = 6,
  Ptr = 12,
  Mx = 15,
  Txt = 16,
  Aaaa = 28,
  Srv = 33,
  Opt = 41,
  Any = 255,
};

/// Wire name of a record type ("A", "AAAA", "CNAME", ...).
[[nodiscard]] std::string_view to_string(RecordType type);
/// Parses a record type token (case-insensitive); nullopt when unknown.
[[nodiscard]] std::optional<RecordType> parse_record_type(std::string_view token);

/// DNS classes (RFC 1035 section 3.2.4).
enum class RecordClass : std::uint16_t { In = 1, Any = 255 };

/// Maximum total number of questions and resource records accepted in one message.
/// This is a hard parser limit, not a configurable resolver option.
inline constexpr std::uint32_t max_message_elements = 1024;

/// Wire name of a class ("IN").
[[nodiscard]] std::string_view to_string(RecordClass klass);

/// DNS response codes (RFC 1035 section 4.1.1, RFC 6895).
enum class ResponseCode : std::uint8_t {
  NoError = 0,
  FormatError = 1,
  ServerFailure = 2,
  NameError = 3,
  NotImplemented = 4,
  Refused = 5,
};

/// Human readable name of a response code ("NOERROR", "NXDOMAIN", ...).
[[nodiscard]] std::string_view to_string(ResponseCode rcode);

/// A question section entry.
struct Question {
  std::string name;
  RecordType type = RecordType::A;
  RecordClass klass = RecordClass::In;
};

/// IPv4 address RDATA payload (host byte order) for A records.
struct ARecord {
  std::uint32_t address = 0;
};

/// IPv6 address RDATA payload (16 bytes in network order) for AAAA records.
struct AaaaRecord {
  std::array<std::uint8_t, 16> address{};
};

/// Domain-name target RDATA payload for CNAME, NS and PTR records.
struct NameRecord {
  std::string target;
};

/// Character-string list RDATA payload for TXT records.
struct TxtRecord {
  std::vector<std::string> strings;
};

/// Opaque RDATA payload for any other record type.
struct RawRecord {
  std::vector<std::uint8_t> data;
};

/// Typed RDATA payload of a decoded DNS resource record.
using RecordData = std::variant<ARecord, AaaaRecord, NameRecord, TxtRecord, RawRecord>;

/// A decoded resource record.
struct ResourceRecord {
  std::string name;
  RecordType type = RecordType::A;
  RecordClass klass = RecordClass::In;
  std::uint32_t ttl = 0;
  /// Decoded RDATA payload corresponding to type.
  RecordData data{RawRecord{}};
};

/// A decoded DNS message.
struct Message {
  /// Flag bit positions packed in a std::bitset (no multiple bool members).
  static constexpr std::size_t k_is_response = 0;
  static constexpr std::size_t k_authoritative = 1;
  static constexpr std::size_t k_truncated = 2;
  static constexpr std::size_t k_recursion_desired = 3;
  static constexpr std::size_t k_recursion_available = 4;
  using Flags = std::bitset<5>;

  std::uint16_t id = 0;
  ResponseCode rcode = ResponseCode::NoError;
  std::vector<Question> questions;
  std::vector<ResourceRecord> answers;
  std::vector<ResourceRecord> authority;
  std::vector<ResourceRecord> additional;
  /// Packed header flags.
  Flags flags{};

  [[nodiscard]] bool is_response() const noexcept { return flags.test(k_is_response); }
  void set_is_response(bool value) noexcept { flags.set(k_is_response, value); }
  [[nodiscard]] bool authoritative() const noexcept { return flags.test(k_authoritative); }
  void set_authoritative(bool value) noexcept { flags.set(k_authoritative, value); }
  [[nodiscard]] bool truncated() const noexcept { return flags.test(k_truncated); }
  void set_truncated(bool value) noexcept { flags.set(k_truncated, value); }
  [[nodiscard]] bool recursion_desired() const noexcept { return flags.test(k_recursion_desired); }
  void set_recursion_desired(bool value) noexcept { flags.set(k_recursion_desired, value); }
  [[nodiscard]] bool recursion_available() const noexcept { return flags.test(k_recursion_available); }
  void set_recursion_available(bool value) noexcept { flags.set(k_recursion_available, value); }
};

/// Builds a standard recursive query for one name and record type. The name is
/// encoded as given (its letter case is preserved, which lets the caller apply
/// RFC 5452 0x20 capitalization). Fails with IoError{-EINVAL} when name is not
/// a valid domain name; a malformed name is never silently replaced by another.
[[nodiscard]] dojio::Result<std::vector<std::uint8_t>> build_query(std::uint16_t id, std::string_view name,
                                                                   RecordType type, RecordClass klass = RecordClass::In,
                                                                   bool recursion_desired = true);

/// Parses a complete DNS message. Fails with IoError{-EBADMSG} on malformed input
/// or when the combined question/record count exceeds max_message_elements.
[[nodiscard]] dojio::Result<Message> parse_message(std::span<const std::uint8_t> data);

/// Formats an IPv4 address (host byte order) as dotted-quad.
[[nodiscard]] std::string ipv4_to_string(std::uint32_t address_host_order);
/// Formats a 16-byte IPv6 address (network order, RFC 5952 canonical form).
[[nodiscard]] std::string ipv6_to_string(const std::array<std::uint8_t, 16>& address);

} // namespace kiwaii::dns
