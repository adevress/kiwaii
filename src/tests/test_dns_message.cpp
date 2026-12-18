// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <kiwaii/dns/message.hpp>
#include <kiwaii/dns/name.hpp>

namespace dns = kiwaii::dns;

namespace {

void put_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
  out.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

void put_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xFF));
  out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFF));
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
  out.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

void put_name(std::vector<std::uint8_t>& out, const std::string& name) {
  const auto encoded = dns::encode_name(name);
  REQUIRE(encoded.has_value());
  out.insert(out.end(), encoded->begin(), encoded->end());
}

/// Header for a response with the given answer count.
std::vector<std::uint8_t> response_header(std::uint16_t id, std::uint16_t answers) {
  std::vector<std::uint8_t> out;
  put_u16(out, id);
  put_u16(out, 0x8180); // QR | RD | RA, NOERROR
  put_u16(out, 1);      // QDCOUNT
  put_u16(out, answers);
  put_u16(out, 0); // NSCOUNT
  put_u16(out, 0); // ARCOUNT
  put_name(out, "example.com");
  put_u16(out, static_cast<std::uint16_t>(dns::RecordType::A));
  put_u16(out, static_cast<std::uint16_t>(dns::RecordClass::In));
  return out;
}

} // namespace

TEST_CASE("dns message: build_query layout") {
  const auto built = dns::build_query(0x1234, "example.com", dns::RecordType::A);
  REQUIRE(built.has_value());
  const auto& query = *built;
  REQUIRE(query.size() >= 12);
  CHECK(query[0] == 0x12);
  CHECK(query[1] == 0x34);
  CHECK(query[2] == 0x01); // RD
  CHECK(query[3] == 0x00);
  CHECK(query[4] == 0x00); // QDCOUNT high
  CHECK(query[5] == 0x01);
  CHECK(query[query.size() - 4] == 0x00);
  CHECK(query[query.size() - 3] == 0x01); // QTYPE A
  CHECK(query[query.size() - 2] == 0x00);
  CHECK(query[query.size() - 1] == 0x01); // QCLASS IN
}

TEST_CASE("dns message: build_query rejects a malformed name") {
  const auto built = dns::build_query(0x1234, "bad..name", dns::RecordType::A);
  REQUIRE_FALSE(built.has_value());
  REQUIRE(std::holds_alternative<dojio::IoError>(built.error()));
  CHECK(std::get<dojio::IoError>(built.error()).value == -EINVAL);
}

TEST_CASE("dns message: build_query preserves the name's letter case") {
  const auto built = dns::build_query(0x1234, "ExAmPlE.CoM", dns::RecordType::A);
  REQUIRE(built.has_value());
  std::uint64_t offset = 12;
  const std::span<const std::uint8_t> wire{built->data(), built->size()};
  const auto decoded = dns::decode_name(wire, offset);
  REQUIRE(decoded.has_value());
  CHECK(*decoded == "ExAmPlE.CoM");
}

TEST_CASE("dns message: parse an A response") {
  std::vector<std::uint8_t> data = response_header(0x1234, 1);
  put_u16(data, 0xC00C); // name pointer to the question name
  put_u16(data, static_cast<std::uint16_t>(dns::RecordType::A));
  put_u16(data, static_cast<std::uint16_t>(dns::RecordClass::In));
  put_u32(data, 300);
  put_u16(data, 4);
  data.push_back(93);
  data.push_back(184);
  data.push_back(216);
  data.push_back(34);

  const auto message = dns::parse_message(data);
  REQUIRE(message.has_value());
  CHECK(message->id == 0x1234);
  CHECK(message->is_response());
  CHECK(message->recursion_desired());
  CHECK(message->recursion_available());
  CHECK(message->rcode == dns::ResponseCode::NoError);
  REQUIRE(message->questions.size() == 1);
  CHECK(message->questions[0].name == "example.com");
  REQUIRE(message->answers.size() == 1);
  CHECK(message->answers[0].type == dns::RecordType::A);
  CHECK(message->answers[0].name == "example.com");
  CHECK(message->answers[0].ttl == 300);
  const auto* a = std::get_if<dns::ARecord>(&message->answers[0].data);
  REQUIRE(a != nullptr);
  CHECK(dns::ipv4_to_string(a->address) == "93.184.216.34");
}

TEST_CASE("dns message: parse an AAAA response") {
  std::vector<std::uint8_t> data = response_header(1, 1);
  put_u16(data, 0xC00C);
  put_u16(data, static_cast<std::uint16_t>(dns::RecordType::Aaaa));
  put_u16(data, static_cast<std::uint16_t>(dns::RecordClass::In));
  put_u32(data, 60);
  put_u16(data, 16);
  const std::array<std::uint8_t, 16> address = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  data.insert(data.end(), address.begin(), address.end());

  const auto message = dns::parse_message(data);
  REQUIRE(message.has_value());
  REQUIRE(message->answers.size() == 1);
  CHECK(message->answers[0].type == dns::RecordType::Aaaa);
  const auto* aaaa = std::get_if<dns::AaaaRecord>(&message->answers[0].data);
  REQUIRE(aaaa != nullptr);
  CHECK(dns::ipv6_to_string(aaaa->address) == "2001:db8::1");
}

TEST_CASE("dns message: parse a CNAME chain") {
  std::vector<std::uint8_t> data = response_header(2, 2);
  // answer 1: CNAME www.example.com -> example.com (inline target)
  put_u16(data, 0xC00C);
  put_u16(data, static_cast<std::uint16_t>(dns::RecordType::Cname));
  put_u16(data, static_cast<std::uint16_t>(dns::RecordClass::In));
  put_u32(data, 120);
  const auto target = dns::encode_name("example.com");
  REQUIRE(target.has_value());
  put_u16(data, static_cast<std::uint16_t>(target->size()));
  data.insert(data.end(), target->begin(), target->end());
  // answer 2: A example.com
  put_u16(data, 0xC00C);
  put_u16(data, static_cast<std::uint16_t>(dns::RecordType::A));
  put_u16(data, static_cast<std::uint16_t>(dns::RecordClass::In));
  put_u32(data, 120);
  put_u16(data, 4);
  data.push_back(1);
  data.push_back(2);
  data.push_back(3);
  data.push_back(4);

  const auto message = dns::parse_message(data);
  REQUIRE(message.has_value());
  REQUIRE(message->answers.size() == 2);
  CHECK(message->answers[0].type == dns::RecordType::Cname);
  const auto* cname = std::get_if<dns::NameRecord>(&message->answers[0].data);
  REQUIRE(cname != nullptr);
  CHECK(cname->target == "example.com");
  CHECK(message->answers[1].type == dns::RecordType::A);
  const auto* a = std::get_if<dns::ARecord>(&message->answers[1].data);
  REQUIRE(a != nullptr);
  CHECK(dns::ipv4_to_string(a->address) == "1.2.3.4");
}

TEST_CASE("dns message: parse a TXT response") {
  std::vector<std::uint8_t> data = response_header(3, 1);
  put_u16(data, 0xC00C);
  put_u16(data, static_cast<std::uint16_t>(dns::RecordType::Txt));
  put_u16(data, static_cast<std::uint16_t>(dns::RecordClass::In));
  put_u32(data, 30);
  const std::string s1 = "v=spf1 ";
  const std::string s2 = "-all";
  put_u16(data, static_cast<std::uint16_t>(s1.size() + s2.size() + 2));
  data.push_back(static_cast<std::uint8_t>(s1.size()));
  data.insert(data.end(), s1.begin(), s1.end());
  data.push_back(static_cast<std::uint8_t>(s2.size()));
  data.insert(data.end(), s2.begin(), s2.end());

  const auto message = dns::parse_message(data);
  REQUIRE(message.has_value());
  REQUIRE(message->answers.size() == 1);
  const auto* txt = std::get_if<dns::TxtRecord>(&message->answers[0].data);
  REQUIRE(txt != nullptr);
  REQUIRE(txt->strings.size() == 2);
  CHECK(txt->strings[0] == "v=spf1 ");
  CHECK(txt->strings[1] == "-all");
}

TEST_CASE("dns message: record type token parsing includes OPT") {
  CHECK(dns::parse_record_type("opt").has_value());
  CHECK(*dns::parse_record_type("opt") == dns::RecordType::Opt);
  CHECK(dns::to_string(dns::RecordType::Opt) == "OPT");
}

TEST_CASE("dns message: unknown record type populates RawRecord") {
  std::vector<std::uint8_t> data = response_header(4, 1);
  put_u16(data, 0xC00C);
  put_u16(data, static_cast<std::uint16_t>(dns::RecordType::Mx));
  put_u16(data, static_cast<std::uint16_t>(dns::RecordClass::In));
  put_u32(data, 45);
  put_u16(data, 3);
  data.push_back(0x00);
  data.push_back(0x0A);
  data.push_back(0x00);

  const auto message = dns::parse_message(data);
  REQUIRE(message.has_value());
  REQUIRE(message->answers.size() == 1);
  CHECK(message->answers[0].type == dns::RecordType::Mx);
  const auto* raw = std::get_if<dns::RawRecord>(&message->answers[0].data);
  REQUIRE(raw != nullptr);
  CHECK(raw->data == std::vector<std::uint8_t>{0x00, 0x0A, 0x00});
}

TEST_CASE("dns message: malformed input is rejected") {
  CHECK_FALSE(dns::parse_message(std::vector<std::uint8_t>{1, 2, 3}).has_value());
  std::vector<std::uint8_t> truncated = response_header(1, 1);
  CHECK_FALSE(dns::parse_message(truncated).has_value());
}

TEST_CASE("dns message: untrusted counts are bounded before allocation") {
  std::vector<std::uint8_t> impossible_answers = {0, 0, 0x81, 0x80, 0, 0, 0xFF, 0xFF, 0, 0, 0, 0};
  CHECK_FALSE(dns::parse_message(impossible_answers).has_value());

  std::vector<std::uint8_t> impossible_questions = {0, 0, 0x81, 0x80, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0};
  CHECK_FALSE(dns::parse_message(impossible_questions).has_value());
}

TEST_CASE("dns message: cumulative record count has a hard limit") {
  constexpr std::uint16_t record_count = 1025;
  std::vector<std::uint8_t> data = {0, 0, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0};
  data[6] = static_cast<std::uint8_t>(record_count >> 8U);
  data[7] = static_cast<std::uint8_t>(record_count & 0xFFU);
  // Each record is a root name, unknown type/class, zero TTL and empty RDATA.
  data.resize(data.size() + static_cast<std::size_t>(record_count) * 11U, 0);
  CHECK_FALSE(dns::parse_message(data).has_value());
}

TEST_CASE("dns message: exactly 1024 records are accepted") {
  constexpr std::uint16_t record_count = 1024;
  std::vector<std::uint8_t> data = {0, 0, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0};
  data[6] = static_cast<std::uint8_t>(record_count >> 8U);
  data[7] = static_cast<std::uint8_t>(record_count & 0xFFU);
  data.resize(data.size() + static_cast<std::size_t>(record_count) * 11U, 0);
  const auto message = dns::parse_message(data);
  REQUIRE(message.has_value());
  CHECK(message->answers.size() == record_count);
}

TEST_CASE("dns message: questions and records share the hard element budget") {
  constexpr std::uint16_t question_count = 1024;
  std::vector<std::uint8_t> data = {0, 0, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0};
  data[4] = static_cast<std::uint8_t>(question_count >> 8U);
  data[5] = static_cast<std::uint8_t>(question_count & 0xFFU);
  // Root questions occupy five bytes and the final root record eleven bytes.
  data.resize(data.size() + static_cast<std::size_t>(question_count) * 5U + 11U, 0);
  CHECK_FALSE(dns::parse_message(data).has_value());
}

TEST_CASE("dns message: record type tokens") {
  CHECK(dns::parse_record_type("aaaa") == dns::RecordType::Aaaa);
  CHECK(dns::parse_record_type("CNAME") == dns::RecordType::Cname);
  CHECK(dns::parse_record_type("txt") == dns::RecordType::Txt);
  CHECK_FALSE(dns::parse_record_type("bogus").has_value());
  CHECK(dns::to_string(dns::RecordType::Aaaa) == "AAAA");
  CHECK(dns::to_string(dns::ResponseCode::NameError) == "NXDOMAIN");
}

TEST_CASE("dns message: ipv6 formatting") {
  CHECK(dns::ipv6_to_string(std::array<std::uint8_t, 16>{}) == "::");
  const std::array<std::uint8_t, 16> loopback = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  CHECK(dns::ipv6_to_string(loopback) == "::1");
  const std::array<std::uint8_t, 16> full = {0xfe, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  CHECK(dns::ipv6_to_string(full) == "fe80:1::2");
}
