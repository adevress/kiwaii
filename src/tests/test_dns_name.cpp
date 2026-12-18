// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <cstdint>
#include <string>
#include <vector>

#include <kiwaii/dns/name.hpp>

namespace dns = kiwaii::dns;

TEST_CASE("dns name: normalize lowercases and strips a trailing dot") {
  CHECK(dns::normalize_name("WWW.Example.COM") == "www.example.com");
  CHECK(dns::normalize_name("example.com.") == "example.com");
  CHECK(dns::normalize_name(".") == ".");
}

TEST_CASE("dns name: validation") {
  CHECK(dns::is_valid_name("example.com"));
  CHECK(dns::is_valid_name("a.b.c.d"));
  CHECK(dns::is_valid_name("."));
  CHECK_FALSE(dns::is_valid_name(""));
  CHECK_FALSE(dns::is_valid_name("a..b"));
  CHECK_FALSE(dns::is_valid_name(".leading"));
  CHECK(dns::is_valid_name("trailing."));                         // one trailing dot is the root
  CHECK_FALSE(dns::is_valid_name(std::string(64, 'a') + ".com")); // label too long
  CHECK_FALSE(dns::is_valid_name("bad space.com"));
}

TEST_CASE("dns name: encoding") {
  const auto encoded = dns::encode_name("www.example.com");
  REQUIRE(encoded.has_value());
  const std::vector<std::uint8_t> expected = {3,   'w', 'w', 'w', 7,   'e', 'x', 'a', 'm',
                                              'p', 'l', 'e', 3,   'c', 'o', 'm', 0};
  CHECK(*encoded == expected);

  const auto root = dns::encode_name(".");
  REQUIRE(root.has_value());
  CHECK(*root == std::vector<std::uint8_t>{0});

  CHECK_FALSE(dns::encode_name("a..b").has_value());
}

TEST_CASE("dns name: decoding without compression") {
  const std::vector<std::uint8_t> wire = {3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
  const auto name = dns::wire_to_presentation(wire);
  REQUIRE(name.has_value());
  CHECK(*name == "www.example.com");
}

TEST_CASE("dns name: decoding follows a compression pointer") {
  // message: [0] "example.com" (13 bytes) then [13] "www" + pointer to 0
  std::vector<std::uint8_t> message = {7,   'e', 'x', 'a', 'm', 'p', 'l', 'e',  3,   'c',
                                       'o', 'm', 0,   3,   'w', 'w', 'w', 0xC0, 0x00};
  std::uint64_t offset = 13;
  const auto name = dns::decode_name(message, offset);
  REQUIRE(name.has_value());
  CHECK(*name == "www.example.com");
  CHECK(offset == message.size());
}

TEST_CASE("dns name: a compression loop is rejected") {
  // pointer at offset 0 pointing to itself is invalid (must point backwards)
  std::vector<std::uint8_t> message = {0xC0, 0x00};
  std::uint64_t offset = 0;
  CHECK_FALSE(dns::decode_name(message, offset).has_value());
}
