// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <kiwaii/http/headers.hpp>
#include <kiwaii/siphash.hpp>

#include <array>
#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>
#include <unordered_map>

namespace {

/// Key of the reference test vectors: k0 = 0706050403020100, k1 = 0f0e0d0c0b0a0908.
constexpr std::uint64_t k_key_low = 0x0706050403020100ULL;
constexpr std::uint64_t k_key_high = 0x0f0e0d0c0b0a0908ULL;

/// SipHash-2-4 output for the empty string and for the prefixes of 00 01 02 ...
/// (the published reference vectors, read as little-endian 64-bit words).
constexpr std::array<std::uint64_t, 64> k_reference_vectors = {
    0x726fdb47dd0e0e31ULL, 0x74f839c593dc67fdULL, 0x0d6c8009d9a94f5aULL, 0x85676696d7fb7e2dULL, 0xcf2794e0277187b7ULL,
    0x18765564cd99a68dULL, 0xcbc9466e58fee3ceULL, 0xab0200f58b01d137ULL, 0x93f5f5799a932462ULL, 0x9e0082df0ba9e4b0ULL,
    0x7a5dbbc594ddb9f3ULL, 0xf4b32f46226bada7ULL, 0x751e8fbc860ee5fbULL, 0x14ea5627c0843d90ULL, 0xf723ca908e7af2eeULL,
    0xa129ca6149be45e5ULL, 0x3f2acc7f57c29bdbULL, 0x699ae9f52cbe4794ULL, 0x4bc1b3f0968dd39cULL, 0xbb6dc91da77961bdULL,
    0xbed65cf21aa2ee98ULL, 0xd0f2cbb02e3b67c7ULL, 0x93536795e3a33e88ULL, 0xa80c038ccd5ccec8ULL, 0xb8ad50c6f649af94ULL,
    0xbce192de8a85b8eaULL, 0x17d835b85bbb15f3ULL, 0x2f2e6163076bcfadULL, 0xde4daaaca71dc9a5ULL, 0xa6a2506687956571ULL,
    0xad87a3535c49ef28ULL, 0x32d892fad841c342ULL, 0x7127512f72f27cceULL, 0xa7f32346f95978e3ULL, 0x12e0b01abb051238ULL,
    0x15e034d40fa197aeULL, 0x314dffbe0815a3b4ULL, 0x027990f029623981ULL, 0xcadcd4e59ef40c4dULL, 0x9abfd8766a33735cULL,
    0x0e3ea96b5304a7d0ULL, 0xad0c42d6fc585992ULL, 0x187306c89bc215a9ULL, 0xd4a60abcf3792b95ULL, 0xf935451de4f21df2ULL,
    0xa9538f0419755787ULL, 0xdb9acddff56ca510ULL, 0xd06c98cd5c0975ebULL, 0xe612a3cb9ecba951ULL, 0xc766e62cfcadaf96ULL,
    0xee64435a9752fe72ULL, 0xa192d576b245165aULL, 0x0a8787bf8ecb74b2ULL, 0x81b3e73d20b49b6fULL, 0x7fa8220ba3b2eceaULL,
    0x245731c13ca42499ULL, 0xb78dbfaf3a8d83bdULL, 0xea1ad565322a1a0bULL, 0x60e61c23a3795013ULL, 0x6606d7e446282b93ULL,
    0x6ca4ecb15c5f91e1ULL, 0x9f626da15c9625f3ULL, 0xe51b38608ef25f57ULL, 0x958a324ceb064572ULL,
};

/// Byte i holds the value i, as in the reference test harness.
constexpr std::array<char, 64> make_reference_input() {
  std::array<char, 64> out{};
  for (std::uint32_t i = 0; i < 64U; i += 1U) {
    out[i] = static_cast<char>(i);
  }
  return out;
}

constexpr std::array<char, 64> k_reference_input = make_reference_input();

/// The first n bytes of the reference input.
[[nodiscard]] constexpr std::string_view reference_prefix(std::uint32_t n) {
  return std::string_view{k_reference_input.data(), static_cast<std::size_t>(n)};
}

// siphash24 is constexpr: pin a few vectors at compile time.
static_assert(kiwaii::siphash24(reference_prefix(0), k_key_low, k_key_high) == 0x726fdb47dd0e0e31ULL);
static_assert(kiwaii::siphash24(reference_prefix(1), k_key_low, k_key_high) == 0x74f839c593dc67fdULL);
static_assert(kiwaii::siphash24(reference_prefix(7), k_key_low, k_key_high) == 0xab0200f58b01d137ULL);
static_assert(kiwaii::siphash24(reference_prefix(8), k_key_low, k_key_high) == 0x93f5f5799a932462ULL);
static_assert(kiwaii::siphash24(reference_prefix(15), k_key_low, k_key_high) == 0xa129ca6149be45e5ULL);
static_assert(kiwaii::siphash24(reference_prefix(63), k_key_low, k_key_high) == 0x958a324ceb064572ULL);

} // namespace

TEST_CASE("siphash24: published SipHash-2-4 reference vectors") {
  for (std::uint32_t n = 0; n < 64U; n += 1U) {
    CAPTURE(n);
    CHECK(kiwaii::siphash24(reference_prefix(n), k_key_low, k_key_high) == k_reference_vectors[n]);
  }
}

TEST_CASE("siphash24: empty input and key sensitivity") {
  // the empty message with the reference key
  CHECK(kiwaii::siphash24("", k_key_low, k_key_high) == 0x726fdb47dd0e0e31ULL);
  // changing either half of the key changes the tag
  CHECK(kiwaii::siphash24("", k_key_low + 1U, k_key_high) != kiwaii::siphash24("", k_key_low, k_key_high));
  CHECK(kiwaii::siphash24("", k_key_low, k_key_high + 1U) != kiwaii::siphash24("", k_key_low, k_key_high));
  // the same input always hashes the same way
  CHECK(kiwaii::siphash24("Host", k_key_low, k_key_high) == kiwaii::siphash24("Host", k_key_low, k_key_high));
  // different inputs differ
  CHECK(kiwaii::siphash24("a", k_key_low, k_key_high) != kiwaii::siphash24("b", k_key_low, k_key_high));
}

TEST_CASE("siphash24: long inputs and the length byte") {
  // n copies of 'a': several complete blocks and the (len & 0xff) << 56 tail,
  // including the 254/255/256/257/258 and 511/512/513 boundaries where the
  // length byte wraps around.
  struct Case {
    std::uint32_t size;
    std::uint64_t expected;
  };
  const std::array<Case, 8> cases = {{
      {254U, 0x0028c1ded1b851e5ULL},
      {255U, 0xe987ca4ff9f8404dULL},
      {256U, 0x03413138de48340eULL},
      {257U, 0xa5d0d8d2d9378001ULL},
      {258U, 0xde306f78d586b010ULL},
      {511U, 0xb2b283a137aa8552ULL},
      {512U, 0x9cb7322fb06c14a2ULL},
      {513U, 0xbad61d3a1333d25bULL},
  }};
  std::string data;
  for (const auto& c : cases) {
    data.assign(c.size, 'a');
    CAPTURE(c.size);
    CHECK(kiwaii::siphash24(data, k_key_low, k_key_high) == c.expected);
  }
}

TEST_CASE("SipHash: keyed functor works transparently with std::unordered_map") {
  const kiwaii::SipHashKey key{k_key_low, k_key_high};
  const kiwaii::SipHash fixed_hash{key};
  CHECK(fixed_hash(std::string_view{"Host"}) ==
        static_cast<std::size_t>(kiwaii::siphash24("Host", k_key_low, k_key_high)));
  CHECK(fixed_hash(std::string{"Host"}) == fixed_hash(std::string_view{"Host"}));
  CHECK(fixed_hash(std::pmr::string{"Host"}) == fixed_hash(std::string_view{"Host"}));

  std::unordered_map<std::string, int, kiwaii::SipHash> table;
  table.emplace("http://127.0.0.1:80", 1);
  table.emplace("https://[::1]:443", 2);
  CHECK(table.at("http://127.0.0.1:80") == 1);
  CHECK(table.at("https://[::1]:443") == 2);

  // Two randomly keyed hashers should not share the same key.
  const kiwaii::SipHashKey k1 = kiwaii::SipHashKey::random();
  const kiwaii::SipHashKey k2 = kiwaii::SipHashKey::random();
  CHECK((k1.low != k2.low || k1.high != k2.high));
}
