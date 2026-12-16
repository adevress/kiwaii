#pragma once

/// Constexpr implementation of SipHash-2-4 (Aumasson & Bernstein, 2012).
///
/// SipHash is a keyed pseudo-random function designed for short inputs. kiwaii
/// uses it to derive a stable 32-bit hash of an HTTP field name: field names are
/// ASCII case-insensitive and are looked up by hash in Headers, so the hash of a
/// lowercased name lets a lookup skip most of the stored fields.
///
/// The implementation is constexpr: the reference test vectors can be checked
/// with a static_assert and callers may hash at compile time.

#include <cstdint>
#include <string_view>

namespace kiwaii {

namespace siphash_detail {

/// Rotates a 64-bit word left by shift bits (0 < shift < 64).
[[nodiscard]] constexpr std::uint64_t rotl64(std::uint64_t value, std::uint32_t shift) {
  return (value << shift) | (value >> (64U - shift));
}

/// One SipRound of SipHash.
constexpr void sipround(std::uint64_t& v0, std::uint64_t& v1, std::uint64_t& v2, std::uint64_t& v3) {
  v0 += v1;
  v1 = rotl64(v1, 13U);
  v1 ^= v0;
  v0 = rotl64(v0, 32U);
  v2 += v3;
  v3 = rotl64(v3, 16U);
  v3 ^= v2;
  v0 += v3;
  v3 = rotl64(v3, 21U);
  v3 ^= v0;
  v2 += v1;
  v1 = rotl64(v1, 17U);
  v1 ^= v2;
  v2 = rotl64(v2, 32U);
}

/// SipHash-2-4 over size bytes produced by byte_at(i).
///
/// The byte source is a callable so a caller can transform the input on the fly
/// (for instance lowercase an ASCII field name) without materializing a copy.
template <typename ByteAt>
[[nodiscard]] constexpr std::uint64_t siphash24_with(std::uint64_t size, const ByteAt& byte_at, std::uint64_t key_low,
                                                     std::uint64_t key_high) {
  std::uint64_t v0 = 0x736f6d6570736575ULL ^ key_low;
  std::uint64_t v1 = 0x646f72616e646f6dULL ^ key_high;
  std::uint64_t v2 = 0x6c7967656e657261ULL ^ key_low;
  std::uint64_t v3 = 0x7465646279746573ULL ^ key_high;

  // compression: every full 8-byte block is mixed with two SipRounds
  std::uint64_t offset = 0;
  while (size - offset >= 8U) {
    std::uint64_t block = 0;
    for (std::uint32_t i = 0; i < 8U; i += 1U) {
      block |= static_cast<std::uint64_t>(static_cast<std::uint8_t>(byte_at(offset + i))) << (8U * i);
    }
    v3 ^= block;
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    v0 ^= block;
    offset += 8U;
  }

  // final block: the remaining bytes followed by the input length in the top byte
  std::uint64_t tail = (size & 0xffU) << 56U;
  for (std::uint32_t i = 0; offset + i < size; i += 1U) {
    tail |= static_cast<std::uint64_t>(static_cast<std::uint8_t>(byte_at(offset + i))) << (8U * i);
  }
  v3 ^= tail;
  sipround(v0, v1, v2, v3);
  sipround(v0, v1, v2, v3);
  v0 ^= tail;

  // finalization: four SipRounds then the four state words are xored together
  v2 ^= 0xffU;
  sipround(v0, v1, v2, v3);
  sipround(v0, v1, v2, v3);
  sipround(v0, v1, v2, v3);
  sipround(v0, v1, v2, v3);
  return v0 ^ v1 ^ v2 ^ v3;
}

} // namespace siphash_detail

/// SipHash-2-4 of data with the 128-bit key (key_low, key_high).
///
/// The result is the 64-bit tag as a little-endian word, matching the reference
/// implementation and its published test vectors.
[[nodiscard]] constexpr std::uint64_t siphash24(std::string_view data, std::uint64_t key_low, std::uint64_t key_high) {
  return siphash_detail::siphash24_with(
      static_cast<std::uint64_t>(data.size()),
      [data](std::uint64_t i) { return static_cast<unsigned char>(data[static_cast<std::size_t>(i)]); }, key_low,
      key_high);
}

} // namespace kiwaii
