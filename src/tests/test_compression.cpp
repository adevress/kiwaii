// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <doctest/doctest.h>

#include <string>

#include <kiwaii/http/compression.hpp>

namespace http = kiwaii::http;

namespace {
std::string sample_text() {
  std::string out;
  for (int i = 0; i < 500; i += 1) {
    out += "the quick brown fox jumps over the lazy dog. ";
  }
  return out;
}
} // namespace

TEST_CASE("compression: encoding tokens") {
  CHECK(http::parse_encoding("gzip") == http::Encoding::Gzip);
  CHECK(http::parse_encoding("GZIP") == http::Encoding::Gzip);
  CHECK(http::parse_encoding("x-gzip") == http::Encoding::XGzip);
  CHECK(http::parse_encoding("deflate") == http::Encoding::Deflate);
  CHECK(http::parse_encoding("identity") == http::Encoding::Identity);
  CHECK_FALSE(http::parse_encoding("br").has_value());
  CHECK(http::to_string(http::Encoding::Gzip) == "gzip");
  CHECK(http::to_string(http::Encoding::Deflate) == "deflate");
}

TEST_CASE("compression: gzip round trip") {
  const std::string data = sample_text();
  auto compressed = http::gzip_compress(data);
  REQUIRE(compressed.has_value());
  CHECK(compressed->size() < data.size()); // sample is highly compressible
  auto back = http::gzip_decompress(*compressed);
  REQUIRE(back.has_value());
  CHECK(*back == data);
}

TEST_CASE("compression: deflate round trip (zlib stream)") {
  const std::string data = sample_text();
  auto compressed = http::deflate_compress(data);
  REQUIRE(compressed.has_value());
  auto back = http::deflate_decompress(*compressed);
  REQUIRE(back.has_value());
  CHECK(*back == data);
}

TEST_CASE("compression: binary data round trip") {
  std::string data;
  for (std::uint64_t i = 0; i < 4096; i += 1) {
    data.push_back(static_cast<char>(i % 251));
  }
  auto c = http::gzip_compress(data);
  REQUIRE(c.has_value());
  auto d = http::gzip_decompress(*c);
  REQUIRE(d.has_value());
  CHECK(*d == data);
  auto c2 = http::deflate_compress(data);
  REQUIRE(c2.has_value());
  auto d2 = http::deflate_decompress(*c2);
  REQUIRE(d2.has_value());
  CHECK(*d2 == data);
}

TEST_CASE("compression: corrupt input fails") {
  CHECK_FALSE(http::gzip_decompress("not a gzip stream").has_value());
  CHECK_FALSE(http::gzip_decompress("\x1f\x8b").has_value()); // truncated
  CHECK_FALSE(http::deflate_decompress("garbage!!").has_value());
}

TEST_CASE("compression: empty input round trip") {
  auto c = http::gzip_compress("");
  REQUIRE(c.has_value());
  auto d = http::gzip_decompress(*c);
  REQUIRE(d.has_value());
  CHECK(d->empty());
}

TEST_CASE("compression: max_output bounds decompression (zip bomb guard)") {
  const std::string data = sample_text();
  auto c = http::gzip_compress(data);
  REQUIRE(c.has_value());
  CHECK_FALSE(http::gzip_decompress(*c, 10).has_value());
  auto d = http::gzip_decompress(*c, static_cast<std::uint64_t>(data.size()));
  REQUIRE(d.has_value());
  CHECK(d->size() == data.size());
}

TEST_CASE("compression: compress/decompress dispatch") {
  const std::string data = sample_text();
  auto c = http::compress(http::Encoding::Gzip, data);
  REQUIRE(c.has_value());
  auto d = http::decompress(http::Encoding::Gzip, *c);
  REQUIRE(d.has_value());
  CHECK(*d == data);
  auto id = http::compress(http::Encoding::Identity, data);
  REQUIRE(id.has_value());
  CHECK(*id == data);
  auto idd = http::decompress(http::Encoding::Identity, data);
  REQUIRE(idd.has_value());
  CHECK(*idd == data);
}

TEST_CASE("compression: select_encoding honors q-values and wildcards") {
  CHECK(http::select_encoding("") == std::nullopt);
  CHECK(http::select_encoding("gzip") == http::Encoding::Gzip);
  CHECK(http::select_encoding("deflate") == http::Encoding::Deflate);
  CHECK(http::select_encoding("gzip, deflate;q=0.5") == http::Encoding::Gzip);
  CHECK(http::select_encoding("deflate;q=0.9, gzip;q=0.1") == http::Encoding::Deflate);
  CHECK(http::select_encoding("gzip;q=0, deflate;q=0") == std::nullopt);
  CHECK(http::select_encoding("br") == std::nullopt);
  CHECK(http::select_encoding("identity") == std::nullopt);
  CHECK(http::select_encoding("*") == http::Encoding::Gzip);                    // wildcard: prefer gzip
  CHECK(http::select_encoding("*;q=0.1, gzip;q=0") == http::Encoding::Deflate); // gzip excluded, deflate via wildcard
  CHECK(http::select_encoding("GZIP") == http::Encoding::Gzip);                 // case-insensitive
  CHECK(http::select_encoding("x-gzip, deflate") == http::Encoding::Gzip);
}
