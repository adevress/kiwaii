// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// kiwaii micro-benchmarks (nanobench): HTTP parsing, header handling,
// compression and DNS codecs — the pure CPU parts of the hot path.

#define ANKERL_NANOBENCH_IMPLEMENT
#include <nanobench.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <kiwaii/dns/message.hpp>
#include <kiwaii/dns/name.hpp>
#include <kiwaii/http/compression.hpp>
#include <kiwaii/http/headers.hpp>
#include <kiwaii/http/parser.hpp>

namespace http = kiwaii::http;
namespace dns = kiwaii::dns;

namespace {

constexpr std::string_view k_request = "GET /index.html?query=1 HTTP/1.1\r\n"
                                       "Host: www.example.com\r\n"
                                       "User-Agent: kiwaii-bench/0.1\r\n"
                                       "Accept: text/html,application/xhtml+xml\r\n"
                                       "Accept-Encoding: gzip, deflate\r\n"
                                       "Connection: keep-alive\r\n"
                                       "\r\n";

constexpr std::string_view k_response = "HTTP/1.1 200 OK\r\n"
                                        "Content-Type: text/html; charset=utf-8\r\n"
                                        "Content-Length: 13\r\n"
                                        "Server: kiwaii/0.1\r\n"
                                        "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
                                        "\r\n"
                                        "hello world\r\n";

std::string make_big_body(std::uint64_t size) {
  std::string body;
  body.reserve(static_cast<std::size_t>(size));
  while (static_cast<std::uint64_t>(body.size()) < size) {
    body += "kiwaii http/1.1 over io_uring line of compressible text\n";
  }
  body.resize(static_cast<std::size_t>(size));
  return body;
}

} // namespace

int main() {
  ankerl::nanobench::Bench bench;
  bench.title("kiwaii").unit("op").warmup(1000).minEpochIterations(1000).relative(true);

  bench.run("http request parser", [&] {
    http::RequestParser parser{64 * 1024};
    const auto result = parser.feed(k_request);
    ankerl::nanobench::doNotOptimizeAway(result.step);
  });

  bench.run("http response parser", [&] {
    http::ResponseParser parser{64 * 1024};
    const auto result = parser.feed(k_response);
    ankerl::nanobench::doNotOptimizeAway(result.step);
  });

  http::HeadersWriter headers;
  bench.run("headers write set + get + finalize", [&] {
    headers.clear();
    headers.set(http::header_names::content_type, "text/html; charset=utf-8");
    headers.set(http::header_names::content_length, "13");
    headers.set(http::header_names::server, "kiwaii/0.1");
    const auto value = headers.get(http::header_names::content_type);
    ankerl::nanobench::doNotOptimizeAway(value);
    const auto blob = headers.finalize();
    ankerl::nanobench::doNotOptimizeAway(blob->size());
  });

  bench.run("headers read parse + get", [&] {
    auto reader = http::HeadersReader::create("content-type: text/html; charset=utf-8\r\ncontent-length: 13\r\n"
                                              "server: kiwaii/0.1\r\n");
    const auto value = reader->get(http::header_names::content_type);
    ankerl::nanobench::doNotOptimizeAway(value);
  });

  const std::string big_body = make_big_body(64ULL * 1024);
  bench.run("gzip compress 64 KiB", [&] {
    const auto compressed = http::gzip_compress(big_body, 6);
    ankerl::nanobench::doNotOptimizeAway(compressed->size());
  });
  const auto compressed = http::gzip_compress(big_body, 6).value();
  bench.run("gzip decompress 64 KiB", [&] {
    const auto decompressed = http::gzip_decompress(compressed);
    ankerl::nanobench::doNotOptimizeAway(decompressed->size());
  });

  bench.run("dns name encode", [&] {
    const auto encoded = dns::encode_name("www.example.com");
    ankerl::nanobench::doNotOptimizeAway(encoded->size());
  });
  const auto wire_name = dns::encode_name("www.example.com").value();
  bench.run("dns name decode", [&] {
    const auto name = dns::wire_to_presentation(wire_name);
    ankerl::nanobench::doNotOptimizeAway(name->size());
  });

  // a minimal response built from the query: header + question + one A answer
  std::vector<std::uint8_t> dns_response = dns::build_query(0x1234, "www.example.com", dns::RecordType::A).value();
  dns_response[2] = 0x81;
  dns_response[3] = 0x80;
  dns_response[6] = 0x00;
  dns_response[7] = 0x01; // ANCOUNT = 1
  const std::vector<std::uint8_t> answer = {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
                                            0x00, 0x3C, 0x00, 0x04, 93,   184,  216,  34};
  dns_response.insert(dns_response.end(), answer.begin(), answer.end());
  bench.run("dns message parse", [&] {
    const auto message = dns::parse_message(dns_response);
    ankerl::nanobench::doNotOptimizeAway(message->answers.size());
  });

  return 0;
}
