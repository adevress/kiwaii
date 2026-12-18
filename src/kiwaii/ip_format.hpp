// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Internal IPv4 and IPv6 text formatting helpers shared by kiwaii::http and
/// kiwaii::dns.

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

#include <fmt/format.h>

namespace kiwaii::detail {

/// Formats an IPv4 address in host byte order as dotted-quad ("127.0.0.1").
[[nodiscard]] inline std::string format_ipv4(std::uint32_t address_host_order) {
  return fmt::format("{}.{}.{}.{}", (address_host_order >> 24U) & 0xFFU, (address_host_order >> 16U) & 0xFFU,
                     (address_host_order >> 8U) & 0xFFU, address_host_order & 0xFFU);
}

/// Formats an IPv6 address in RFC 5952 canonical form: lowercase hex, longest
/// run of two or more zero groups compressed as "::", no leading zeros.
[[nodiscard]] inline std::string format_ipv6(const std::array<std::uint8_t, 16>& address) {
  std::array<std::uint16_t, 8> groups{};
  for (std::uint64_t i = 0; i < 8; i += 1) {
    const std::size_t idx = static_cast<std::size_t>(i * 2);
    groups[static_cast<std::size_t>(i)] =
        static_cast<std::uint16_t>((static_cast<std::uint16_t>(address[idx]) << 8U) | address[idx + 1]);
  }
  std::uint64_t best_start = 8;
  std::uint64_t best_length = 0;
  std::uint64_t run_start = 0;
  std::uint64_t run_length = 0;
  for (std::uint64_t i = 0; i < 8; i += 1) {
    if (groups[static_cast<std::size_t>(i)] == 0) {
      if (run_length == 0) {
        run_start = i;
      }
      run_length += 1;
      if (run_length > best_length) {
        best_length = run_length;
        best_start = run_start;
      }
    } else {
      run_length = 0;
    }
  }
  if (best_length < 2) {
    best_start = 8;
    best_length = 0;
  }
  std::string out;
  for (std::uint64_t i = 0; i < 8; i += 1) {
    if (i == best_start) {
      out += "::";
      i += best_length - 1;
      continue;
    }
    if (!out.empty() && out.back() != ':') {
      out += ':';
    }
    out += fmt::format("{:x}", groups[static_cast<std::size_t>(i)]);
  }
  return out;
}

} // namespace kiwaii::detail
