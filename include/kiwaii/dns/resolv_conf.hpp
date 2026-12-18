// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Minimal /etc/resolv.conf parser: nameserver addresses, search domains and
/// the timeout / attempts options used by the async resolver (resolv.conf(5)).

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <dojio/result.hpp>

namespace kiwaii::dns {

/// One nameserver entry of a resolv.conf file.
struct Nameserver {
  /// IPv4 or IPv6 address in presentation form.
  std::string address;
  std::uint16_t port = 53;
};

/// The subset of resolv.conf the resolver uses.
struct ResolvConf {
  std::vector<Nameserver> nameservers;
  std::vector<std::string> search;
  /// RES_OPTIONS / options timeout: (seconds) converted to milliseconds.
  std::uint32_t timeout_ms = 5000;
  /// options attempts: (number of tries per nameserver).
  std::uint32_t attempts = 2;
};

/// Parses the content of a resolv.conf file.
[[nodiscard]] dojio::Result<ResolvConf> parse_resolv_conf(std::string_view text);

/// Reads and parses a resolv.conf file (default "/etc/resolv.conf") through
/// direct-style dojio::effio file I/O. Must be called from inside a fiber.
/// Fails with IoError{-ENOENT} when the file cannot be opened.
[[nodiscard]] dojio::Result<ResolvConf> load_resolv_conf(std::string_view path = "/etc/resolv.conf");

} // namespace kiwaii::dns
