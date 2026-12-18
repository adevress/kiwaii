// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Internal DNS helpers shared between dns::Client and dns::Resolver.

#include <cerrno>
#include <chrono>
#include <string>
#include <vector>

#include <dojio/result.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/dns/client.hpp>
#include <kiwaii/dns/resolv_conf.hpp>

namespace kiwaii::dns::detail {

/// Populates client.nameservers / timeout / attempts (and optionally search
/// domains) from /etc/resolv.conf when client.nameservers is empty.
[[nodiscard]] inline dojio::Result<void> hydrate_from_resolv_conf(ClientOptions& client,
                                                                  std::vector<std::string>* search = nullptr) {
  if (client.nameservers.empty()) {
    auto conf = load_resolv_conf();
    if (!conf.has_value()) {
      return tl::unexpected(conf.error());
    }
    for (const auto& nameserver : conf->nameservers) {
      if (auto ipv4 = dojio::Ipv4Endpoint::parse(nameserver.address, nameserver.port); ipv4.has_value()) {
        client.nameservers.emplace_back(*ipv4);
        continue;
      }
      if (auto ipv6 = dojio::Ipv6Endpoint::parse(nameserver.address, nameserver.port); ipv6.has_value()) {
        client.nameservers.emplace_back(*ipv6);
      }
    }
    if (search != nullptr && search->empty()) {
      *search = conf->search;
    }
    client.timeout = std::chrono::milliseconds{conf->timeout_ms};
    client.attempts = conf->attempts;
  }
  if (client.nameservers.empty()) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTSUP}});
  }
  return {};
}

} // namespace kiwaii::dns::detail
