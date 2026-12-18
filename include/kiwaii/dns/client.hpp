// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Direct-style DNS transport client built on dojio::effio.
///
/// A Client queries an explicit set of nameservers over UDP, retries per
/// options, and falls back to DNS over TCP when the UDP response is truncated
/// (RFC 1035 section 4.2.2). Every socket operation suspends the calling fiber
/// through dojio::effio: there is no callback and no blocking syscall.
///
/// The calling thread must already run inside a dojio::effio fiber (for
/// example under dojio::effio::run(...)).

#include <chrono>
#include <cstdint>
#include <memory>
#include <string_view>
#include <vector>

#include <dojio/result.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/dns/message.hpp>

namespace kiwaii::dns {

/// Tunables of a DNS transport Client.
struct ClientOptions {
  /// Nameservers to query, in order. Empty means: load them from
  /// /etc/resolv.conf (asynchronously, through dojio::effio).
  std::vector<dojio::IpEndpoint> nameservers;
  /// Timeout of one UDP or TCP attempt. Must be strictly positive.
  std::chrono::milliseconds timeout{2000};
  /// Number of attempts per nameserver before moving to the next one.
  std::uint32_t attempts = 2;
  /// Size of the UDP receive buffer (the EDNS0 / no-EDNS limit).
  std::uint32_t max_udp_response = 4096;
  /// Maximum accepted length of a TCP DNS message.
  std::uint32_t max_tcp_response = 65535;
  /// Set the RD (recursion desired) bit on the queries.
  bool recursion_desired = true;
  /// Randomize the letter case of the query name (RFC 5452 section 9.2, "0x20"
  /// encoding) and require the response to echo that exact capitalization.
  /// Adds 0x20 case entropy to the 16-bit id and ephemeral source port against
  /// off-path spoofing. Disable only if a server is known to normalize the
  /// case of the echoed question (some do), which would make queries fail.
  bool case_randomization = true;
  /// Total deadline for one query(), across all nameservers, attempts and TCP
  /// fallbacks. Non-positive values disable it. timeout remains a per-attempt
  /// limit. An outer HTTP or resolver operation may impose an additional
  /// earlier deadline.
  std::chrono::milliseconds total_timeout{30000};
};

/// Direct-style DNS transport client. Move-only, single-fiber (one instance
/// must not be used concurrently by several fibers).
class Client {
public:
  /// Builds a client. When options.nameservers is empty, /etc/resolv.conf is
  /// read through dojio::effio file I/O, so this must be called from a fiber.
  /// In that case the resolv.conf timeout/attempts values replace the ones
  /// passed in options.
  [[nodiscard]] static dojio::Result<Client> create(ClientOptions options = {});

  Client(Client&& other) noexcept;
  Client& operator=(Client&& other) noexcept;
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;
  ~Client();

  /// True when the client owns a usable configuration.
  [[nodiscard]] bool valid() const noexcept;

  /// The options this client was created with.
  [[nodiscard]] const ClientOptions& options() const noexcept;

  /// Queries the configured nameservers for name / type / class. Tries each
  /// attempt on each nameserver, falls back to TCP on a truncated UDP answer,
  /// and validates the response id and echoed question (including its
  /// randomized capitalization when options.case_randomization is set). Every
  /// UDP/TCP attempt gets a fresh transaction ID and question capitalization.
  /// Randomness uses a SipHash-2-4 counter generator seeded lazily from
  /// getrandom(2) (with std::random_device fallback)
  /// std::random_device; an entropy initialization failure returns -EIO.
  [[nodiscard]] dojio::Result<Message> query(std::string_view name, RecordType type,
                                             RecordClass klass = RecordClass::In);

private:
  [[nodiscard]] dojio::Result<Message> query_impl(std::string_view name, RecordType type, RecordClass klass);

  struct Impl;
  explicit Client(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

} // namespace kiwaii::dns
