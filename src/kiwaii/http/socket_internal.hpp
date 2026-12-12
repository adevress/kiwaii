#pragma once

/// Socket helpers shared by the HTTP client and server.

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#include <cstdint>

namespace kiwaii::http::detail {

/// Sets (or clears) TCP_NODELAY on a TCP socket. Nagle's algorithm interacts
/// badly with delayed ACKs on small HTTP messages: a burst of pipelined
/// responses can stall ~40 ms waiting for an ACK before the next small segment
/// is sent. kiwaii disables Nagle by default on both sides. Returns true on
/// success.
inline bool set_tcp_nodelay(std::int32_t fd, bool enabled) {
  const std::int32_t value = enabled ? 1 : 0;
  return ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, static_cast<socklen_t>(sizeof(value))) ==
         0; // C API boundary
}

} // namespace kiwaii::http::detail
