// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/dns/name.hpp>

#include <cerrno>

namespace kiwaii::dns {

namespace {

/// Maximum number of compression pointers followed before giving up (loop guard).
constexpr std::uint32_t max_pointer_hops = 128;

constexpr char to_ascii_lower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; }

constexpr bool is_printable_label_byte(std::uint8_t byte) noexcept { return byte > 0x20U && byte < 0x7FU; }

} // namespace

std::string normalize_name(std::string_view name) {
  std::string out;
  out.reserve(name.size());
  for (const char c : name) {
    out.push_back(to_ascii_lower(c));
  }
  // a single trailing dot denotes the root and is not part of the labels
  if (out.size() > 1 && out.back() == '.') {
    out.pop_back();
  }
  return out;
}

bool is_valid_name(std::string_view name) {
  if (name.empty()) {
    return false;
  }
  if (name == ".") {
    return true; // the root
  }
  // strip one trailing dot
  if (name.back() == '.') {
    name.remove_suffix(1);
  }
  if (name.empty()) {
    return false;
  }
  std::uint64_t wire_length = 1; // terminating root label
  std::uint64_t label_length = 0;
  for (const char c : name) {
    if (c == '.') {
      if (label_length == 0 || label_length > max_label_length) {
        return false; // empty or oversized label
      }
      wire_length += label_length + 1;
      label_length = 0;
    } else {
      if (!is_printable_label_byte(static_cast<std::uint8_t>(c))) {
        return false; // labels are printable ASCII in presentation format
      }
      label_length += 1;
    }
  }
  if (label_length == 0 || label_length > max_label_length) {
    return false;
  }
  wire_length += label_length + 1;
  return wire_length <= max_name_length;
}

dojio::Result<std::vector<std::uint8_t>> encode_name(std::string_view name) {
  std::vector<std::uint8_t> out;
  if (name.empty() || name == ".") {
    out.push_back(0); // root
    return out;
  }
  if (name.back() == '.') {
    name.remove_suffix(1);
  }
  if (name.empty() || static_cast<std::uint64_t>(name.size()) + 2U > max_name_length) {
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  std::uint64_t label_length = 0;
  std::uint64_t label_start = 0;
  // reserve the first length byte lazily: push labels as they complete
  for (std::uint64_t i = 0; i <= static_cast<std::uint64_t>(name.size()); i += 1) {
    if (i == static_cast<std::uint64_t>(name.size()) || name[static_cast<std::size_t>(i)] == '.') {
      if (label_length == 0 || label_length > max_label_length) {
        return tl::unexpected(dojio::IoError{-EINVAL});
      }
      out.push_back(static_cast<std::uint8_t>(label_length));
      for (std::uint64_t j = 0; j < label_length; j += 1) {
        const auto byte = static_cast<std::uint8_t>(name[static_cast<std::size_t>(label_start + j)]);
        if (!is_printable_label_byte(byte)) {
          return tl::unexpected(dojio::IoError{-EINVAL});
        }
        out.push_back(byte);
      }
      label_length = 0;
      label_start = i + 1;
    } else {
      label_length += 1;
      if (label_length > max_label_length) {
        return tl::unexpected(dojio::IoError{-EINVAL});
      }
    }
  }
  out.push_back(0); // terminating root label
  if (out.size() > max_name_length) {
    return tl::unexpected(dojio::IoError{-EINVAL});
  }
  return out;
}

dojio::Result<std::string> decode_name(std::span<const std::uint8_t> message, std::uint64_t& offset) {
  std::string out;
  std::uint64_t pos = offset;
  std::uint64_t resume = 0; // offset to resume at after the first pointer
  bool jumped = false;
  std::uint32_t hops = 0;
  std::uint64_t total = 1; // account for the terminating root label (RFC 1035 section 2.3.4)

  for (;;) {
    if (pos >= message.size()) {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
    const std::uint8_t length = message[static_cast<std::size_t>(pos)];
    if ((length & 0xC0) == 0xC0) {
      // compression pointer: 14-bit offset into the message
      if (pos + 1 >= message.size()) {
        return tl::unexpected(dojio::IoError{-EBADMSG});
      }
      const std::uint64_t target = (static_cast<std::uint64_t>(length & 0x3F) << 8) |
                                   static_cast<std::uint64_t>(message[static_cast<std::size_t>(pos + 1)]);
      if (!jumped) {
        resume = pos + 2;
        jumped = true;
      }
      // a pointer must point strictly backwards (RFC 1035 section 4.1.4); this
      // also guarantees termination together with the hop counter
      if (target >= pos) {
        return tl::unexpected(dojio::IoError{-EBADMSG});
      }
      hops += 1;
      if (hops > max_pointer_hops) {
        return tl::unexpected(dojio::IoError{-EBADMSG});
      }
      pos = target;
      continue;
    }
    if ((length & 0xC0) != 0) {
      return tl::unexpected(dojio::IoError{-EBADMSG}); // reserved label type
    }
    pos += 1;
    if (length == 0) {
      break; // root label terminates the name
    }
    if (pos + length > message.size()) {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
    total += static_cast<std::uint64_t>(length) + 1;
    if (total > max_name_length) {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
    if (!out.empty()) {
      out.push_back('.');
    }
    for (std::uint8_t i = 0; i < length; i += 1) {
      const auto byte = message[static_cast<std::size_t>(pos + i)];
      // Reject control bytes, non-ASCII, and unescaped '.' / '\\' inside labels
      // to prevent domain label-boundary spoofing in presentation form.
      if (!is_printable_label_byte(byte) || byte == '.' || byte == '\\') {
        return tl::unexpected(dojio::IoError{-EBADMSG});
      }
      out.push_back(static_cast<char>(byte));
    }
    pos += length;
  }

  offset = jumped ? resume : pos;
  return out;
}

dojio::Result<std::string> wire_to_presentation(std::span<const std::uint8_t> wire) {
  std::uint64_t offset = 0;
  auto name = decode_name(wire, offset);
  if (!name.has_value()) {
    return tl::unexpected(name.error());
  }
  if (offset != static_cast<std::uint64_t>(wire.size())) {
    return tl::unexpected(dojio::IoError{-EBADMSG});
  }
  return name;
}

} // namespace kiwaii::dns
