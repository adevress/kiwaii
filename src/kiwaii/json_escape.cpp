// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <kiwaii/json_escape.hpp>

#include <cstddef>
#include <cstdint>

namespace kiwaii {

std::string escape_json_string(std::string_view input) {
  static constexpr std::string_view hex = "0123456789abcdef";
  std::string out;
  out.reserve(input.size() + 8);
  for (const char c : input) {
    switch (c) {
    case '"':
      out += "\\\"";
      break;
    case '\\':
      out += "\\\\";
      break;
    case '\b':
      out += "\\b";
      break;
    case '\f':
      out += "\\f";
      break;
    case '\n':
      out += "\\n";
      break;
    case '\r':
      out += "\\r";
      break;
    case '\t':
      out += "\\t";
      break;
    default: {
      const auto u = static_cast<std::uint32_t>(static_cast<unsigned char>(c));
      if (u < 0x20U) {
        out += "\\u00";
        out += hex[static_cast<std::size_t>((u >> 4U) & 0x0FU)];
        out += hex[static_cast<std::size_t>(u & 0x0FU)];
      } else {
        out.push_back(c);
      }
      break;
    }
    }
  }
  return out;
}

std::string quote_json(std::string_view input) {
  std::string out;
  out.reserve(input.size() + 2);
  out.push_back('"');
  out += escape_json_string(input);
  out.push_back('"');
  return out;
}

} // namespace kiwaii
