#include <kiwaii/dns/resolv_conf.hpp>

#include <fcntl.h>

#include <cerrno>
#include <charconv>
#include <cstdint>
#include <string>
#include <vector>

#include <dojio/dojio.hpp>

#include "../net_io.hpp"

namespace kiwaii::dns {

namespace {

/// Splits a resolv.conf line into whitespace-separated views (zero per-token allocs).
std::vector<std::string_view> tokenize(std::string_view line) {
  std::vector<std::string_view> tokens;
  constexpr std::string_view k_ws = " \t\r";
  std::size_t pos = 0;
  while (pos < line.size()) {
    const std::size_t start = line.find_first_not_of(k_ws, pos);
    if (start == std::string_view::npos) {
      break;
    }
    const std::size_t end = line.find_first_of(k_ws, start);
    if (end == std::string_view::npos) {
      tokens.push_back(line.substr(start));
      break;
    }
    tokens.push_back(line.substr(start, end - start));
    pos = end;
  }
  return tokens;
}

[[nodiscard]] std::uint32_t parse_positive_u32(std::string_view value) noexcept {
  std::uint32_t out = 0;
  const auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), out, 10);
  if (ec != std::errc{} || ptr != value.data() + value.size()) {
    return 0;
  }
  return out;
}

void parse_option(std::string_view option, ResolvConf& out) {
  const auto colon = option.find(':');
  if (colon == std::string_view::npos) {
    return;
  }
  const std::string_view key = option.substr(0, colon);
  const std::string_view value = option.substr(colon + 1);
  if (key == "timeout") {
    // resolv.conf timeout is in seconds
    const std::uint32_t seconds = parse_positive_u32(value);
    if (seconds > 0) {
      out.timeout_ms = seconds * 1000U;
    }
  } else if (key == "attempts") {
    const std::uint32_t attempts = parse_positive_u32(value);
    if (attempts > 0) {
      out.attempts = attempts;
    }
  }
}

} // namespace

dojio::Result<ResolvConf> parse_resolv_conf(std::string_view text) {
  ResolvConf out;
  std::uint64_t pos = 0;
  while (pos <= static_cast<std::uint64_t>(text.size())) {
    const auto newline = text.find('\n', static_cast<std::size_t>(pos));
    const std::uint64_t end = newline == std::string_view::npos ? static_cast<std::uint64_t>(text.size())
                                                                : static_cast<std::uint64_t>(newline);
    std::string_view line = text.substr(static_cast<std::size_t>(pos), static_cast<std::size_t>(end - pos));
    // strip comments
    if (const auto comment = line.find_first_of("#;"); comment != std::string_view::npos) {
      line = line.substr(0, comment);
    }
    const auto tokens = tokenize(line);
    if (!tokens.empty()) {
      const std::string_view keyword = tokens.front();
      if (keyword == "nameserver" && tokens.size() >= 2) {
        // strip an optional "%zone" scope suffix from link-local IPv6 addresses
        std::string_view address = tokens[1];
        if (const auto percent = address.find('%'); percent != std::string_view::npos) {
          address = address.substr(0, percent);
        }
        out.nameservers.push_back(Nameserver{std::string{address}, 53});
      } else if (keyword == "search" && tokens.size() >= 2) {
        for (std::uint64_t i = 1; i < static_cast<std::uint64_t>(tokens.size()); i += 1) {
          out.search.emplace_back(tokens[static_cast<std::size_t>(i)]);
        }
      } else if (keyword == "domain" && tokens.size() >= 2) {
        out.search.emplace_back(tokens[1]);
      } else if (keyword == "options") {
        for (std::uint64_t i = 1; i < static_cast<std::uint64_t>(tokens.size()); i += 1) {
          parse_option(tokens[static_cast<std::size_t>(i)], out);
        }
      }
    }
    if (newline == std::string_view::npos) {
      break;
    }
    pos = end + 1;
  }
  return out;
}

dojio::Result<ResolvConf> load_resolv_conf(std::string_view path) {
  constexpr std::uint64_t max_config_size = 256 * 1024;
  auto opened = dojio::effio::open(std::string{path}, O_RDONLY | O_CLOEXEC);
  if (!opened.has_value()) {
    return tl::unexpected(dojio::IoError{-ENOENT});
  }
  const dojio::FileDescriptor fd = opened->fd;
  std::string content;
  std::vector<std::byte> chunk(4096);
  dojio::Result<ResolvConf> result = tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
  for (;;) {
    chunk.resize(4096);
    auto read = dojio::effio::read(fd, std::move(chunk));
    if (!read.has_value()) {
      result = tl::unexpected(read.error());
      break;
    }
    chunk = std::move(read->buffer);
    if (read->size == 0) {
      result = parse_resolv_conf(content);
      break;
    }
    content.append(reinterpret_cast<const char*>(chunk.data()), static_cast<std::size_t>(read->size));
    if (static_cast<std::uint64_t>(content.size()) > max_config_size) {
      result = tl::unexpected(dojio::ErrorCode{dojio::IoError{-EFBIG}});
      break;
    }
  }
  kiwaii::detail::close_fd(fd);
  return result;
}

} // namespace kiwaii::dns
