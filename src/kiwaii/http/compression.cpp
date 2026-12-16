#include <kiwaii/http/compression.hpp>

#include <algorithm>
#include <bitset>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <limits>
#include <vector>

#include <zlib.h>

namespace kiwaii::http {

namespace {

[[nodiscard]] bool iequals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::uint64_t i = 0; i < static_cast<std::uint64_t>(a.size()); i += 1) {
    auto ca = static_cast<unsigned char>(a[static_cast<std::size_t>(i)]);
    auto cb = static_cast<unsigned char>(b[static_cast<std::size_t>(i)]);
    if (ca >= 'A' && ca <= 'Z') {
      ca = static_cast<unsigned char>(ca + ('a' - 'A'));
    }
    if (cb >= 'A' && cb <= 'Z') {
      cb = static_cast<unsigned char>(cb + ('a' - 'A'));
    }
    if (ca != cb) {
      return false;
    }
  }
  return true;
}

/// RAII wrapper around a z_stream.
class ZStream {
public:
  ZStream() = default;
  ~ZStream() {
    if (!inited()) {
      return;
    }
    if (deflate_mode()) {
      deflateEnd(&zs_); // C API boundary
    } else {
      inflateEnd(&zs_); // C API boundary
    }
  }
  ZStream(const ZStream&) = delete;
  ZStream& operator=(const ZStream&) = delete;

  /// init for compression (window_bits > 0 selects the wrapper) or decompression.
  [[nodiscard]] bool init_deflate(std::int32_t level, std::int32_t window_bits) {
    std::memset(&zs_, 0, sizeof(zs_));
    if (deflateInit2(&zs_, level, Z_DEFLATED, window_bits, 8, Z_DEFAULT_STRATEGY) != Z_OK) { // C API boundary
      return false;
    }
    set_inited(true);
    set_deflate_mode(true);
    return true;
  }
  [[nodiscard]] bool init_inflate(std::int32_t window_bits) {
    std::memset(&zs_, 0, sizeof(zs_));
    if (inflateInit2(&zs_, window_bits) != Z_OK) { // C API boundary
      return false;
    }
    set_inited(true);
    return true;
  }

  z_stream& get() { return zs_; }

private:
  /// Flag bit positions packed in a std::bitset (no multiple bool members).
  static constexpr std::size_t k_inited = 0;
  static constexpr std::size_t k_deflate_mode = 1;
  using Flags = std::bitset<2>;

  [[nodiscard]] bool inited() const noexcept { return flags_.test(k_inited); }
  void set_inited(bool value) noexcept { flags_.set(k_inited, value); }
  [[nodiscard]] bool deflate_mode() const noexcept { return flags_.test(k_deflate_mode); }
  void set_deflate_mode(bool value) noexcept { flags_.set(k_deflate_mode, value); }

  z_stream zs_{};
  Flags flags_{};
};

/// Streaming compression with bounded chunks (avoids 32-bit zlib uInt
/// truncation and upfront deflateBound over-allocation when max_output is set).
dojio::Result<std::string> compress_once(std::string_view data, std::int32_t level, std::int32_t window_bits,
                                         std::uint64_t max_output) {
  ZStream zs;
  if (!zs.init_deflate(level, window_bits)) {
    return tl::unexpected(dojio::IoError{-ENOMEM});
  }
  z_stream& s = zs.get();
  constexpr std::uint64_t k_max_uInt = static_cast<std::uint64_t>(std::numeric_limits<uInt>::max());
  constexpr std::uint64_t k_chunk = 64 * 1024;
  const std::uint64_t allowed = (max_output == 0 || max_output == UINT64_MAX) ? UINT64_MAX : max_output + 1;
  std::string out;
  std::uint64_t in_offset = 0;
  const std::uint64_t total_in = static_cast<std::uint64_t>(data.size());
  std::uint64_t produced = 0;
  int ret = Z_OK;
  for (;;) {
    if (s.avail_in == 0 && in_offset < total_in) {
      const std::uint64_t take_in = std::min<std::uint64_t>(total_in - in_offset, k_max_uInt);
      s.next_in =
          reinterpret_cast<Bytef*>(const_cast<char*>(data.data() + static_cast<std::size_t>(in_offset))); // C API
      s.avail_in = static_cast<uInt>(take_in);                                                            // C API
      in_offset += take_in;
    }
    if (produced >= allowed) {
      return tl::unexpected(dojio::IoError{-EFBIG});
    }
    const std::uint64_t want = std::min<std::uint64_t>(k_chunk, allowed - produced);
    out.resize(static_cast<std::size_t>(produced + want));
    s.next_out = reinterpret_cast<Bytef*>(out.data() + static_cast<std::size_t>(produced)); // C API boundary
    s.avail_out = static_cast<uInt>(want);                                                  // C API boundary
    const int flush = (in_offset >= total_in) ? Z_FINISH : Z_NO_FLUSH;
    ret = deflate(&s, flush); // C API boundary
    produced += want - static_cast<std::uint64_t>(s.avail_out);
    if (max_output != 0 && produced > max_output) {
      return tl::unexpected(dojio::IoError{-EFBIG});
    }
    if (ret == Z_STREAM_END) {
      out.resize(static_cast<std::size_t>(produced));
      return out;
    }
    if (ret != Z_OK && ret != Z_BUF_ERROR) {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
  }
}

/// Streaming decompression with a raw-deflate fallback; window_bits -15 = raw.
dojio::Result<std::string> decompress_stream(std::string_view data, std::int32_t window_bits, bool allow_raw_fallback,
                                             std::uint64_t max_output) {
  constexpr std::uint64_t k_max_uInt = static_cast<std::uint64_t>(std::numeric_limits<uInt>::max());
  constexpr std::uint64_t k_chunk = 64 * 1024;
  constexpr std::uint32_t k_max_gzip_members = 16;
  const std::uint64_t allowed = (max_output == 0 || max_output == UINT64_MAX) ? UINT64_MAX : max_output + 1;

  for (std::int32_t attempt = 0; attempt < (allow_raw_fallback ? 2 : 1); attempt += 1) {
    const std::int32_t wb = attempt == 0 ? window_bits : -15;
    ZStream zs;
    if (!zs.init_inflate(wb)) {
      return tl::unexpected(dojio::IoError{-ENOMEM});
    }
    z_stream& s = zs.get();
    std::string out;
    std::uint64_t in_offset = 0;
    const std::uint64_t total_in = static_cast<std::uint64_t>(data.size());
    std::uint64_t produced = 0;
    std::uint32_t members = 0;
    int ret = Z_OK;
    for (;;) {
      if (s.avail_in == 0 && in_offset < total_in) {
        const std::uint64_t take_in = std::min<std::uint64_t>(total_in - in_offset, k_max_uInt);
        s.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(data.data() + static_cast<std::size_t>(in_offset)));
        s.avail_in = static_cast<uInt>(take_in);
        in_offset += take_in;
      }
      if (produced >= allowed) {
        return tl::unexpected(dojio::IoError{-EFBIG});
      }
      const std::uint64_t want = std::min<std::uint64_t>(k_chunk, allowed - produced);
      out.resize(static_cast<std::size_t>(produced + want));
      s.next_out = reinterpret_cast<Bytef*>(out.data() + static_cast<std::size_t>(produced)); // C API boundary
      s.avail_out = static_cast<uInt>(want);                                                  // C API boundary
      ret = inflate(&s, Z_NO_FLUSH);                                                          // C API boundary
      produced += want - static_cast<std::uint64_t>(s.avail_out);
      if (max_output != 0 && produced > max_output) {
        return tl::unexpected(dojio::IoError{-EFBIG});
      }
      if (ret == Z_STREAM_END) {
        const bool has_more_input = (s.avail_in > 0 || in_offset < total_in);
        if (!has_more_input) {
          out.resize(static_cast<std::size_t>(produced));
          return out;
        }
        // For gzip streams (RFC 1952), support concatenated members up to a cap;
        // reject trailing garbage on deflate or excessive empty members.
        if (wb >= 15 + 16 && members + 1 < k_max_gzip_members) {
          members += 1;
          if (inflateReset(&s) != Z_OK) { // C API boundary
            ret = Z_DATA_ERROR;
            break;
          }
          continue;
        }
        ret = Z_DATA_ERROR; // unexpected trailing bytes / too many members
        break;
      }
      if (ret != Z_OK && ret != Z_BUF_ERROR) {
        break; // corrupt stream: try the fallback, if any
      }
      if (ret == Z_BUF_ERROR && s.avail_in == 0 && in_offset >= total_in) {
        break; // truncated stream
      }
    }
  }
  return tl::unexpected(dojio::IoError{-EBADMSG});
}

} // namespace

std::optional<Encoding> parse_encoding(std::string_view token) {
  // strip parameters ("gzip;q=..." is not a content coding token, but be lenient on a single token)
  const auto semi = token.find(';');
  const std::string_view name = token.substr(0, semi);
  if (iequals(name, "gzip")) {
    return Encoding::Gzip;
  }
  if (iequals(name, "x-gzip")) {
    return Encoding::XGzip;
  }
  if (iequals(name, "deflate")) {
    return Encoding::Deflate;
  }
  if (iequals(name, "identity")) {
    return Encoding::Identity;
  }
  return std::nullopt;
}

std::string_view to_string(Encoding encoding) {
  switch (encoding) {
  case Encoding::Gzip:
    return "gzip";
  case Encoding::XGzip:
    return "x-gzip";
  case Encoding::Deflate:
    return "deflate";
  case Encoding::Identity:
  default:
    return "identity";
  }
}

std::optional<Encoding> select_encoding(std::string_view accept_encoding) {
  if (accept_encoding.empty()) {
    return std::nullopt;
  }
  // parse the Accept-Encoding list (RFC 9110 section 12.5.3): coding[;q=value],
  // q defaults to 1; the wildcard "*" applies to codings not explicitly listed,
  // and an explicit q=0 excludes a coding even when the wildcard is present
  double q_gzip = 0.0;
  double q_deflate = 0.0;
  double q_wildcard = 0.0;
  bool wildcard_listed = false;
  bool gzip_listed = false;
  bool deflate_listed = false;
  std::uint64_t start = 0;
  const std::uint64_t n = static_cast<std::uint64_t>(accept_encoding.size());
  while (start <= n) {
    const auto comma = accept_encoding.find(',', static_cast<std::size_t>(start));
    const std::uint64_t end = comma == std::string_view::npos ? n : static_cast<std::uint64_t>(comma);
    std::string_view item =
        accept_encoding.substr(static_cast<std::size_t>(start), static_cast<std::size_t>(end - start));
    start = comma == std::string_view::npos ? n + 1 : static_cast<std::uint64_t>(comma) + 1;
    while (!item.empty() && (item.front() == ' ' || item.front() == '\t')) {
      item.remove_prefix(1);
    }
    while (!item.empty() && (item.back() == ' ' || item.back() == '\t')) {
      item.remove_suffix(1);
    }
    if (item.empty()) {
      continue;
    }
    double q = 1.0;
    std::string_view coding = item;
    const auto semi = item.find(';');
    if (semi != std::string_view::npos) {
      coding = item.substr(0, semi);
      std::string_view rest_params = item.substr(semi + 1);
      while (!rest_params.empty()) {
        const auto next_semi = rest_params.find(';');
        std::string_view param = next_semi == std::string_view::npos ? rest_params : rest_params.substr(0, next_semi);
        rest_params = next_semi == std::string_view::npos ? std::string_view{} : rest_params.substr(next_semi + 1);
        while (!param.empty() && (param.front() == ' ' || param.front() == '\t')) {
          param.remove_prefix(1);
        }
        while (!param.empty() && (param.back() == ' ' || param.back() == '\t')) {
          param.remove_suffix(1);
        }
        const auto eq = param.find('=');
        if (eq == std::string_view::npos) {
          continue;
        }
        std::string_view key = param.substr(0, eq);
        std::string_view val = param.substr(eq + 1);
        while (!key.empty() && (key.back() == ' ' || key.back() == '\t')) {
          key.remove_suffix(1);
        }
        while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
          val.remove_prefix(1);
        }
        if (iequals(key, "q")) {
          double parsed = 0.0;
          const auto* first = val.data();
          const auto* last = first + val.size();
          const auto [ptr, ec] = std::from_chars(first, last, parsed);
          if (ec == std::errc{} && ptr == last && parsed >= 0.0 && parsed <= 1.0) {
            q = parsed;
          } else {
            q = 0.0; // reject malformed q-value instead of defaulting to 1.0
          }
          break;
        }
      }
    }
    while (!coding.empty() && (coding.back() == ' ' || coding.back() == '\t')) {
      coding.remove_suffix(1);
    }
    if (iequals(coding, "*")) {
      wildcard_listed = true;
      q_wildcard = q;
    } else if (iequals(coding, "gzip") || iequals(coding, "x-gzip")) {
      gzip_listed = true;
      q_gzip = q;
    } else if (iequals(coding, "deflate")) {
      deflate_listed = true;
      q_deflate = q;
    }
    // identity and unknown codings are never selected for compression
  }
  const double eff_gzip = gzip_listed ? q_gzip : (wildcard_listed ? q_wildcard : 0.0);
  const double eff_deflate = deflate_listed ? q_deflate : (wildcard_listed ? q_wildcard : 0.0);
  if (eff_gzip <= 0.0 && eff_deflate <= 0.0) {
    return std::nullopt;
  }
  // prefer gzip on ties (smaller and more widely deployed)
  if (eff_gzip >= eff_deflate) {
    return Encoding::Gzip;
  }
  return Encoding::Deflate;
}

dojio::Result<std::string> gzip_compress(std::string_view data, std::int32_t level, std::uint64_t max_output) {
  return compress_once(data, level, 15 + 16, max_output);
}

dojio::Result<std::string> deflate_compress(std::string_view data, std::int32_t level, std::uint64_t max_output) {
  return compress_once(data, level, 15, max_output);
}

dojio::Result<std::string> gzip_decompress(std::string_view data, std::uint64_t max_output) {
  // 15+32 auto-detects zlib and gzip wrappers
  return decompress_stream(data, 15 + 32, false, max_output);
}

dojio::Result<std::string> deflate_decompress(std::string_view data, std::uint64_t max_output) {
  // Content-Encoding: deflate is a zlib stream, but raw deflate is deployed in the wild
  return decompress_stream(data, 15, true, max_output);
}

dojio::Result<std::string> compress(Encoding encoding, std::string_view data, std::int32_t level,
                                    std::uint64_t max_output) {
  switch (encoding) {
  case Encoding::Gzip:
  case Encoding::XGzip:
    return gzip_compress(data, level, max_output);
  case Encoding::Deflate:
    return deflate_compress(data, level, max_output);
  case Encoding::Identity:
  default: {
    if (max_output != 0 && static_cast<std::uint64_t>(data.size()) > max_output) {
      return tl::unexpected(dojio::IoError{-EFBIG});
    }
    return std::string{data};
  }
  }
}

dojio::Result<std::string> decompress(Encoding encoding, std::string_view data, std::uint64_t max_output) {
  switch (encoding) {
  case Encoding::Gzip:
  case Encoding::XGzip:
    return gzip_decompress(data, max_output);
  case Encoding::Deflate:
    return deflate_decompress(data, max_output);
  case Encoding::Identity:
  default: {
    if (max_output != 0 && static_cast<std::uint64_t>(data.size()) > max_output) {
      return tl::unexpected(dojio::IoError{-EFBIG});
    }
    return std::string{data};
  }
  }
}

} // namespace kiwaii::http
