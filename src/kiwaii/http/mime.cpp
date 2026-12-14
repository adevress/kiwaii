#include <kiwaii/http/mime.hpp>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

#include <fmt/format.h>

#include <sys/stat.h>
#include <unistd.h>

namespace kiwaii::http {

namespace {

/// ASCII case-insensitive equality of two tokens.
[[nodiscard]] bool iequals(std::string_view left, std::string_view right) {
  if (left.size() != right.size()) {
    return false;
  }
  for (std::uint64_t i = 0; i < static_cast<std::uint64_t>(left.size()); i += 1) {
    char a = left[static_cast<std::uint64_t>(i)];
    char b = right[static_cast<std::uint64_t>(i)];
    if (a >= 'A' && a <= 'Z') {
      a = static_cast<char>(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
      b = static_cast<char>(b - 'A' + 'a');
    }
    if (a != b) {
      return false;
    }
  }
  return true;
}

/// Media type of an extension (without the leading dot), matched case-insensitively.
[[nodiscard]] std::string_view mime_type_for_extension(std::string_view extension) {
  // text
  if (iequals(extension, "html") || iequals(extension, "htm")) {
    return "text/html; charset=utf-8";
  }
  if (iequals(extension, "css")) {
    return "text/css; charset=utf-8";
  }
  if (iequals(extension, "js") || iequals(extension, "mjs")) {
    return "text/javascript; charset=utf-8";
  }
  if (iequals(extension, "txt") || iequals(extension, "log")) {
    return "text/plain; charset=utf-8";
  }
  if (iequals(extension, "md") || iequals(extension, "markdown")) {
    return "text/markdown; charset=utf-8";
  }
  if (iequals(extension, "csv")) {
    return "text/csv; charset=utf-8";
  }
  if (iequals(extension, "xml")) {
    return "application/xml";
  }
  // structured data and documents
  if (iequals(extension, "json")) {
    return "application/json";
  }
  if (iequals(extension, "pdf")) {
    return "application/pdf";
  }
  if (iequals(extension, "wasm")) {
    return "application/wasm";
  }
  if (iequals(extension, "zip")) {
    return "application/zip";
  }
  if (iequals(extension, "gz")) {
    return "application/gzip";
  }
  if (iequals(extension, "tar")) {
    return "application/x-tar";
  }
  // images
  if (iequals(extension, "png")) {
    return "image/png";
  }
  if (iequals(extension, "jpg") || iequals(extension, "jpeg")) {
    return "image/jpeg";
  }
  if (iequals(extension, "gif")) {
    return "image/gif";
  }
  if (iequals(extension, "svg")) {
    return "image/svg+xml";
  }
  if (iequals(extension, "webp")) {
    return "image/webp";
  }
  if (iequals(extension, "bmp")) {
    return "image/bmp";
  }
  if (iequals(extension, "ico")) {
    return "image/vnd.microsoft.icon";
  }
  // audio / video
  if (iequals(extension, "mp3")) {
    return "audio/mpeg";
  }
  if (iequals(extension, "ogg")) {
    return "audio/ogg";
  }
  if (iequals(extension, "wav")) {
    return "audio/wav";
  }
  if (iequals(extension, "mp4")) {
    return "video/mp4";
  }
  if (iequals(extension, "webm")) {
    return "video/webm";
  }
  // fonts
  if (iequals(extension, "woff")) {
    return "font/woff";
  }
  if (iequals(extension, "woff2")) {
    return "font/woff2";
  }
  if (iequals(extension, "ttf")) {
    return "font/ttf";
  }
  if (iequals(extension, "otf")) {
    return "font/otf";
  }
  return "application/octet-stream";
}

/// The extension of a name (the text after the last dot of its basename), or an
/// empty view when the name has none. A leading dot (a hidden file) is not an
/// extension, and a dot in a parent directory does not count.
[[nodiscard]] std::string_view extension_of(std::string_view name) {
  const std::uint64_t separator = static_cast<std::uint64_t>(name.rfind('/'));
  std::string_view basename = name;
  if (separator != static_cast<std::uint64_t>(std::string_view::npos)) {
    basename = name.substr(static_cast<std::uint64_t>(separator + 1));
  }
  const std::uint64_t dot = static_cast<std::uint64_t>(basename.rfind('.'));
  if (dot == static_cast<std::uint64_t>(std::string_view::npos) || dot == 0) {
    return {};
  }
  return basename.substr(static_cast<std::uint64_t>(dot + 1));
}

} // namespace

std::string_view mime_type(std::string_view name) {
  const std::string_view extension = extension_of(name);
  if (extension.empty()) {
    return "application/octet-stream";
  }
  return mime_type_for_extension(extension);
}

std::string_view mime_type(dojio::FileDescriptor fd) {
  if (!fd) {
    return "application/octet-stream";
  }
  struct stat info {};
  if (::fstat(fd.value(), &info) == 0 && S_ISDIR(info.st_mode)) { // C API boundary
    return "inode/directory";
  }
  // resolve the descriptor's path through the procfs symbolic link
  const std::string link = fmt::format("/proc/self/fd/{}", fd.value());
  std::array<char, 4096> buffer{};
  const ssize_t length = ::readlink(link.c_str(), buffer.data(), buffer.size()); // C API boundary
  if (length <= 0 || static_cast<std::uint64_t>(length) >= static_cast<std::uint64_t>(buffer.size())) {
    return "application/octet-stream"; // unreadable, or truncated (a path longer than the buffer)
  }
  std::string_view resolved{buffer.data(), static_cast<std::uint64_t>(length)};
  // an unlinked-but-open file resolves as "<path> (deleted)": drop the suffix
  constexpr std::string_view deleted_suffix = " (deleted)";
  if (resolved.size() > deleted_suffix.size() &&
      resolved.substr(resolved.size() - deleted_suffix.size()) == deleted_suffix) {
    resolved.remove_suffix(deleted_suffix.size());
  }
  return mime_type(resolved);
}

} // namespace kiwaii::http
