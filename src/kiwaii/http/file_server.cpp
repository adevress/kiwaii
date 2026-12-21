#include <kiwaii/http/file_server.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/fs.hpp>
#include <kiwaii/http/escape.hpp>
#include <kiwaii/http/mime.hpp>

namespace kiwaii::http {

namespace {

namespace fs = kiwaii::fs;

constexpr std::int32_t k_root_flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;

http::Status status_for_open_error(const dojio::ErrorCode& error) {
  if (std::holds_alternative<dojio::IoError>(error)) {
    switch (std::get<dojio::IoError>(error).value) {
    case -ENOENT:
    case -ENOTDIR:
      return http::Status::NotFound;
    case -EACCES:
    case -EPERM:
    case -ELOOP:
      return http::Status::Forbidden;
    case -ENAMETOOLONG:
      return http::Status::UriTooLong;
    case -EMFILE:
    case -ENFILE:
      return http::Status::ServiceUnavailable;
    default:
      return http::Status::InternalServerError;
    }
  }
  return http::Status::InternalServerError;
}

http::ServerResponseBuilder text_response(http::Status status, std::string_view body,
                                          std::pmr::memory_resource* resource) {
  return http::ServerResponseBuilder::text(status, body, "text/plain; charset=utf-8", resource);
}

/// Streams an open regular file as the response body; ownership of fd moves
/// to the response.
http::ServerResponseBuilder file_response(dojio::FileDescriptor fd, std::string_view name, std::uint64_t size,
                                          std::pmr::memory_resource* resource) {
  http::ServerResponseBuilder response{resource};
  response.headers.set(http::header_names::content_type, http::mime_type(name));
  response.body.emplace<http::ServerResponseBuilder::FileBody>(http::ServerResponseBuilder::FileBody{fd, 0, size});
  response.headers.set(http::header_names::x_content_type_options, "nosniff");
  return response;
}

/// Rebuilds the full request URL path (mount prefix + remainder) for the
/// links of a directory listing.
std::string mount_url_path(std::string_view prefix, std::string_view sub_path) {
  std::string out;
  if (prefix == "/") {
    out = "/";
  } else {
    out.assign(prefix.data(), prefix.size());
    out += '/';
  }
  out.append(sub_path.data(), sub_path.size());
  return out;
}

std::string url_parent(std::string_view path) {
  std::string trimmed{path};
  while (trimmed.size() > 1 && trimmed.back() == '/') {
    trimmed.pop_back();
  }
  const std::uint64_t slash = static_cast<std::uint64_t>(trimmed.rfind('/'));
  if (slash == static_cast<std::uint64_t>(std::string::npos) || slash == 0) {
    return "/";
  }
  return trimmed.substr(0, static_cast<std::uint64_t>(slash + 1));
}

struct ListingEntry {
  std::string name;
  bool is_directory = false;
};

/// HTML listing of an already-confined open directory descriptor: no path
/// re-resolution, every name is escaped at the output boundary.
http::ServerResponseBuilder list_directory(dojio::FileDescriptor directory, std::string_view url_path,
                                           const FileServerOptions& options) {
  auto generator = dojio::effio::opendir_generator(directory, ".");
  if (!generator.has_value()) {
    return text_response(http::Status::InternalServerError, "listing error\n", options.resource);
  }
  std::vector<ListingEntry> entries;
  bool truncated = false;
  for (const auto& item : *generator) {
    if (!item.entry.has_value()) {
      return text_response(http::Status::InternalServerError, "listing error\n", options.resource);
    }
    const dojio::DirEntry& entry = *item.entry;
    if (entry.name.empty() || entry.name.front() == '.') {
      continue;
    }
    if (static_cast<std::uint64_t>(entries.size()) >= options.max_listing_entries) {
      truncated = true;
      break;
    }
    entries.push_back(ListingEntry{std::string{entry.name}, entry.type == dojio::DirEntryType::Directory});
  }
  std::sort(entries.begin(), entries.end(),
            [](const ListingEntry& left, const ListingEntry& right) { return left.name < right.name; });

  std::pmr::string base{options.resource};
  base.assign(url_path.data(), url_path.size());
  if (base.empty() || base.back() != '/') {
    base += '/';
  }
  std::pmr::string html{options.resource};
  html += "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Index of ";
  http::append_html_escaped(html, url_path);
  html += "</title>\n</head>\n<body>\n<h1>Index of ";
  http::append_html_escaped(html, url_path);
  html += "</h1>\n<hr>\n<ul>\n";
  if (truncated) {
    html += "<li><em>listing truncated</em></li>\n";
  }
  if (!url_path.empty() && url_path != "/") {
    html += "<li><a href=\"";
    http::append_html_escaped(html, url_parent(url_path));
    html += "\">../</a></li>\n";
  }
  for (const ListingEntry& entry : entries) {
    html += "<li><a href=\"";
    http::append_html_escaped(html, base);
    http::append_percent_encoded(html, entry.name);
    if (entry.is_directory) {
      html += '/';
    }
    html += "\">";
    http::append_html_escaped(html, entry.name);
    if (entry.is_directory) {
      html += '/';
    }
    html += "</a></li>\n";
  }
  html += "</ul>\n<hr>\n</body>\n</html>\n";
  http::ServerResponseBuilder response{options.resource};
  response.status = http::Status::Ok;
  response.headers.set(http::header_names::content_type, "text/html; charset=utf-8");
  response.headers.set(http::header_names::x_content_type_options, "nosniff");
  response.body = std::move(html);
  return response;
}

} // namespace

dojio::Result<FileServerDispatcher> FileServerDispatcher::create(std::string_view directory, std::string_view prefix,
                                                                 FileServerOptions options) {
  if (prefix.empty() || prefix.front() != '/') {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  auto opened = dojio::effio::open(directory, k_root_flags);
  if (!opened.has_value()) {
    return tl::unexpected(opened.error());
  }
  std::string normalized{prefix};
  while (normalized.size() > 1 && normalized.back() == '/') {
    normalized.pop_back();
  }
  return FileServerDispatcher{opened->fd, std::move(normalized), std::move(options)};
}

FileServerDispatcher::FileServerDispatcher(FileServerDispatcher&& other) noexcept
    : root_(std::exchange(other.root_, dojio::FileDescriptor{-1})), prefix_(std::move(other.prefix_)),
      options_(std::move(other.options_)) {}

FileServerDispatcher& FileServerDispatcher::operator=(FileServerDispatcher&& other) noexcept {
  if (this != &other) {
    if (root_) {
      ::close(root_.value()); // C API boundary: plain descriptor, valid outside a fiber
    }
    root_ = std::exchange(other.root_, dojio::FileDescriptor{-1});
    prefix_ = std::move(other.prefix_);
    options_ = std::move(other.options_);
  }
  return *this;
}

FileServerDispatcher::~FileServerDispatcher() {
  if (root_) {
    ::close(root_.value()); // C API boundary: plain descriptor, valid outside a fiber
  }
}

dojio::Result<ServerResponseBuilder> FileServerDispatcher::handle(const Request& request,
                                                                  std::string_view sub_path) const {
  if (request.method != Method::Get && request.method != Method::Head) {
    ServerResponseBuilder response = text_response(Status::MethodNotAllowed, "method not allowed\n", options_.resource);
    response.headers.set(header_names::allow, "GET, HEAD");
    return response;
  }
  const std::optional<std::string> relative = fs::safe_relative_path(sub_path);
  if (!relative.has_value()) {
    return text_response(Status::Forbidden, "forbidden\n", options_.resource);
  }
  auto opened = fs::open_beneath(root_, *relative);
  if (!opened.has_value()) {
    return text_response(status_for_open_error(opened.error()), "not found\n", options_.resource);
  }
  const dojio::FileDescriptor fd = *opened;
  auto info = dojio::effio::fstat(fd);
  if (!info.has_value()) {
    static_cast<void>(dojio::effio::close(fd));
    return text_response(Status::InternalServerError, "stat error\n", options_.resource);
  }
  if (S_ISDIR(info->st_mode)) {
    if (!options_.index_file.empty()) {
      const std::string index_path = relative->empty() ? options_.index_file : *relative + "/" + options_.index_file;
      auto index = fs::open_beneath(root_, index_path);
      if (index.has_value()) {
        const dojio::FileDescriptor index_fd = *index;
        auto index_info = dojio::effio::fstat(index_fd);
        if (index_info.has_value() && S_ISREG(index_info->st_mode)) {
          static_cast<void>(dojio::effio::close(fd));
          return file_response(index_fd, index_path, static_cast<std::uint64_t>(index_info->st_size),
                               options_.resource);
        }
        static_cast<void>(dojio::effio::close(index_fd));
      }
    }
    if (options_.directory_listing) {
      ServerResponseBuilder listing = list_directory(fd, mount_url_path(prefix_, sub_path), options_);
      static_cast<void>(dojio::effio::close(fd));
      return listing;
    }
    static_cast<void>(dojio::effio::close(fd));
    return text_response(Status::NotFound, "not found\n", options_.resource);
  }
  if (!S_ISREG(info->st_mode)) {
    static_cast<void>(dojio::effio::close(fd));
    return text_response(Status::Forbidden, "forbidden\n", options_.resource);
  }
  return file_response(fd, *relative, static_cast<std::uint64_t>(info->st_size), options_.resource);
}

} // namespace kiwaii::http
