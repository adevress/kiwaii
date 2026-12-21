#pragma once

/// FileServerDispatcher: a ServerDispatcher (see dispatcher.hpp) that serves
/// the files of one directory over HTTP.
///
/// Created with FileServerDispatcher::create() (which opens the directory and
/// must be called from a dojio::effio fiber), then moved into
/// Router::mount(). Every file beneath the directory is then served by the
/// kiwaii HTTP server the router belongs to, under the mount prefix:
///
///   auto files = http::FileServerDispatcher::create("/srv/www", "/static");
///   router.mount(std::move(*files));
///
/// Requests are confined to the directory: the path remainder is resolved with
/// fs::safe_relative_path() and opened with fs::open_beneath(), so percent
/// encoded traversal, dot components, backslashes and symbolic links at any
/// component are rejected. Directories answer with their index file when one
/// is configured, with an HTML listing when directory_listing is enabled, and
/// 404 otherwise. Files are streamed through ServerResponseBuilder::FileBody.
///
/// The dispatcher owns the directory descriptor and closes it on destruction;
/// it must not be destroyed while requests it serves are still in flight.

#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>

#include <dojio/fd.hpp>
#include <dojio/result.hpp>

#include <kiwaii/http/dispatcher.hpp>
#include <kiwaii/http/message.hpp>

namespace kiwaii::http {

/// Tunables of a FileServerDispatcher.
struct FileServerOptions {
  /// Name of the index file served for a directory request, relative to that
  /// directory. Empty disables index file resolution.
  std::string index_file = "index.html";
  /// Serve an HTML listing for directories that have no index file. Off by
  /// default: a listing exposes the directory content to every client.
  bool directory_listing = false;
  /// Maximum number of entries emitted in one directory listing; beyond it the
  /// listing is truncated.
  std::uint64_t max_listing_entries = 10000;
  /// Upstream memory resource for the responses built by the dispatcher.
  std::pmr::memory_resource* resource = std::pmr::get_default_resource();
};

/// Serves the files of one directory beneath a mount prefix. Move-only; the
/// move transfers ownership of the directory descriptor.
class FileServerDispatcher {
public:
  /// Opens directory (which must be an existing directory) and returns a
  /// dispatcher serving it under prefix. Must be called from a dojio::effio
  /// fiber. Returns the open error (ENOENT, ENOTDIR, EACCES, ...) on failure,
  /// or -EINVAL when prefix is empty or does not start with '/'.
  [[nodiscard]] static dojio::Result<FileServerDispatcher>
  create(std::string_view directory, std::string_view prefix = "/", FileServerOptions options = {});

  FileServerDispatcher(FileServerDispatcher&& other) noexcept;
  FileServerDispatcher& operator=(FileServerDispatcher&& other) noexcept;
  FileServerDispatcher(const FileServerDispatcher&) = delete;
  FileServerDispatcher& operator=(const FileServerDispatcher&) = delete;
  ~FileServerDispatcher();

  /// Mount prefix of this dispatcher (ServerDispatcher concept).
  [[nodiscard]] std::string_view prefix() const noexcept { return prefix_; }
  /// File serving answers GET and HEAD (ServerDispatcher concept).
  [[nodiscard]] bool serves(Method method) const noexcept { return method == Method::Get || method == Method::Head; }
  /// Serves one request routed under the prefix; sub_path is the raw path
  /// remainder after the prefix (empty when the request targets the prefix
  /// itself). May suspend the fiber on file I/O (ServerDispatcher concept).
  [[nodiscard]] dojio::Result<ServerResponseBuilder> handle(const Request& request, std::string_view sub_path) const;

private:
  FileServerDispatcher(dojio::FileDescriptor root, std::string prefix, FileServerOptions options)
      : root_(root), prefix_(std::move(prefix)), options_(std::move(options)) {}

  dojio::FileDescriptor root_;
  std::string prefix_;
  FileServerOptions options_;
};

} // namespace kiwaii::http
