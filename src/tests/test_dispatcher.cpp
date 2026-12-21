#include <doctest/doctest.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

#include "test_util.hpp"

namespace http = kiwaii::http;

namespace {

using kiwaii::test::loopback_url;
using kiwaii::test::run_fiber;
using kiwaii::test::RunningServer;

/// Minimal ServerDispatcher model used to exercise Router::mount().
class EchoDispatcher {
public:
  explicit EchoDispatcher(std::string prefix) : prefix_(std::move(prefix)) {}

  [[nodiscard]] std::string_view prefix() const noexcept { return prefix_; }
  [[nodiscard]] bool serves(http::Method method) const noexcept { return method == http::Method::Get; }
  [[nodiscard]] dojio::Result<http::ServerResponseBuilder> handle(const http::Request& request,
                                                                  std::string_view sub_path) const {
    static_cast<void>(request);
    return http::ServerResponseBuilder::text(http::Status::Ok, fmt::format("sub=[{}]", sub_path));
  }

private:
  std::string prefix_;
};

/// Dispatcher model that serves no method at all.
class NullDispatcher {
public:
  [[nodiscard]] std::string_view prefix() const noexcept { return "/null"; }
  [[nodiscard]] bool serves(http::Method method) const noexcept {
    static_cast<void>(method);
    return false;
  }
  [[nodiscard]] dojio::Result<http::ServerResponseBuilder> handle(const http::Request& request,
                                                                  std::string_view sub_path) const {
    static_cast<void>(request);
    static_cast<void>(sub_path);
    return http::ServerResponseBuilder::text(http::Status::Ok, "null");
  }
};

static_assert(kiwaii::http::ServerDispatcher<EchoDispatcher>);
static_assert(kiwaii::http::ServerDispatcher<http::FileServerDispatcher>);

[[nodiscard]] http::Request make_request(http::Method method, std::string_view target) {
  http::Request request{std::pmr::get_default_resource()};
  request.method = method;
  request.target.assign(target.data(), target.size());
  return request;
}

/// Reads the content of a FileBody response produced by a direct
/// router.dispatch() (no transport owns the descriptor there, so the test
/// closes it after reading).
[[nodiscard]] std::string read_file_body(const http::ServerResponseBuilder& response) {
  const auto* file = std::get_if<http::MessageFileBody>(&response.body);
  if (file == nullptr) {
    return {};
  }
  std::string out(static_cast<std::size_t>(file->size), '\0');
  const ssize_t n = ::pread(file->descriptor.value(), out.data(), out.size(), static_cast<off_t>(file->offset));
  // C API boundary
  ::close(file->descriptor.value()); // C API boundary
  if (n < 0) {
    return {};
  }
  out.resize(static_cast<std::size_t>(n));
  return out;
}

[[nodiscard]] std::string_view body_string(const http::ServerResponseBuilder& response) {
  const auto* text = std::get_if<std::pmr::string>(&response.body);
  return text == nullptr ? std::string_view{} : std::string_view{*text};
}

/// Temporary directory tree serving as the file server document root.
struct FileTree {
  std::filesystem::path base;

  FileTree() {
    base = std::filesystem::temp_directory_path() /
           ("kiwaii_dispatcher_" + std::to_string(::getpid()) + "_" + std::to_string(counter_++));
    std::filesystem::remove_all(base);
    std::filesystem::create_directories(base / "sub");
    std::filesystem::create_directories(base / "listing");
    std::filesystem::create_directories(base / "outside");
    write(base / "hello.txt", "hello world");
    write(base / "index.html", "<h1>index</h1>");
    write(base / "sub" / "deep.txt", "deep");
    write(base / "listing" / "a.txt", "a");
    write(base / "listing" / "b.txt", "b");
    write(base / "outside" / "secret.txt", "secret");
    static_cast<void>(
        ::symlink((base / "outside" / "secret.txt").c_str(), (base / "filelink").c_str())); // C API boundary
  }
  ~FileTree() { std::filesystem::remove_all(base); }
  FileTree(const FileTree&) = delete;
  FileTree& operator=(const FileTree&) = delete;

  static void write(const std::filesystem::path& path, std::string_view content) {
    const std::int32_t fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644); // C API boundary
    REQUIRE(fd >= 0);
    const ssize_t n = ::write(fd, content.data(), content.size()); // C API boundary
    REQUIRE(n == static_cast<ssize_t>(content.size()));
    ::close(fd); // C API boundary
  }

  static inline std::uint64_t counter_ = 0;
};

} // namespace

TEST_CASE("router mount: dispatches beneath the dispatcher prefix with the raw sub-path") {
  http::Router router;
  REQUIRE(router.mount(EchoDispatcher{"/echo"}));
  CHECK(router.size() == 1);

  const auto at_prefix = router.dispatch(make_request(http::Method::Get, "/echo"));
  REQUIRE(at_prefix.has_value());
  CHECK(at_prefix->status == http::Status::Ok);
  CHECK(body_string(*at_prefix) == "sub=[]");

  const auto trailing_slash = router.dispatch(make_request(http::Method::Get, "/echo/"));
  REQUIRE(trailing_slash.has_value());
  CHECK(body_string(*trailing_slash) == "sub=[]");

  // The sub-path is the raw remainder: still percent-encoded.
  const auto deep = router.dispatch(make_request(http::Method::Get, "/echo/a/b%20c"));
  REQUIRE(deep.has_value());
  CHECK(body_string(*deep) == "sub=[a/b%20c]");

  // A method the dispatcher does not serve is answered 405 by the router.
  const auto wrong_method = router.dispatch(make_request(http::Method::Post, "/echo"));
  REQUIRE(wrong_method.has_value());
  CHECK(wrong_method->status == http::Status::MethodNotAllowed);
  CHECK(wrong_method->header(http::header_names::allow).value_or("") == "GET");

  // Outside the prefix: 404.
  const auto outside = router.dispatch(make_request(http::Method::Get, "/other"));
  REQUIRE(outside.has_value());
  CHECK(outside->status == http::Status::NotFound);
}

TEST_CASE("router mount: static routes under the prefix take precedence over the dispatcher") {
  http::Router router;
  REQUIRE(router.mount(EchoDispatcher{"/echo"}));
  REQUIRE(router.get("/echo/special", [](const http::Request&) {
    return http::ServerResponseBuilder::text(http::Status::Ok, "special");
  }));

  const auto special = router.dispatch(make_request(http::Method::Get, "/echo/special"));
  REQUIRE(special.has_value());
  CHECK(body_string(*special) == "special");

  const auto dispatched = router.dispatch(make_request(http::Method::Get, "/echo/other"));
  REQUIRE(dispatched.has_value());
  CHECK(body_string(*dispatched) == "sub=[other]");
}

TEST_CASE("router mount: rejects invalid prefixes and conflicts") {
  {
    http::Router router;
    CHECK_FALSE(router.mount(EchoDispatcher{""}));
    CHECK_FALSE(router.mount(EchoDispatcher{"no-leading-slash"}));
    CHECK_FALSE(router.mount(EchoDispatcher{"/ec{{ho"}));
    CHECK_FALSE(router.mount(NullDispatcher{}));
    CHECK(router.size() == 0);
  }
  {
    // A user catch-all with a different parameter name already occupies the node.
    http::Router router;
    REQUIRE(router.get("/echo/{{rest...}}", [](const http::Request&) {
      return http::ServerResponseBuilder::text(http::Status::Ok, "user catch-all");
    }));
    CHECK_FALSE(router.mount(EchoDispatcher{"/echo"}));
  }
}

TEST_CASE("file server dispatcher: create validates the directory and the prefix") {
  FileTree tree;
  const auto run = run_fiber([&]() -> bool {
    const auto missing = http::FileServerDispatcher::create((tree.base / "nope").string(), "/");
    CHECK_FALSE(missing.has_value());

    const auto bad_prefix = http::FileServerDispatcher::create(tree.base.string(), "no-slash");
    CHECK_FALSE(bad_prefix.has_value());

    auto created = http::FileServerDispatcher::create(tree.base.string());
    REQUIRE(created.has_value());
    CHECK(created->prefix() == "/");
    CHECK(created->serves(http::Method::Get));
    CHECK(created->serves(http::Method::Head));
    CHECK_FALSE(created->serves(http::Method::Post));

    auto prefixed = http::FileServerDispatcher::create(tree.base.string(), "/static/");
    REQUIRE(prefixed.has_value());
    CHECK(prefixed->prefix() == "/static");
    return true;
  });
  REQUIRE(run.has_value());
  CHECK(*run);
}

TEST_CASE("file server dispatcher: serves files, index and confines to the document root") {
  FileTree tree;
  const auto run = run_fiber([&]() -> bool {
    auto files = http::FileServerDispatcher::create(tree.base.string(), "/static");
    REQUIRE(files.has_value());
    http::Router router;
    REQUIRE(router.mount(std::move(*files)));

    // A regular file is streamed as a FileBody with its MIME type.
    const auto hello = router.dispatch(make_request(http::Method::Get, "/static/hello.txt"));
    REQUIRE(hello.has_value());
    CHECK(hello->status == http::Status::Ok);
    CHECK(hello->header(http::header_names::content_type).value_or("") == "text/plain; charset=utf-8");
    CHECK(read_file_body(*hello) == "hello world");

    // The mount prefix itself resolves to the root index file.
    const auto index = router.dispatch(make_request(http::Method::Get, "/static/"));
    REQUIRE(index.has_value());
    CHECK(index->status == http::Status::Ok);
    CHECK(index->header(http::header_names::content_type).value_or("") == "text/html; charset=utf-8");
    CHECK(read_file_body(*index) == "<h1>index</h1>");

    // A nested file beneath the prefix.
    const auto deep = router.dispatch(make_request(http::Method::Get, "/static/sub/deep.txt"));
    REQUIRE(deep.has_value());
    CHECK(deep->status == http::Status::Ok);
    CHECK(read_file_body(*deep) == "deep");

    // A directory without an index file and without listing: 404.
    const auto no_index = router.dispatch(make_request(http::Method::Get, "/static/sub/"));
    REQUIRE(no_index.has_value());
    CHECK(no_index->status == http::Status::NotFound);

    // HEAD is served like GET.
    const auto head = router.dispatch(make_request(http::Method::Head, "/static/hello.txt"));
    REQUIRE(head.has_value());
    CHECK(head->status == http::Status::Ok);
    CHECK(read_file_body(*head) == "hello world");

    // POST is refused by the router (the dispatcher serves GET/HEAD only).
    const auto post = router.dispatch(make_request(http::Method::Post, "/static/hello.txt"));
    REQUIRE(post.has_value());
    CHECK(post->status == http::Status::MethodNotAllowed);

    // Traversal, absolute escape and symlinks are confined.
    const auto traversal = router.dispatch(make_request(http::Method::Get, "/static/%2e%2e/outside/secret.txt"));
    REQUIRE(traversal.has_value());
    CHECK(traversal->status == http::Status::Forbidden);

    const auto dotdot = router.dispatch(make_request(http::Method::Get, "/static/../outside/secret.txt"));
    REQUIRE(dotdot.has_value());
    CHECK(dotdot->status == http::Status::Forbidden);

    const auto symlink = router.dispatch(make_request(http::Method::Get, "/static/filelink"));
    REQUIRE(symlink.has_value());
    CHECK(symlink->status == http::Status::Forbidden);

    const auto missing = router.dispatch(make_request(http::Method::Get, "/static/absent.txt"));
    REQUIRE(missing.has_value());
    CHECK(missing->status == http::Status::NotFound);

    // Outside the mount prefix: 404 from the router.
    const auto outside = router.dispatch(make_request(http::Method::Get, "/hello.txt"));
    REQUIRE(outside.has_value());
    CHECK(outside->status == http::Status::NotFound);
    return true;
  });
  REQUIRE(run.has_value());
  CHECK(*run);
}

TEST_CASE("file server dispatcher: optional directory listing") {
  FileTree tree;
  const auto run = run_fiber([&]() -> bool {
    http::FileServerOptions options;
    options.index_file = "";
    options.directory_listing = true;
    auto files = http::FileServerDispatcher::create(tree.base.string(), "/", std::move(options));
    REQUIRE(files.has_value());
    http::Router router;
    REQUIRE(router.mount(std::move(*files)));

    // The root is listed even though an index.html exists (index disabled).
    const auto root = router.dispatch(make_request(http::Method::Get, "/"));
    REQUIRE(root.has_value());
    CHECK(root->status == http::Status::Ok);
    CHECK(root->header(http::header_names::content_type).value_or("") == "text/html; charset=utf-8");
    const std::string_view root_body = body_string(*root);
    CHECK(root_body.find("Index of") != std::string_view::npos);
    CHECK(root_body.find("hello.txt") != std::string_view::npos);
    CHECK(root_body.find("sub/") != std::string_view::npos);
    CHECK(root_body.find("<h1>index</h1>") == std::string_view::npos);

    // A subdirectory listing links to its parent and percent-encodes names.
    const auto listing = router.dispatch(make_request(http::Method::Get, "/listing/"));
    REQUIRE(listing.has_value());
    CHECK(listing->status == http::Status::Ok);
    const std::string_view listing_body = body_string(*listing);
    CHECK(listing_body.find("a.txt") != std::string_view::npos);
    CHECK(listing_body.find("b.txt") != std::string_view::npos);
    CHECK(listing_body.find("../") != std::string_view::npos);

    // Files are still served next to the listings.
    const auto file = router.dispatch(make_request(http::Method::Get, "/listing/a.txt"));
    REQUIRE(file.has_value());
    CHECK(file->status == http::Status::Ok);
    CHECK(read_file_body(*file) == "a");
    return true;
  });
  REQUIRE(run.has_value());
  CHECK(*run);
}

TEST_CASE("file server dispatcher: end-to-end over HTTP through a mounted router") {
  FileTree tree;
  http::Router router;
  const auto built = run_fiber([&]() -> bool {
    auto files = http::FileServerDispatcher::create(tree.base.string(), "/static");
    if (!files.has_value()) {
      return false;
    }
    return router.mount(std::move(*files));
  });
  REQUIRE(built.has_value());
  REQUIRE(*built);

  RunningServer server;
  server.start([&router](const http::Request& request) { return router.dispatch(request); });
  REQUIRE(server.port != 0);

  const auto run = run_fiber([&]() -> bool {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return false;
    }
    const auto hello = client->get(loopback_url(server.port, "/static/hello.txt"));
    if (!hello.has_value() || hello->status != http::Status::Ok || std::string_view{hello->body} != "hello world") {
      return false;
    }
    const auto index = client->get(loopback_url(server.port, "/static/"));
    if (!index.has_value() || index->status != http::Status::Ok || std::string_view{index->body} != "<h1>index</h1>") {
      return false;
    }
    const auto traversal = client->get(loopback_url(server.port, "/static/%2e%2e/outside/secret.txt"));
    if (!traversal.has_value() || traversal->status != http::Status::Forbidden) {
      return false;
    }
    return true;
  });

  server.stop();
  REQUIRE(run.has_value());
  CHECK(*run);
}
