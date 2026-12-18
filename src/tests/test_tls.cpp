#include <doctest/doctest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <thread>

#include <dojio/dojio.hpp>

#include <kiwaii/http/client.hpp>
#include <kiwaii/http/router.hpp>
#include <kiwaii/http/server.hpp>
#include <kiwaii/tls/tls.hpp>

#include "kiwaii/http/transport.hpp"
#include "test_util.hpp"

namespace http = kiwaii::http;
namespace tls = kiwaii::tls;

namespace {

/// Writes a self-signed certificate (CN=localhost, SAN localhost + 127.0.0.1)
/// and its private key as PEM files. Returns false on any OpenSSL error.
bool write_self_signed(const std::string& cert_path, const std::string& key_path,
                       const char* san = "DNS:localhost,IP:127.0.0.1") {
  EVP_PKEY* pkey = EVP_RSA_gen(2048); // C API boundary
  if (pkey == nullptr) {
    return false;
  }
  X509* x509 = X509_new(); // C API boundary
  X509_set_version(x509, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
  X509_gmtime_adj(X509_getm_notBefore(x509), 0);
  X509_gmtime_adj(X509_getm_notAfter(x509), 60L * 60 * 24 * 3650);
  X509_set_pubkey(x509, pkey);
  X509_NAME* name = X509_get_subject_name(x509);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
  X509_set_issuer_name(x509, name);
  X509V3_CTX context;
  X509V3_set_ctx_nodb(&context);
  X509V3_set_ctx(&context, x509, x509, nullptr, nullptr, 0);
  X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &context, NID_subject_alt_name, san); // C API boundary
  if (ext != nullptr) {
    X509_add_ext(x509, ext, -1);
    X509_EXTENSION_free(ext); // C API boundary
  }
  X509_sign(x509, pkey, EVP_sha256());
  std::FILE* file = std::fopen(cert_path.c_str(), "wb"); // C API boundary
  if (file == nullptr) {
    X509_free(x509);
    EVP_PKEY_free(pkey);
    return false;
  }
  PEM_write_X509(file, x509);
  std::fclose(file);                         // C API boundary
  file = std::fopen(key_path.c_str(), "wb"); // C API boundary
  if (file == nullptr) {
    X509_free(x509);
    EVP_PKEY_free(pkey);
    return false;
  }
  PEM_write_PrivateKey(file, pkey, nullptr, nullptr, 0, nullptr, nullptr);
  std::fclose(file); // C API boundary
  X509_free(x509);
  EVP_PKEY_free(pkey);
  return true;
}

/// A blocking TLS server: accepts one connection at a time, reads a request and
/// answers with a fixed HTTP/1.1 response.
struct TlsServer {
  std::int32_t lfd = -1;
  std::uint16_t port = 0;
  std::thread thread;
  std::atomic<bool> stopping{false};
  SSL_CTX* ctx = nullptr;

  bool start(const std::string& cert_path, const std::string& key_path) {
    ctx = SSL_CTX_new(TLS_server_method()); // C API boundary
    if (ctx == nullptr) {
      return false;
    }
    if (SSL_CTX_use_certificate_file(ctx, cert_path.c_str(), SSL_FILETYPE_PEM) != 1 || // C API boundary
        SSL_CTX_use_PrivateKey_file(ctx, key_path.c_str(), SSL_FILETYPE_PEM) != 1) {   // C API boundary
      return false;
    }
    lfd = static_cast<std::int32_t>(::socket(AF_INET, SOCK_STREAM, 0)); // C API boundary
    const std::int32_t one = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 100 * 1000;
    ::setsockopt(lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, static_cast<socklen_t>(sizeof(tv))); // C API boundary
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);                                               // C API boundary
    addr.sin_port = 0;                                                                           // C API boundary
    ::bind(lfd, reinterpret_cast<const sockaddr*>(&addr), static_cast<socklen_t>(sizeof(addr))); // C API boundary
    socklen_t len = static_cast<socklen_t>(sizeof(addr));
    ::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &len); // C API boundary
    port = static_cast<std::uint16_t>(ntohs(addr.sin_port));
    ::listen(lfd, 8); // C API boundary
    thread = std::thread([this] {
      while (!stopping.load()) {
        const std::int32_t cfd = static_cast<std::int32_t>(::accept(lfd, nullptr, nullptr)); // C API boundary
        if (cfd < 0) {
          continue;
        }
        SSL* ssl = SSL_new(ctx); // C API boundary
        SSL_set_fd(ssl, cfd);
        if (SSL_accept(ssl) == 1) { // C API boundary
          std::array<char, 4096> buffer{};
          static_cast<void>(SSL_read(ssl, buffer.data(), static_cast<int>(buffer.size()))); // C API boundary
          static constexpr std::string_view response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                                                       "11\r\nConnection: close\r\n\r\nhello world";
          static_cast<void>(SSL_write(ssl, response.data(), static_cast<int>(response.size()))); // C API boundary
          static_cast<void>(SSL_shutdown(ssl));                                                  // C API boundary
        }
        SSL_free(ssl); // C API boundary
        ::close(cfd);  // C API boundary
      }
    });
    return true;
  }

  void stop() {
    stopping.store(true);
    if (lfd >= 0) {
      ::shutdown(lfd, SHUT_RDWR); // C API boundary
      ::close(lfd);               // C API boundary
      lfd = -1;
    }
    if (thread.joinable()) {
      thread.join();
    }
    if (ctx != nullptr) {
      SSL_CTX_free(ctx); // C API boundary
      ctx = nullptr;
    }
  }

  ~TlsServer() { stop(); }
  TlsServer() = default;
  TlsServer(const TlsServer&) = delete;
  TlsServer& operator=(const TlsServer&) = delete;
};

/// Generates a throwaway cert/key pair in a per-pid temp directory.
struct TestCert {
  std::string directory;
  std::string cert_path;
  std::string key_path;

  TestCert() {
    directory = "/tmp/kiwaii_tls_test_" + std::to_string(static_cast<long>(::getpid())); // C API boundary
    static_cast<void>(::mkdir(directory.c_str(), 0700));                                 // C API boundary
    cert_path = directory + "/cert.pem";
    key_path = directory + "/key.pem";
  }
};

} // namespace

TEST_CASE("https client: TLS GET against a local server") {
  TestCert cert;
  REQUIRE(write_self_signed(cert.cert_path, cert.key_path));
  TlsServer server;
  REQUIRE(server.start(cert.cert_path, cert.key_path));

  http::Url url;
  url.scheme = "https";
  url.host = "127.0.0.1";
  url.port = server.port;
  url.target = "/";

  const auto result = kiwaii::test::run_fiber([&]() -> dojio::Result<http::Response> {
    http::ClientOptions options;
    options.ca_file = cert.cert_path;
    auto client = http::Client::create(options);
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(url);
  });
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  CHECK(http::value(result->value().status) == 200);
  CHECK(result->value().body == "hello world");
  server.stop();
}

TEST_CASE("https client: verify_peer=false accepts a self-signed certificate") {
  TestCert cert;
  REQUIRE(write_self_signed(cert.cert_path, cert.key_path));
  TlsServer server;
  REQUIRE(server.start(cert.cert_path, cert.key_path));

  http::Url url;
  url.scheme = "https";
  url.host = "127.0.0.1";
  url.port = server.port;
  url.target = "/";

  const auto result = kiwaii::test::run_fiber([&]() -> dojio::Result<http::Response> {
    http::ClientOptions options;
    options.verify_peer = false; // no CA configured: accept the self-signed cert (curl -k)
    auto client = http::Client::create(options);
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(url);
  });
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  CHECK(http::value(result->value().status) == 200);
  CHECK(result->value().body == "hello world");
  server.stop();
}

TEST_CASE("https client: a host name mismatch fails the handshake") {
  TestCert cert;
  // the certificate names wrong.example only, so verifying 127.0.0.1 fails
  REQUIRE(write_self_signed(cert.cert_path, cert.key_path, "DNS:wrong.example"));
  TlsServer server;
  REQUIRE(server.start(cert.cert_path, cert.key_path));

  http::Url url;
  url.scheme = "https";
  url.host = "127.0.0.1"; // not in the certificate SANs
  url.port = server.port;
  url.target = "/";

  const auto result = kiwaii::test::run_fiber([&]() -> dojio::Result<http::Response> {
    http::ClientOptions options;
    options.ca_file = cert.cert_path;
    auto client = http::Client::create(options);
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(url);
  });
  REQUIRE(result.has_value());
  CHECK_FALSE(result->has_value());
  server.stop();
}

namespace {

/// Serializes an X509 certificate to a PEM string.
std::string x509_to_pem(X509* cert) {
  BIO* bio = BIO_new(BIO_s_mem()); // C API boundary
  if (bio == nullptr) {
    return {};
  }
  PEM_write_bio_X509(bio, cert); // C API boundary
  char* data = nullptr;
  const long len = BIO_get_mem_data(bio, &data); // C API boundary
  std::string out;
  if (len > 0 && data != nullptr) {
    out.assign(data, static_cast<std::size_t>(len));
  }
  BIO_free(bio); // C API boundary
  return out;
}

/// Serializes an EVP_PKEY private key to a PEM string.
std::string pkey_to_pem(EVP_PKEY* pkey) {
  BIO* bio = BIO_new(BIO_s_mem()); // C API boundary
  if (bio == nullptr) {
    return {};
  }
  PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr); // C API boundary
  char* data = nullptr;
  const long len = BIO_get_mem_data(bio, &data); // C API boundary
  std::string out;
  if (len > 0 && data != nullptr) {
    out.assign(data, static_cast<std::size_t>(len));
  }
  BIO_free(bio); // C API boundary
  return out;
}

bool write_file_bytes(const std::string& path, std::string_view content) {
  std::FILE* file = std::fopen(path.c_str(), "wb"); // C API boundary
  if (file == nullptr) {
    return false;
  }
  const std::size_t written = std::fwrite(content.data(), 1, content.size(), file); // C API boundary
  std::fclose(file);                                                                // C API boundary
  return written == content.size();
}

/// Generates a Certificate Authority and a leaf certificate signed by that CA
/// (with optional validity offset in seconds to test expired certificates).
struct CaBundle {
  std::string ca_pem;
  std::string ca_key_pem;
  std::string leaf_pem;
  std::string leaf_key_pem;
  std::string chain_pem;

  static std::optional<CaBundle> generate(const char* leaf_cn = "localhost",
                                          const char* leaf_san = "DNS:localhost,IP:127.0.0.1",
                                          std::int64_t not_before_offset = -60,
                                          std::int64_t not_after_offset = 60LL * 60 * 24 * 365) {
    EVP_PKEY* ca_key = EVP_RSA_gen(2048);   // C API boundary
    EVP_PKEY* leaf_key = EVP_RSA_gen(2048); // C API boundary
    if (ca_key == nullptr || leaf_key == nullptr) {
      if (ca_key != nullptr) {
        EVP_PKEY_free(ca_key);
      }
      if (leaf_key != nullptr) {
        EVP_PKEY_free(leaf_key);
      }
      return std::nullopt;
    }

    // Build Root CA certificate.
    X509* ca_cert = X509_new(); // C API boundary
    X509_set_version(ca_cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(ca_cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(ca_cert), -3600);
    X509_gmtime_adj(X509_getm_notAfter(ca_cert), 60L * 60 * 24 * 3650);
    X509_set_pubkey(ca_cert, ca_key);
    X509_NAME* ca_name = X509_get_subject_name(ca_cert);
    X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("Kiwaii Test Root CA"), -1, -1, 0);
    X509_set_issuer_name(ca_cert, ca_name);
    {
      X509V3_CTX ctx;
      X509V3_set_ctx_nodb(&ctx);
      X509V3_set_ctx(&ctx, ca_cert, ca_cert, nullptr, nullptr, 0);
      X509_EXTENSION* bc = X509V3_EXT_conf_nid(nullptr, &ctx, NID_basic_constraints, "critical,CA:TRUE");
      if (bc != nullptr) {
        X509_add_ext(ca_cert, bc, -1);
        X509_EXTENSION_free(bc);
      }
      X509_EXTENSION* ku = X509V3_EXT_conf_nid(nullptr, &ctx, NID_key_usage, "critical,keyCertSign,cRLSign");
      if (ku != nullptr) {
        X509_add_ext(ca_cert, ku, -1);
        X509_EXTENSION_free(ku);
      }
    }
    X509_sign(ca_cert, ca_key, EVP_sha256());

    // Build Leaf certificate signed by CA.
    X509* leaf_cert = X509_new(); // C API boundary
    X509_set_version(leaf_cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(leaf_cert), 2);
    X509_gmtime_adj(X509_getm_notBefore(leaf_cert), static_cast<long>(not_before_offset));
    X509_gmtime_adj(X509_getm_notAfter(leaf_cert), static_cast<long>(not_after_offset));
    X509_set_pubkey(leaf_cert, leaf_key);
    X509_NAME* leaf_name = X509_get_subject_name(leaf_cert);
    X509_NAME_add_entry_by_txt(leaf_name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(leaf_cn), -1, -1,
                               0);
    X509_set_issuer_name(leaf_cert, ca_name);
    {
      X509V3_CTX ctx;
      X509V3_set_ctx_nodb(&ctx);
      X509V3_set_ctx(&ctx, ca_cert, leaf_cert, nullptr, nullptr, 0);
      X509_EXTENSION* bc = X509V3_EXT_conf_nid(nullptr, &ctx, NID_basic_constraints, "critical,CA:FALSE");
      if (bc != nullptr) {
        X509_add_ext(leaf_cert, bc, -1);
        X509_EXTENSION_free(bc);
      }
      if (leaf_san != nullptr && leaf_san[0] != '\0') {
        X509_EXTENSION* san_ext = X509V3_EXT_conf_nid(nullptr, &ctx, NID_subject_alt_name, leaf_san);
        if (san_ext != nullptr) {
          X509_add_ext(leaf_cert, san_ext, -1);
          X509_EXTENSION_free(san_ext);
        }
      }
    }
    X509_sign(leaf_cert, ca_key, EVP_sha256());

    CaBundle bundle;
    bundle.ca_pem = x509_to_pem(ca_cert);
    bundle.ca_key_pem = pkey_to_pem(ca_key);
    bundle.leaf_pem = x509_to_pem(leaf_cert);
    bundle.leaf_key_pem = pkey_to_pem(leaf_key);
    bundle.chain_pem = bundle.leaf_pem + bundle.ca_pem;

    X509_free(leaf_cert);
    X509_free(ca_cert);
    EVP_PKEY_free(leaf_key);
    EVP_PKEY_free(ca_key);
    return bundle;
  }
};

/// Pumps encrypted bytes in memory between a client Session and a server Session
/// until both complete the handshake or either hits an error.
bool pump_handshake(tls::Session& client, tls::Session& server) {
  std::array<std::byte, 16 * 1024> buf{};
  auto transfer = [&](tls::Session& from, tls::Session& to) {
    bool moved = false;
    while (from.pending_output() > 0) {
      const std::uint64_t n = from.drain_output(buf);
      if (n == 0) {
        break;
      }
      to.feed(std::span<const std::byte>{buf.data(), static_cast<std::size_t>(n)});
      moved = true;
    }
    return moved;
  };
  for (std::uint32_t step = 0; step < 64; step += 1) {
    if (!client.handshake_completed()) {
      const auto st = client.handshake();
      if (st == tls::Session::Status::Error || st == tls::Session::Status::Closed) {
        return false;
      }
    }
    const bool c_to_s = transfer(client, server);
    if (!server.handshake_completed()) {
      const auto st = server.handshake();
      if (st == tls::Session::Status::Error || st == tls::Session::Status::Closed) {
        return false;
      }
    }
    const bool s_to_c = transfer(server, client);
    if (client.handshake_completed() && server.handshake_completed()) {
      return true;
    }
    if (!c_to_s && !s_to_c) {
      return false;
    }
  }
  return false;
}

/// Runs a kiwaii::http::HttpServer::listen_tls on its own thread and effio scheduler.
struct RunningTlsServer {
  std::thread thread;
  std::uint16_t port = 0;
  std::atomic<bool> stop_requested{false};

  RunningTlsServer() = default;
  ~RunningTlsServer() { stop(); }
  RunningTlsServer(const RunningTlsServer&) = delete;
  RunningTlsServer& operator=(const RunningTlsServer&) = delete;

  template <class Handler> bool start(Handler handler, http::TlsServerOptions options) {
    stop_requested.store(false);
    auto promise = dojio::SharedValue<std::promise<std::uint16_t>>::make();
    auto port_future = promise->get_future();
    thread = std::thread([this, handler = std::move(handler), options = std::move(options),
                          promise = std::move(promise)]() mutable {
      auto result = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 256}}, [&]() -> std::uint16_t {
        auto server = http::HttpServer::listen_tls(dojio::Ipv4Endpoint::loopback(0), std::move(options));
        if (!server.has_value()) {
          promise->set_value(0);
          return 0;
        }
        const std::uint16_t bound_port = server->port();
        promise->set_value(bound_port);
        auto* server_ptr = &*server;
        auto served = dojio::effio::Switch::run([&](dojio::effio::Switch& sw) -> dojio::Result<void> {
          sw.fork([this, server_ptr]() {
            while (!stop_requested.load() && !dojio::effio::check_cancelled()) {
              static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
            }
            server_ptr->stop();
          });
          auto res = server_ptr->serve(std::move(handler));
          sw.cancel();
          return res;
        });
        static_cast<void>(served);
        return bound_port;
      });
      static_cast<void>(result);
    });
    port = port_future.get();
    return port != 0;
  }

  void stop() {
    stop_requested.store(true);
    if (thread.joinable()) {
      thread.join();
    }
    port = 0;
  }
};

/// Performs a raw OpenSSL client handshake with a specific max/min TLS version
/// and optional client certificate/key, returning {handshake_ok, protocol_version}.
std::pair<bool, std::string> openssl_probe(std::uint16_t port, int min_proto, int max_proto,
                                           const std::string& ca_file = {}, const std::string& client_cert_file = {},
                                           const std::string& client_key_file = {}) {
  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method()); // C API boundary
  if (ctx == nullptr) {
    return {false, {}};
  }
  SSL_CTX_set_min_proto_version(ctx, min_proto); // C API boundary
  SSL_CTX_set_max_proto_version(ctx, max_proto); // C API boundary
  if (!ca_file.empty()) {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    SSL_CTX_load_verify_locations(ctx, ca_file.c_str(), nullptr);
  } else {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
  }
  if (!client_cert_file.empty() && !client_key_file.empty()) {
    SSL_CTX_use_certificate_chain_file(ctx, client_cert_file.c_str());
    SSL_CTX_use_PrivateKey_file(ctx, client_key_file.c_str(), SSL_FILETYPE_PEM);
  }
  kiwaii::test::RawConn conn{port};
  if (!conn.ok()) {
    SSL_CTX_free(ctx);
    return {false, {}};
  }
  SSL* ssl = SSL_new(ctx); // C API boundary
  SSL_set_fd(ssl, conn.fd);
  int ok = 0;
  for (;;) {
    ok = SSL_connect(ssl); // C API boundary
    if (ok == 1) {
      break;
    }
    const int err = SSL_get_error(ssl, ok); // C API boundary
    if ((err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) && errno == EINTR) {
      continue;
    }
    break;
  }
  std::string version;
  bool success = (ok == 1);
  if (success) {
    const char* ver = SSL_get_version(ssl); // C API boundary
    if (ver != nullptr) {
      version = ver;
    }
    // Send a minimal request so post-handshake TLS 1.3 alerts (e.g. mTLS cert failure)
    // are observed on read.
    static constexpr std::string_view req = "GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    int written = 0;
    for (;;) {
      written = SSL_write(ssl, req.data(), static_cast<int>(req.size())); // C API boundary
      if (written > 0) {
        break;
      }
      const int err = SSL_get_error(ssl, written); // C API boundary
      if ((err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) && errno == EINTR) {
        continue;
      }
      break;
    }
    std::array<char, 512> resp{};
    int n = -1;
    if (written > 0) {
      for (;;) {
        n = SSL_read(ssl, resp.data(), static_cast<int>(resp.size())); // C API boundary
        if (n > 0) {
          break;
        }
        const int err = SSL_get_error(ssl, n); // C API boundary
        if ((err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) && errno == EINTR) {
          continue;
        }
        break;
      }
    }
    if (n <= 0) {
      success = false;
    }
    static_cast<void>(SSL_shutdown(ssl));
  }
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  return {success, version};
}

http::Url make_https_url(std::uint16_t port, std::string_view target) {
  http::Url url;
  url.scheme = "https";
  url.host = "127.0.0.1";
  url.port = port;
  url.target = std::pmr::string{target};
  return url;
}

} // namespace

TEST_CASE("tls server context: certificate and configuration validation") {
  const auto bundle_a = CaBundle::generate("localhost", "DNS:localhost,IP:127.0.0.1");
  const auto bundle_b = CaBundle::generate("other.local", "DNS:other.local");
  REQUIRE(bundle_a.has_value());
  REQUIRE(bundle_b.has_value());

  TestCert dir;
  const std::string ca_path = dir.directory + "/ca.pem";
  const std::string chain_path = dir.directory + "/chain.pem";
  const std::string key_path = dir.directory + "/leaf.key";
  const std::string wrong_key_path = dir.directory + "/wrong.key";
  const std::string bad_pem_path = dir.directory + "/garbage.pem";
  REQUIRE(write_file_bytes(ca_path, bundle_a->ca_pem));
  REQUIRE(write_file_bytes(chain_path, bundle_a->chain_pem));
  REQUIRE(write_file_bytes(key_path, bundle_a->leaf_key_pem));
  REQUIRE(write_file_bytes(wrong_key_path, bundle_b->leaf_key_pem));
  REQUIRE(write_file_bytes(bad_pem_path, "not a valid pem file\n"));

  SUBCASE("empty config fails") {
    tls::ServerConfig cfg;
    auto ctx = tls::Context::create_server(cfg);
    CHECK_FALSE(ctx.has_value());
  }

  SUBCASE("cert_file without key_file fails") {
    tls::ServerConfig cfg;
    cfg.cert_file = chain_path;
    auto ctx = tls::Context::create_server(cfg);
    CHECK_FALSE(ctx.has_value());
  }

  SUBCASE("key_file without cert_file fails") {
    tls::ServerConfig cfg;
    cfg.key_file = key_path;
    auto ctx = tls::Context::create_server(cfg);
    CHECK_FALSE(ctx.has_value());
  }

  SUBCASE("missing files fail") {
    tls::ServerConfig cfg;
    cfg.cert_file = dir.directory + "/does_not_exist.pem";
    cfg.key_file = key_path;
    CHECK_FALSE(tls::Context::create_server(cfg).has_value());

    cfg.cert_file = chain_path;
    cfg.key_file = dir.directory + "/does_not_exist.key";
    CHECK_FALSE(tls::Context::create_server(cfg).has_value());
  }

  SUBCASE("corrupted PEM files fail") {
    tls::ServerConfig cfg;
    cfg.cert_file = bad_pem_path;
    cfg.key_file = key_path;
    CHECK_FALSE(tls::Context::create_server(cfg).has_value());

    cfg.cert_file = chain_path;
    cfg.key_file = bad_pem_path;
    CHECK_FALSE(tls::Context::create_server(cfg).has_value());
  }

  SUBCASE("mismatched certificate and private key files fail") {
    tls::ServerConfig cfg;
    cfg.cert_file = chain_path;
    cfg.key_file = wrong_key_path;
    auto ctx = tls::Context::create_server(cfg);
    CHECK_FALSE(ctx.has_value());
  }

  SUBCASE("valid certificate chain and private key files succeed") {
    tls::ServerConfig cfg;
    cfg.cert_file = chain_path;
    cfg.key_file = key_path;
    auto ok = tls::Context::create_server(cfg);
    REQUIRE(ok.has_value());
    CHECK((*ok)->is_server());
    CHECK_FALSE((*ok)->verify_peer());
  }

  SUBCASE("in-memory PEM validation and mismatch detection") {
    tls::ServerConfig cfg;
    cfg.cert_pem = "invalid pem";
    cfg.key_pem = bundle_a->leaf_key_pem;
    CHECK_FALSE(tls::Context::create_server(cfg).has_value());

    cfg.cert_pem = bundle_a->chain_pem;
    cfg.key_pem = "invalid key";
    CHECK_FALSE(tls::Context::create_server(cfg).has_value());

    cfg.cert_pem = bundle_a->chain_pem;
    cfg.key_pem = bundle_b->leaf_key_pem;
    CHECK_FALSE(tls::Context::create_server(cfg).has_value());

    cfg.cert_pem = bundle_a->chain_pem;
    cfg.key_pem = bundle_a->leaf_key_pem;
    auto ok = tls::Context::create_server(cfg);
    REQUIRE(ok.has_value());
    CHECK((*ok)->is_server());
    CHECK_FALSE((*ok)->verify_peer());
  }

  SUBCASE("require_client_cert without client_ca_file fails") {
    tls::ServerConfig cfg;
    cfg.cert_pem = bundle_a->chain_pem;
    cfg.key_pem = bundle_a->leaf_key_pem;
    cfg.require_client_cert = true;
    CHECK_FALSE(tls::Context::create_server(cfg).has_value());
  }

  SUBCASE("invalid protocol version range fails") {
    tls::ServerConfig cfg;
    cfg.cert_file = chain_path;
    cfg.key_file = key_path;
    cfg.min_version = tls::ProtocolVersion::Tls1_3;
    cfg.max_version = tls::ProtocolVersion::Tls1_2;
    CHECK_FALSE(tls::Context::create_server(cfg).has_value());
  }

  SUBCASE("invalid cipher_suites string fails") {
    tls::ServerConfig cfg;
    cfg.cert_file = chain_path;
    cfg.key_file = key_path;
    cfg.cipher_suites = "NOT_A_REAL_CIPHER_SUITE";
    CHECK_FALSE(tls::Context::create_server(cfg).has_value());
  }

  SUBCASE("Session::create_server rejects a client Context") {
    auto client_ctx = tls::Context::create(ca_path, true);
    REQUIRE(client_ctx.has_value());
    CHECK_FALSE((*client_ctx)->is_server());
    auto session = tls::Session::create_server(**client_ctx);
    CHECK_FALSE(session.has_value());
  }

  SUBCASE("Session::create rejects an embedded NUL in server_name") {
    auto client_ctx = tls::Context::create(ca_path, true);
    REQUIRE(client_ctx.has_value());
    std::string name{"localhost"};
    name.push_back('\0');
    name += "invalid";
    auto session = tls::Session::create(**client_ctx, std::string_view{name.data(), name.size()});
    CHECK_FALSE(session.has_value());
    CHECK_FALSE(session.error().empty());
  }

  SUBCASE("Session::create accepts an empty server_name") {
    auto client_ctx = tls::Context::create(ca_path, true);
    REQUIRE(client_ctx.has_value());
    auto session = tls::Session::create(**client_ctx, "");
    REQUIRE(session.has_value());
  }

  SUBCASE("Context::create reports an error when CA file cannot be loaded") {
    auto missing = tls::Context::create("/nonexistent/kiwaii-missing-ca.pem", true);
    CHECK_FALSE(missing.has_value());
    CHECK_FALSE(missing.error().empty());
  }
}

TEST_CASE("tls session: in-memory client/server TLS 1.3 handshake and data exchange") {
  const auto bundle = CaBundle::generate("localhost", "DNS:localhost,IP:127.0.0.1");
  REQUIRE(bundle.has_value());
  TestCert dir;
  const std::string ca_path = dir.directory + "/inmem_ca.pem";
  REQUIRE(write_file_bytes(ca_path, bundle->ca_pem));

  tls::ServerConfig server_cfg;
  server_cfg.cert_pem = bundle->chain_pem;
  server_cfg.key_pem = bundle->leaf_key_pem;
  auto server_ctx = tls::Context::create_server(server_cfg);
  REQUIRE(server_ctx.has_value());

  auto client_ctx = tls::Context::create(ca_path, true);
  REQUIRE(client_ctx.has_value());

  auto server_session = tls::Session::create_server(**server_ctx);
  auto client_session = tls::Session::create(**client_ctx, "localhost");
  REQUIRE(server_session.has_value());
  REQUIRE(client_session.has_value());

  REQUIRE(pump_handshake(**client_session, **server_session));
  CHECK((*client_session)->verify_ok());
  CHECK((*server_session)->protocol_version() == "TLSv1.3");
  CHECK((*client_session)->protocol_version() == "TLSv1.3");
  CHECK_FALSE((*server_session)->cipher_name().empty());

  // Client -> Server encrypted data.
  const std::string msg = "hello over TLS 1.3 memory BIO";
  std::uint64_t written = 0;
  REQUIRE((*client_session)->write(std::as_bytes(std::span<const char>{msg.data(), msg.size()}), written) ==
          tls::Session::Status::Ok);
  CHECK(written == msg.size());
  std::array<std::byte, 4096> wire{};
  while ((*client_session)->pending_output() > 0) {
    const std::uint64_t drained = (*client_session)->drain_output(wire);
    (*server_session)->feed(std::span<const std::byte>{wire.data(), static_cast<std::size_t>(drained)});
  }
  std::array<std::byte, 256> plain{};
  std::uint64_t n = 0;
  REQUIRE((*server_session)->read(plain, n) == tls::Session::Status::Ok);
  CHECK(std::string_view{reinterpret_cast<const char*>(plain.data()), static_cast<std::size_t>(n)} == msg);

  // Clean TLS shutdown produces close_notify.
  static_cast<void>((*client_session)->shutdown());
  CHECK((*client_session)->pending_output() > 0);
}

TEST_CASE("https server: listen_tls serves TLS 1.3 by default and verifies certificates") {
  const auto bundle = CaBundle::generate("localhost", "DNS:localhost,IP:127.0.0.1");
  REQUIRE(bundle.has_value());
  TestCert dir;
  const std::string ca_path = dir.directory + "/srv_ca.pem";
  const std::string chain_path = dir.directory + "/srv_chain.pem";
  const std::string key_path = dir.directory + "/srv_leaf.key";
  REQUIRE(write_file_bytes(ca_path, bundle->ca_pem));
  REQUIRE(write_file_bytes(chain_path, bundle->chain_pem));
  REQUIRE(write_file_bytes(key_path, bundle->leaf_key_pem));

  http::TlsServerOptions opts;
  opts.cert_file = chain_path;
  opts.key_file = key_path;

  RunningTlsServer server;
  REQUIRE(server.start(
      [](const http::Request& req) -> http::ServerResponseBuilder {
        if (req.path() == "/echo") {
          return kiwaii::test::text_response(http::Status::Ok, std::string{req.body});
        }
        return kiwaii::test::text_response(http::Status::Ok, "tls-ok:" + std::string{req.path()});
      },
      opts));

  SUBCASE("default negotiates TLS 1.3 and rejects TLS 1.2") {
    const auto [ok13, ver13] = openssl_probe(server.port, TLS1_3_VERSION, TLS1_3_VERSION, ca_path);
    CHECK(ok13);
    CHECK(ver13 == "TLSv1.3");

    const auto [ok12, ver12] = openssl_probe(server.port, TLS1_2_VERSION, TLS1_2_VERSION, ca_path);
    CHECK_FALSE(ok12);
    static_cast<void>(ver12);
  }

  SUBCASE("kiwaii Client GET, POST, large body and keep-alive over TLS") {
    const auto res = kiwaii::test::run_fiber([&]() -> dojio::Result<bool> {
      http::ClientOptions copts;
      copts.ca_file = ca_path;
      auto client = http::Client::create(copts);
      if (!client.has_value()) {
        return tl::unexpected(client.error());
      }
      http::Url url;
      url.scheme = "https";
      url.host = "127.0.0.1";
      url.port = server.port;
      url.target = "/hello";

      auto r1 = client->get(url);
      if (!r1.has_value() || http::value(r1->status) != 200 || r1->body != "tls-ok:/hello") {
        return false;
      }

      // Second request on the same keep-alive TLS connection with a 256 KiB payload.
      url.target = "/echo";
      std::string big_payload(256 * 1024, 'K');
      auto r2 = client->post(url, big_payload, "application/octet-stream");
      if (!r2.has_value() || http::value(r2->status) != 200 || std::string_view{r2->body} != big_payload) {
        return false;
      }
      return true;
    });
    REQUIRE(res.has_value());
    REQUIRE(res->has_value());
    CHECK(res->value());
  }

  SUBCASE("untrusted CA fails verification, while plaintext probe does not break server") {
    // Plaintext garbage sent to TLS server must fail cleanly without killing server.
    {
      kiwaii::test::RawConn raw{server.port};
      REQUIRE(raw.ok());
      raw.send_all("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
      static_cast<void>(raw.read_until_eof());
    }

    // Wrong CA fails client verification.
    const auto other_bundle = CaBundle::generate("other", "DNS:other");
    REQUIRE(other_bundle.has_value());
    const std::string other_ca = dir.directory + "/other_ca.pem";
    REQUIRE(write_file_bytes(other_ca, other_bundle->ca_pem));

    const auto bad = kiwaii::test::run_fiber([&]() -> dojio::Result<http::Response> {
      http::ClientOptions copts;
      copts.ca_file = other_ca;
      auto client = http::Client::create(copts);
      if (!client.has_value()) {
        return tl::unexpected(client.error());
      }
      return client->get(make_https_url(server.port, "/after-probe"));
    });
    REQUIRE(bad.has_value());
    CHECK_FALSE(bad->has_value());

    // Valid client still succeeds after both failed connections.
    const auto good = kiwaii::test::run_fiber([&]() -> dojio::Result<http::Response> {
      http::ClientOptions copts;
      copts.ca_file = ca_path;
      auto client = http::Client::create(copts);
      if (!client.has_value()) {
        return tl::unexpected(client.error());
      }
      return client->get(make_https_url(server.port, "/after-probe"));
    });
    REQUIRE(good.has_value());
    REQUIRE(good->has_value());
    CHECK(good->value().body == "tls-ok:/after-probe");
  }

  server.stop();
}

TEST_CASE("https server: TLS 1.2 opt-in, in-memory PEM, Router and is_tls()") {
  const auto bundle = CaBundle::generate("localhost", "DNS:localhost,IP:127.0.0.1");
  REQUIRE(bundle.has_value());
  TestCert dir;
  const std::string ca_path = dir.directory + "/pem_ca.pem";
  REQUIRE(write_file_bytes(ca_path, bundle->ca_pem));

  // Verify is_tls() and listen_tls failure on bad config.
  const auto check_flags = kiwaii::test::run_fiber([&]() -> bool {
    auto plain = http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(0));
    if (!plain.has_value() || plain->is_tls()) {
      return false;
    }
    http::TlsServerOptions bad_opts;
    auto bad_tls = http::HttpServer::listen_tls(dojio::Ipv4Endpoint::loopback(0), bad_opts);
    if (bad_tls.has_value()) {
      return false;
    }
    http::TlsServerOptions ok_opts;
    ok_opts.cert_pem = bundle->chain_pem;
    ok_opts.key_pem = bundle->leaf_key_pem;
    auto good_tls = http::HttpServer::listen_tls(dojio::Ipv4Endpoint::loopback(0), ok_opts);
    return good_tls.has_value() && good_tls->is_tls();
  });
  REQUIRE(check_flags.has_value());
  CHECK(*check_flags);

  // Serve with Router + in-memory PEM + min_version = TLS 1.2.
  http::TlsServerOptions opts;
  opts.cert_pem = bundle->chain_pem;
  opts.key_pem = bundle->leaf_key_pem;
  opts.min_version = tls::ProtocolVersion::Tls1_2;
  opts.max_version = tls::ProtocolVersion::Tls1_3;

  http::Router router;
  REQUIRE(router.get("/items/{{id}}", [](const http::Request&, const http::RouteParams& params) {
    return kiwaii::test::text_response(http::Status::Ok, "item=" + std::string{params.get("id")});
  }));

  RunningTlsServer server;
  REQUIRE(server.start([&router](const http::Request& req) { return router.dispatch(req); }, opts));

  const auto [ok12, ver12] = openssl_probe(server.port, TLS1_2_VERSION, TLS1_2_VERSION, ca_path);
  CHECK(ok12);
  CHECK(ver12 == "TLSv1.2");

  const auto [ok13, ver13] = openssl_probe(server.port, TLS1_3_VERSION, TLS1_3_VERSION, ca_path);
  CHECK(ok13);
  CHECK(ver13 == "TLSv1.3");

  const auto resp = kiwaii::test::run_fiber([&]() -> dojio::Result<http::Response> {
    http::ClientOptions copts;
    copts.ca_file = ca_path;
    auto client = http::Client::create(copts);
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(make_https_url(server.port, "/items/42"));
  });
  REQUIRE(resp.has_value());
  REQUIRE(resp->has_value());
  CHECK(resp->value().body == "item=42");
  server.stop();
}

TEST_CASE("https server: expired certificate is rejected by client") {
  // Certificate expired 1 hour ago.
  const auto expired = CaBundle::generate("localhost", "DNS:localhost,IP:127.0.0.1", -7200, -3600);
  REQUIRE(expired.has_value());
  TestCert dir;
  const std::string ca_path = dir.directory + "/exp_ca.pem";
  const std::string chain_path = dir.directory + "/exp_chain.pem";
  const std::string key_path = dir.directory + "/exp_leaf.key";
  REQUIRE(write_file_bytes(ca_path, expired->ca_pem));
  REQUIRE(write_file_bytes(chain_path, expired->chain_pem));
  REQUIRE(write_file_bytes(key_path, expired->leaf_key_pem));

  http::TlsServerOptions opts;
  opts.cert_file = chain_path;
  opts.key_file = key_path;

  RunningTlsServer server;
  REQUIRE(server.start([](const http::Request&) { return kiwaii::test::text_response(http::Status::Ok, "ok"); }, opts));

  const auto res = kiwaii::test::run_fiber([&]() -> dojio::Result<http::Response> {
    http::ClientOptions copts;
    copts.ca_file = ca_path;
    auto client = http::Client::create(copts);
    if (!client.has_value()) {
      return tl::unexpected(client.error());
    }
    return client->get(make_https_url(server.port, "/"));
  });
  REQUIRE(res.has_value());
  CHECK_FALSE(res->has_value());
  server.stop();
}

TEST_CASE("https server: mutual TLS (mTLS) requires valid client certificate") {
  const auto server_bundle = CaBundle::generate("localhost", "DNS:localhost,IP:127.0.0.1");
  const auto client_bundle = CaBundle::generate("trusted-client", "DNS:trusted-client");
  const auto untrusted_client = CaBundle::generate("rogue-client", "DNS:rogue-client");
  REQUIRE(server_bundle.has_value());
  REQUIRE(client_bundle.has_value());
  REQUIRE(untrusted_client.has_value());

  TestCert dir;
  const std::string server_ca = dir.directory + "/mtls_srv_ca.pem";
  const std::string client_ca = dir.directory + "/mtls_cli_ca.pem";
  const std::string client_cert = dir.directory + "/mtls_cli.pem";
  const std::string client_key = dir.directory + "/mtls_cli.key";
  const std::string rogue_cert = dir.directory + "/mtls_rogue.pem";
  const std::string rogue_key = dir.directory + "/mtls_rogue.key";
  REQUIRE(write_file_bytes(server_ca, server_bundle->ca_pem));
  REQUIRE(write_file_bytes(client_ca, client_bundle->ca_pem));
  REQUIRE(write_file_bytes(client_cert, client_bundle->chain_pem));
  REQUIRE(write_file_bytes(client_key, client_bundle->leaf_key_pem));
  REQUIRE(write_file_bytes(rogue_cert, untrusted_client->chain_pem));
  REQUIRE(write_file_bytes(rogue_key, untrusted_client->leaf_key_pem));

  http::TlsServerOptions opts;
  opts.cert_pem = server_bundle->chain_pem;
  opts.key_pem = server_bundle->leaf_key_pem;
  opts.client_ca_file = client_ca;
  opts.require_client_cert = true;

  RunningTlsServer server;
  REQUIRE(server.start([](const http::Request&) { return kiwaii::test::text_response(http::Status::Ok, "mtls-ok"); },
                       opts));

  // Without a client cert: rejected.
  const auto [no_cert_ok, no_cert_ver] = openssl_probe(server.port, TLS1_3_VERSION, TLS1_3_VERSION, server_ca);
  CHECK_FALSE(no_cert_ok);
  static_cast<void>(no_cert_ver);

  // With an untrusted client cert: rejected.
  const auto [rogue_ok, rogue_ver] =
      openssl_probe(server.port, TLS1_3_VERSION, TLS1_3_VERSION, server_ca, rogue_cert, rogue_key);
  CHECK_FALSE(rogue_ok);
  static_cast<void>(rogue_ver);

  // With a trusted client cert: accepted.
  const auto [trusted_ok, trusted_ver] =
      openssl_probe(server.port, TLS1_3_VERSION, TLS1_3_VERSION, server_ca, client_cert, client_key);
  CHECK(trusted_ok);
  CHECK(trusted_ver == "TLSv1.3");

  server.stop();
}

TEST_CASE("https server: stalled TLS handshake times out cleanly") {
  const auto bundle = CaBundle::generate("localhost", "DNS:localhost,IP:127.0.0.1");
  REQUIRE(bundle.has_value());
  TestCert dir;
  const std::string chain_path = dir.directory + "/stalled_chain.pem";
  const std::string key_path = dir.directory + "/stalled_leaf.key";
  REQUIRE(write_file_bytes(chain_path, bundle->chain_pem));
  REQUIRE(write_file_bytes(key_path, bundle->leaf_key_pem));

  http::TlsServerOptions opts;
  opts.cert_file = chain_path;
  opts.key_file = key_path;
  opts.handshake_timeout = std::chrono::milliseconds{150};

  RunningTlsServer server;
  REQUIRE(server.start([](const http::Request&) { return kiwaii::test::text_response(http::Status::Ok, "ok"); }, opts));

  // Connect and send nothing; server must close the socket after handshake_timeout.
  kiwaii::test::RawConn stalled{server.port};
  REQUIRE(stalled.ok());
  stalled.set_recv_timeout(2000);
  const auto start = std::chrono::steady_clock::now();
  std::string out;
  const auto outcome = stalled.recv_once(out);
  const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
  CHECK(outcome == kiwaii::test::RawConn::RecvOutcome::EndOfStream);
  CHECK(elapsed.count() < 1500);

  server.stop();
}

TEST_CASE("https client: multi-fiber concurrency and transparent retry on server-closed pooled TLS connection") {
  const auto bundle = CaBundle::generate("localhost", "DNS:localhost,IP:127.0.0.1");
  REQUIRE(bundle.has_value());
  TestCert dir;
  const std::string ca_path = dir.directory + "/pool_ca.pem";
  const std::string chain_path = dir.directory + "/pool_chain.pem";
  const std::string key_path = dir.directory + "/pool_leaf.key";
  REQUIRE(write_file_bytes(ca_path, bundle->ca_pem));
  REQUIRE(write_file_bytes(chain_path, bundle->chain_pem));
  REQUIRE(write_file_bytes(key_path, bundle->leaf_key_pem));

  SUBCASE("concurrent HTTPS fibers share one Client and tls::Context") {
    http::TlsServerOptions opts;
    opts.cert_file = chain_path;
    opts.key_file = key_path;

    RunningTlsServer server;
    REQUIRE(server.start(
        [](const http::Request& req) -> http::ServerResponseBuilder {
          return kiwaii::test::text_response(http::Status::Ok, "tls:" + std::string{req.path()});
        },
        opts));

    constexpr std::uint64_t k_fibers = 8;
    std::atomic<std::uint64_t> ok_count{0};

    const auto res = kiwaii::test::run_fiber([&]() -> bool {
      http::ClientOptions copts;
      copts.ca_file = ca_path;
      auto client = http::Client::create(copts);
      if (!client.has_value()) {
        return false;
      }
      for (std::uint64_t wave = 0; wave < 2; wave += 1) {
        dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
          for (std::uint64_t i = 0; i < k_fibers; i += 1) {
            sw.fork([&, wave, i]() {
              const std::string path = "/w" + std::to_string(wave) + "/f" + std::to_string(i);
              auto r = client->get(make_https_url(server.port, path));
              if (r.has_value() && http::value(r->status) == 200 && std::string_view{r->body} == "tls:" + path) {
                ok_count.fetch_add(1);
              }
            });
          }
        });
      }
      return true;
    });
    REQUIRE(res.has_value());
    CHECK(*res);
    CHECK(ok_count.load() == k_fibers * 2U);
    server.stop();
  }

  SUBCASE("server closing idle TLS keep-alive connection triggers transparent retry") {
    http::TlsServerOptions opts;
    opts.cert_file = chain_path;
    opts.key_file = key_path;
    opts.keep_alive_timeout = std::chrono::milliseconds{60};

    RunningTlsServer server;
    REQUIRE(server.start(
        [](const http::Request& req) -> http::ServerResponseBuilder {
          return kiwaii::test::text_response(http::Status::Ok, "ok:" + std::string{req.path()});
        },
        opts));

    const auto res = kiwaii::test::run_fiber([&]() -> dojio::Result<std::pair<std::string, std::string>> {
      http::ClientOptions copts;
      copts.ca_file = ca_path;
      auto client = http::Client::create(copts);
      if (!client.has_value()) {
        return tl::unexpected(client.error());
      }
      auto r1 = client->get(make_https_url(server.port, "/first"));
      if (!r1.has_value()) {
        return tl::unexpected(r1.error());
      }
      // Wait longer than server keep_alive_timeout so the server closes the idle TLS session.
      static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{180}));
      auto r2 = client->get(make_https_url(server.port, "/second"));
      if (!r2.has_value()) {
        return tl::unexpected(r2.error());
      }
      return std::pair<std::string, std::string>{std::string{r1->body}, std::string{r2->body}};
    });
    REQUIRE(res.has_value());
    REQUIRE(res->has_value());
    CHECK(res->value().first == "ok:/first");
    CHECK(res->value().second == "ok:/second");
    server.stop();
  }

  SUBCASE("shared Client handles mixed concurrent plain HTTP and HTTPS fibers") {
    http::TlsServerOptions tls_opts;
    tls_opts.cert_file = chain_path;
    tls_opts.key_file = key_path;
    RunningTlsServer tls_server;
    REQUIRE(tls_server.start(
        [](const http::Request& req) -> http::ServerResponseBuilder {
          return kiwaii::test::text_response(http::Status::Ok, "https:" + std::string{req.path()});
        },
        tls_opts));

    kiwaii::test::RunningServer plain_server;
    plain_server.start([](const http::Request& req) -> http::ServerResponseBuilder {
      return kiwaii::test::text_response(http::Status::Ok, "http:" + std::string{req.path()});
    });
    REQUIRE(plain_server.port != 0);

    constexpr std::uint64_t k_pairs = 8;
    std::atomic<std::uint64_t> ok_count{0};

    const auto res = kiwaii::test::run_fiber([&]() -> bool {
      http::ClientOptions copts;
      copts.ca_file = ca_path;
      auto client = http::Client::create(copts);
      if (!client.has_value()) {
        return false;
      }
      dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
        for (std::uint64_t i = 0; i < k_pairs; i += 1) {
          sw.fork([&, i]() {
            const std::string p = "/s" + std::to_string(i);
            auto r_tls = client->get(make_https_url(tls_server.port, p));
            if (r_tls.has_value() && std::string_view{r_tls->body} == "https:" + p) {
              ok_count.fetch_add(1);
            }
          });
          sw.fork([&, i]() {
            http::Url plain_url;
            plain_url.scheme = "http";
            plain_url.host = "127.0.0.1";
            plain_url.port = plain_server.port;
            plain_url.target = std::pmr::string{"/p" + std::to_string(i)};
            auto r_plain = client->get(plain_url);
            if (r_plain.has_value() && std::string_view{r_plain->body} == "http:/p" + std::to_string(i)) {
              ok_count.fetch_add(1);
            }
          });
        }
      });
      return true;
    });

    REQUIRE(res.has_value());
    CHECK(*res);
    CHECK(ok_count.load() == k_pairs * 2U);
    tls_server.stop();
  }
}

TEST_CASE("transport: TlsTransport composes TcpTransport and exchanges encrypted data via Transport variant") {
  const auto bundle = CaBundle::generate("localhost", "DNS:localhost,IP:127.0.0.1");
  REQUIRE(bundle.has_value());
  TestCert dir;
  const std::string ca_path = dir.directory + "/tr_ca.pem";
  const std::string chain_path = dir.directory + "/tr_chain.pem";
  const std::string key_path = dir.directory + "/tr_leaf.key";
  REQUIRE(write_file_bytes(ca_path, bundle->ca_pem));
  REQUIRE(write_file_bytes(chain_path, bundle->chain_pem));
  REQUIRE(write_file_bytes(key_path, bundle->leaf_key_pem));

  const auto run = kiwaii::test::run_fiber([&]() -> bool {
    int fds[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds) != 0) { // C API boundary
      return false;
    }

    tls::ServerConfig scfg;
    scfg.cert_file = chain_path;
    scfg.key_file = key_path;
    auto srv_ctx = tls::Context::create_server(scfg);
    auto cli_ctx = tls::Context::create(ca_path, true);
    if (!srv_ctx.has_value() || !cli_ctx.has_value()) {
      ::close(fds[0]); // C API boundary
      ::close(fds[1]); // C API boundary
      return false;
    }
    auto srv_sess = tls::Session::create_server(**srv_ctx);
    auto cli_sess = tls::Session::create(**cli_ctx, "localhost");
    if (!srv_sess.has_value() || !cli_sess.has_value()) {
      ::close(fds[0]); // C API boundary
      ::close(fds[1]); // C API boundary
      return false;
    }

    http::detail::Transport client_t{std::in_place_type<http::detail::TlsTransport>,
                                     http::detail::TcpTransport{dojio::FileDescriptor{fds[0]}, 4096U}, *cli_ctx,
                                     std::move(*cli_sess), 4096U};
    http::detail::Transport server_t{std::in_place_type<http::detail::TlsTransport>,
                                     http::detail::TcpTransport{dojio::FileDescriptor{fds[1]}, 4096U}, *srv_ctx,
                                     std::move(*srv_sess), 4096U};

    if (!std::holds_alternative<http::detail::TlsTransport>(client_t) ||
        !std::get<http::detail::TlsTransport>(client_t).underlying().is_open()) {
      return false;
    }

    bool client_ok = false;
    bool server_ok = false;
    const std::string payload(64 * 1024, 'T');

    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      sw.fork([&]() {
        if (!http::detail::transport_handshake(server_t, std::chrono::milliseconds{2000},
                                               std::chrono::milliseconds{2000}, false)
                 .has_value()) {
          return;
        }
        std::string recvd;
        while (recvd.size() < payload.size()) {
          auto r = http::detail::transport_recv_into(server_t, recvd, std::chrono::milliseconds{2000},
                                                     std::chrono::milliseconds{2000});
          if (!r.has_value() || *r <= 0) {
            return;
          }
        }
        if (recvd != payload) {
          return;
        }
        if (!http::detail::transport_send(server_t, "ack-tls", std::chrono::milliseconds{2000}).has_value()) {
          return;
        }
        static_cast<void>(http::detail::transport_close(server_t, std::chrono::milliseconds{1000}, true));
        server_ok = true;
      });
      sw.fork([&]() {
        if (!http::detail::transport_handshake(client_t, std::chrono::milliseconds{2000},
                                               std::chrono::milliseconds{2000}, true)
                 .has_value()) {
          return;
        }
        if (!http::detail::transport_send(client_t, payload, std::chrono::milliseconds{2000}).has_value()) {
          return;
        }
        std::string reply;
        while (reply.size() < 7U) {
          auto r = http::detail::transport_recv_into(client_t, reply, std::chrono::milliseconds{2000},
                                                     std::chrono::milliseconds{2000});
          if (!r.has_value() || *r <= 0) {
            return;
          }
        }
        // After server's graceful close_notify, next recv_into returns 0 (EOF).
        auto eof = http::detail::transport_recv_into(client_t, reply, std::chrono::milliseconds{2000},
                                                     std::chrono::milliseconds{2000});
        client_ok = (reply == "ack-tls") && eof.has_value() && (*eof == 0);
        static_cast<void>(http::detail::transport_close(client_t, std::chrono::milliseconds{1000}, false));
      });
    });

    return client_ok && server_ok && !http::detail::transport_is_open(client_t) &&
           !http::detail::transport_is_open(server_t);
  });

  REQUIRE(run.has_value());
  CHECK(*run);
}
