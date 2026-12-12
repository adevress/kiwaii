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

#include "test_util.hpp"

namespace http = kiwaii::http;

namespace {

/// Writes a self-signed certificate (CN=localhost, SAN localhost + 127.0.0.1)
/// and its private key as PEM files. Returns false on any OpenSSL error.
bool write_self_signed(const std::string& cert_path, const std::string& key_path) {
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
  X509_EXTENSION* ext =
      X509V3_EXT_conf_nid(nullptr, &context, NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1"); // C API boundary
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

std::unique_ptr<dojio::RingEngine> make_engine() {
  return dojio::result_or_fail(dojio::RingEngine::create(dojio::RingEngineOptions{.entries = 128}),
                               "test: ring engine");
}

} // namespace

TEST_CASE("https client: TLS GET against a local server") {
  TestCert cert;
  REQUIRE(write_self_signed(cert.cert_path, cert.key_path));
  TlsServer server;
  REQUIRE(server.start(cert.cert_path, cert.key_path));

  auto engine = make_engine();
  http::ClientOptions options;
  options.set_tls(true);
  options.server_name = "localhost";
  options.ca_file = cert.cert_path;
  http::HttpClient client{*engine, options};

  http::Url url;
  url.scheme = "https";
  url.host = "localhost";
  url.port = server.port;
  url.target = "/";

  bool connected = false;
  std::optional<dojio::Result<http::Response>> result;
  kiwaii::test::connect(
      client, dojio::Ipv4Endpoint::loopback(server.port),
      [connected_ptr = &connected, result_ptr = &result, engine_ptr = engine.get()](dojio::Result<void> r) {
        *connected_ptr = r.has_value();
        if (!r.has_value()) {
          *result_ptr = dojio::Result<http::Response>{tl::unexpected(r.error())};
          engine_ptr->request_stop();
        }
      });
  kiwaii::test::request(client, http::make_request(http::Method::Get, url),
                        [result_ptr = &result, engine_ptr = engine.get()](dojio::Result<http::Response> r) {
                          *result_ptr = std::move(r);
                          engine_ptr->request_stop();
                        });
  engine->process(dojio::RingEngine::ProcessMode::Forever);

  REQUIRE(connected);
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  CHECK(http::value(result->value().status) == 200);
  CHECK(result->value().body == "hello world");
  client.close();
  engine->process(dojio::RingEngine::ProcessMode::Batch);
  server.stop();
}

TEST_CASE("https client: verify_peer=false accepts a self-signed certificate") {
  TestCert cert;
  REQUIRE(write_self_signed(cert.cert_path, cert.key_path));
  TlsServer server;
  REQUIRE(server.start(cert.cert_path, cert.key_path));

  auto engine = make_engine();
  http::ClientOptions options;
  options.set_tls(true);
  options.server_name = "localhost";
  options.set_verify_peer(false); // no CA configured: accept the self-signed cert (curl -k)
  http::HttpClient client{*engine, options};

  http::Url url;
  url.scheme = "https";
  url.host = "localhost";
  url.port = server.port;
  url.target = "/";

  bool connected = false;
  std::optional<dojio::Result<http::Response>> result;
  kiwaii::test::connect(
      client, dojio::Ipv4Endpoint::loopback(server.port),
      [connected_ptr = &connected, result_ptr = &result, engine_ptr = engine.get()](dojio::Result<void> r) {
        *connected_ptr = r.has_value();
        if (!r.has_value()) {
          *result_ptr = dojio::Result<http::Response>{tl::unexpected(r.error())};
          engine_ptr->request_stop();
        }
      });
  kiwaii::test::request(client, http::make_request(http::Method::Get, url),
                        [result_ptr = &result, engine_ptr = engine.get()](dojio::Result<http::Response> r) {
                          *result_ptr = std::move(r);
                          engine_ptr->request_stop();
                        });
  engine->process(dojio::RingEngine::ProcessMode::Forever);

  REQUIRE(connected);
  REQUIRE(result.has_value());
  REQUIRE(result->has_value());
  CHECK(http::value(result->value().status) == 200);
  CHECK(result->value().body == "hello world");
  client.close();
  engine->process(dojio::RingEngine::ProcessMode::Batch);
  server.stop();
}

TEST_CASE("https client: a host name mismatch fails the handshake") {
  TestCert cert;
  REQUIRE(write_self_signed(cert.cert_path, cert.key_path));
  TlsServer server;
  REQUIRE(server.start(cert.cert_path, cert.key_path));

  auto engine = make_engine();
  http::ClientOptions options;
  options.set_tls(true);
  options.server_name = "wrong.example"; // not in the certificate SANs
  options.ca_file = cert.cert_path;
  http::HttpClient client{*engine, options};

  bool connected = true;
  std::optional<dojio::Result<void>> connect_result;
  kiwaii::test::connect(client, dojio::Ipv4Endpoint::loopback(server.port),
                        [connected_ptr = &connected, connect_result_ptr = &connect_result,
                         engine_ptr = engine.get()](dojio::Result<void> r) {
                          *connected_ptr = r.has_value();
                          *connect_result_ptr = std::move(r);
                          engine_ptr->request_stop();
                        });
  engine->process(dojio::RingEngine::ProcessMode::Forever);

  CHECK_FALSE(connected);
  REQUIRE(connect_result.has_value());
  CHECK_FALSE(connect_result->has_value());
  client.close();
  engine->process(dojio::RingEngine::ProcessMode::Batch);
  server.stop();
}
