#include <kiwaii/tls/tls.hpp>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <array>
#include <bitset>
#include <memory_resource>
#include <utility>

#include <dojio/contracts.hpp>

namespace kiwaii::tls {

namespace {

/// Drains the OpenSSL error queue into a readable string.
std::string drain_error_queue() {
  std::string message;
  unsigned long code = 0;
  while ((code = ERR_get_error()) != 0) {
    std::array<char, 256> buffer{};
    ERR_error_string_n(code, buffer.data(), buffer.size()); // C API boundary
    if (!message.empty()) {
      message += "; ";
    }
    message += buffer.data();
  }
  if (message.empty()) {
    message = "unknown TLS error";
  }
  return message;
}

Session::Status map_ssl_error(SSL* ssl, int ret, std::string& error) {
  const int err = SSL_get_error(ssl, ret);
  switch (err) {
  case SSL_ERROR_WANT_READ:
    return Session::Status::WantRead;
  case SSL_ERROR_WANT_WRITE:
    return Session::Status::WantWrite;
  case SSL_ERROR_ZERO_RETURN:
    return Session::Status::Closed;
  case SSL_ERROR_SYSCALL:
  case SSL_ERROR_SSL:
  default:
    error = drain_error_queue();
    return Session::Status::Error;
  }
}

int to_openssl_version(ProtocolVersion version) noexcept {
  switch (version) {
  case ProtocolVersion::Tls1_2:
    return TLS1_2_VERSION;
  case ProtocolVersion::Tls1_3:
  default:
    return TLS1_3_VERSION;
  }
}

tl::expected<SSL*, std::string> create_ssl_with_memory_bios(SSL_CTX* ctx) {
  SSL* ssl = SSL_new(ctx); // C API boundary
  if (ssl == nullptr) {
    return tl::unexpected(std::string{"SSL_new failed: "} + drain_error_queue());
  }
  BIO* rbio = BIO_new(BIO_s_mem()); // C API boundary
  BIO* wbio = BIO_new(BIO_s_mem()); // C API boundary
  if (rbio == nullptr || wbio == nullptr) {
    if (rbio != nullptr) {
      BIO_free(rbio); // C API boundary
    }
    if (wbio != nullptr) {
      BIO_free(wbio); // C API boundary
    }
    SSL_free(ssl); // C API boundary
    return tl::unexpected(std::string{"BIO_new failed: "} + drain_error_queue());
  }
  // an empty memory BIO must report a retry (-1), not an EOF (0)
  BIO_set_mem_eof_return(rbio, -1); // C API boundary
  BIO_set_mem_eof_return(wbio, -1); // C API boundary
  SSL_set_bio(ssl, rbio, wbio);     // the SSL now owns both BIOs
  return ssl;
}

} // namespace

struct Context::Impl {
  static constexpr std::size_t k_verify_peer = 0;
  static constexpr std::size_t k_is_server = 1;

  SSL_CTX* ctx = nullptr;
  std::bitset<2> flags{1ULL << k_verify_peer};

  ~Impl() {
    if (ctx != nullptr) {
      SSL_CTX_free(ctx); // C API boundary
    }
  }
};

struct Session::Impl {
  SSL* ssl = nullptr; // owns the read/write BIOs once SSL_set_bio is called
  bool handshake_done = false;
  std::string error;

  ~Impl() {
    if (ssl != nullptr) {
      SSL_free(ssl); // C API boundary
    }
  }
};

Context::Context(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

Context::~Context() = default;

Context::Impl& Context::impl() const {
  dojio::enforce_invariant(impl_ != nullptr);
  return *impl_;
}

bool Context::verify_peer() const { return impl_ != nullptr && impl_->flags.test(Impl::k_verify_peer); }

bool Context::is_server() const { return impl_ != nullptr && impl_->flags.test(Impl::k_is_server); }

tl::expected<dojio::SharedValue<Context>, std::string> Context::create(std::string_view ca_file, bool verify_peer) {
  ERR_clear_error(); // C API boundary
  auto impl = std::make_unique<Impl>();
  impl->ctx = SSL_CTX_new(TLS_client_method()); // C API boundary
  if (impl->ctx == nullptr) {
    return tl::unexpected(std::string{"SSL_CTX_new failed: "} + drain_error_queue());
  }
  impl->flags.set(Impl::k_verify_peer, verify_peer);
  impl->flags.set(Impl::k_is_server, false);
  // modern protocol floor
  SSL_CTX_set_min_proto_version(impl->ctx, TLS1_2_VERSION); // C API boundary
  // no renegotiation: TLS 1.3 does not renegotiate and a TLS 1.2 fallback must
  // not let a peer trigger renegotiation (RFC 9110 / CVE-2011-1473 class)
  SSL_CTX_set_options(impl->ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION); // C API boundary
  if (!verify_peer) {
    // accept any peer certificate, self-signed included (curl -k / --insecure)
    SSL_CTX_set_verify(impl->ctx, SSL_VERIFY_NONE, nullptr); // C API boundary
  } else {
    SSL_CTX_set_verify(impl->ctx, SSL_VERIFY_PEER, nullptr); // C API boundary
    const bool trust_loaded =
        ca_file.empty() ? SSL_CTX_set_default_verify_paths(impl->ctx) == 1 // C API boundary
                        : SSL_CTX_load_verify_locations(impl->ctx, std::string{ca_file}.c_str(), nullptr) == 1;
    if (!trust_loaded) {
      // no usable trust store: sessions would fail verification, which is safer
      // than silently trusting anything, but the context itself is unusable
      std::string prefix = ca_file.empty() ? "failed to load default CA trust store: "
                                           : "failed to load CA file '" + std::string{ca_file} + "': ";
      return tl::unexpected(std::move(prefix) + drain_error_queue());
    }
  }
  return dojio::SharedValue<Context>::make_with_allocator(std::pmr::new_delete_resource(), std::move(impl));
}

tl::expected<dojio::SharedValue<Context>, std::string> Context::create_server(const ServerConfig& config) {
  if (config.cert_file.empty() || config.key_file.empty()) {
    return tl::unexpected(std::string{"server TLS config requires both cert_file and key_file"});
  }
  if (static_cast<std::uint8_t>(config.min_version) > static_cast<std::uint8_t>(config.max_version)) {
    return tl::unexpected(std::string{"server TLS min_version must not exceed max_version"});
  }

  ERR_clear_error(); // C API boundary
  auto impl = std::make_unique<Impl>();
  impl->ctx = SSL_CTX_new(TLS_server_method()); // C API boundary
  if (impl->ctx == nullptr) {
    return tl::unexpected(std::string{"SSL_CTX_new failed: "} + drain_error_queue());
  }
  impl->flags.set(Impl::k_is_server, true);
  impl->flags.set(Impl::k_verify_peer, false);

  const int min_proto = to_openssl_version(config.min_version);
  const int max_proto = to_openssl_version(config.max_version);
  if (SSL_CTX_set_min_proto_version(impl->ctx, min_proto) != 1 || // C API boundary
      SSL_CTX_set_max_proto_version(impl->ctx, max_proto) != 1) { // C API boundary
    return tl::unexpected(std::string{"failed to set TLS protocol version bounds: "} + drain_error_queue());
  }
  SSL_CTX_set_options(impl->ctx,
                      SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_SINGLE_DH_USE | SSL_OP_SINGLE_ECDH_USE |
                          SSL_OP_CIPHER_SERVER_PREFERENCE); // C API boundary

  if (!config.cipher_suites.empty()) {
    if (SSL_CTX_set_ciphersuites(impl->ctx, config.cipher_suites.c_str()) != 1) { // C API boundary
      return tl::unexpected(std::string{"SSL_CTX_set_ciphersuites failed: "} + drain_error_queue());
    }
  }

  if (SSL_CTX_use_certificate_chain_file(impl->ctx, config.cert_file.c_str()) != 1) { // C API boundary
    return tl::unexpected(std::string{"failed to load certificate file '"} + config.cert_file +
                          "': " + drain_error_queue());
  }
  if (SSL_CTX_use_PrivateKey_file(impl->ctx, config.key_file.c_str(), SSL_FILETYPE_PEM) != 1) { // C API boundary
    return tl::unexpected(std::string{"failed to load private key file '"} + config.key_file +
                          "': " + drain_error_queue());
  }

  if (SSL_CTX_check_private_key(impl->ctx) != 1) { // C API boundary
    return tl::unexpected(std::string{"private key does not match certificate: "} + drain_error_queue());
  }

  SSL_CTX_set_verify(impl->ctx, SSL_VERIFY_NONE, nullptr); // C API boundary

  return dojio::SharedValue<Context>::make_with_allocator(std::pmr::new_delete_resource(), std::move(impl));
}

Session::Session(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

Session::~Session() = default;

tl::expected<std::unique_ptr<Session>, std::string> Session::create(Context& context, std::string_view server_name) {
  auto ssl = create_ssl_with_memory_bios(context.impl().ctx);
  if (!ssl.has_value()) {
    return tl::unexpected(ssl.error());
  }
  auto impl = std::make_unique<Impl>();
  impl->ssl = *ssl;
  SSL_set_connect_state(impl->ssl); // C API boundary
  if (!server_name.empty()) {
    const std::string host{server_name};
    // SNI (RFC 6066) and host name verification (RFC 6125)
    SSL_set_tlsext_host_name(impl->ssl, host.c_str()); // C API boundary
    SSL_set1_host(impl->ssl, host.c_str());            // C API boundary
  }
  return std::unique_ptr<Session>(new Session(std::move(impl)));
}

tl::expected<std::unique_ptr<Session>, std::string> Session::create_server(Context& context) {
  if (!context.is_server()) {
    return tl::unexpected(std::string{"Session::create_server requires a server Context"});
  }
  auto ssl = create_ssl_with_memory_bios(context.impl().ctx);
  if (!ssl.has_value()) {
    return tl::unexpected(ssl.error());
  }
  auto impl = std::make_unique<Impl>();
  impl->ssl = *ssl;
  SSL_set_accept_state(impl->ssl); // C API boundary
  return std::unique_ptr<Session>(new Session(std::move(impl)));
}

Session::Status Session::handshake() {
  dojio::enforce_precondition(impl_ != nullptr && impl_->ssl != nullptr);
  const int ret = SSL_do_handshake(impl_->ssl); // C API boundary
  if (ret == 1) {
    impl_->handshake_done = true;
    return Status::Ok;
  }
  return map_ssl_error(impl_->ssl, ret, impl_->error);
}

bool Session::handshake_completed() const { return impl_ != nullptr && impl_->handshake_done; }

bool Session::verify_ok() const {
  if (impl_ == nullptr || impl_->ssl == nullptr) {
    return false;
  }
  return SSL_get_verify_result(impl_->ssl) == X509_V_OK; // C API boundary
}

Session::Status Session::read(std::span<std::byte> out, std::uint64_t& n) {
  dojio::enforce_precondition(impl_ != nullptr && impl_->ssl != nullptr);
  n = 0;
  if (out.empty()) {
    return Status::Ok;
  }
  const int ret = SSL_read(impl_->ssl, out.data(), static_cast<int>(out.size())); // C API boundary
  if (ret > 0) {
    n = static_cast<std::uint64_t>(ret);
    return Status::Ok;
  }
  return map_ssl_error(impl_->ssl, ret, impl_->error);
}

Session::Status Session::write(std::span<const std::byte> in, std::uint64_t& n) {
  dojio::enforce_precondition(impl_ != nullptr && impl_->ssl != nullptr);
  n = 0;
  if (in.empty()) {
    return Status::Ok;
  }
  const int ret = SSL_write(impl_->ssl, in.data(), static_cast<int>(in.size())); // C API boundary
  if (ret > 0) {
    n = static_cast<std::uint64_t>(ret);
    return Status::Ok;
  }
  return map_ssl_error(impl_->ssl, ret, impl_->error);
}

void Session::feed(std::span<const std::byte> encrypted) {
  dojio::enforce_precondition(impl_ != nullptr && impl_->ssl != nullptr);
  if (encrypted.empty()) {
    return;
  }
  BIO* rbio = SSL_get_rbio(impl_->ssl); // C API boundary
  dojio::enforce_invariant(rbio != nullptr);
  std::uint64_t offset = 0;
  while (offset < static_cast<std::uint64_t>(encrypted.size())) {
    const int written =
        BIO_write(rbio, encrypted.data() + static_cast<std::ptrdiff_t>(offset),
                  static_cast<int>(encrypted.size() - static_cast<std::size_t>(offset))); // C API boundary
    if (written <= 0) {
      break; // memory BIOs grow, so this should not happen
    }
    offset += static_cast<std::uint64_t>(written);
  }
}

std::uint64_t Session::pending_output() const {
  if (impl_ == nullptr || impl_->ssl == nullptr) {
    return 0;
  }
  BIO* wbio = SSL_get_wbio(impl_->ssl); // C API boundary
  if (wbio == nullptr) {
    return 0;
  }
  return static_cast<std::uint64_t>(BIO_ctrl_pending(wbio)); // C API boundary
}

std::uint64_t Session::drain_output(std::span<std::byte> out) {
  dojio::enforce_precondition(impl_ != nullptr && impl_->ssl != nullptr);
  if (out.empty()) {
    return 0;
  }
  BIO* wbio = SSL_get_wbio(impl_->ssl); // C API boundary
  if (wbio == nullptr) {
    return 0;
  }
  const int read = BIO_read(wbio, out.data(), static_cast<int>(out.size())); // C API boundary
  return read > 0 ? static_cast<std::uint64_t>(read) : 0;
}

Session::Status Session::shutdown() {
  dojio::enforce_precondition(impl_ != nullptr && impl_->ssl != nullptr);
  const int ret = SSL_shutdown(impl_->ssl); // C API boundary
  if (ret == 1) {
    return Status::Closed;
  }
  if (ret == 0) {
    return Status::WantWrite;
  }
  return map_ssl_error(impl_->ssl, ret, impl_->error);
}

std::string Session::protocol_version() const {
  if (impl_ == nullptr || impl_->ssl == nullptr || !impl_->handshake_done) {
    return {};
  }
  const char* version = SSL_get_version(impl_->ssl); // C API boundary
  return version != nullptr ? std::string{version} : std::string{};
}

std::string Session::cipher_name() const {
  if (impl_ == nullptr || impl_->ssl == nullptr || !impl_->handshake_done) {
    return {};
  }
  const char* cipher = SSL_get_cipher_name(impl_->ssl); // C API boundary
  return cipher != nullptr ? std::string{cipher} : std::string{};
}

std::string Session::last_error() const { return impl_ != nullptr ? impl_->error : std::string{"no session"}; }

} // namespace kiwaii::tls
