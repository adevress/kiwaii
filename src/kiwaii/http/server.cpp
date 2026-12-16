#include <kiwaii/http/server.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <bitset>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

#include <dojio/dojio.hpp>

#include <kiwaii/http/compression.hpp>
#include <kiwaii/http/parser.hpp>
#include <kiwaii/http/url.hpp>

#include "../net_io.hpp"

namespace kiwaii::http {

namespace {

/// Appends Accept-Encoding to a Vary header (creating it when absent), without duplicating it.
void add_vary_accept_encoding(HeadersWriter& headers) {
  const auto vary = headers.get(header_names::vary);
  if (!vary.has_value()) {
    headers.set(header_names::vary, header_names::accept_encoding);
    return;
  }
  std::string merged{*vary};
  bool found = false;
  std::uint64_t start = 0;
  const std::uint64_t n = static_cast<std::uint64_t>(merged.size());
  while (start <= n) {
    const auto comma = merged.find(',', static_cast<std::size_t>(start));
    const std::uint64_t end = comma == std::string::npos ? n : static_cast<std::uint64_t>(comma);
    std::string_view token =
        std::string_view{merged}.substr(static_cast<std::size_t>(start), static_cast<std::size_t>(end - start));
    while (!token.empty() && (token.front() == ' ' || token.front() == '\t')) {
      token.remove_prefix(1);
    }
    while (!token.empty() && (token.back() == ' ' || token.back() == '\t')) {
      token.remove_suffix(1);
    }
    if (header_name_equals(token, header_names::accept_encoding)) {
      found = true;
      break;
    }
    if (comma == std::string::npos) {
      break;
    }
    start = static_cast<std::uint64_t>(comma) + 1;
  }
  if (!found) {
    merged += ", ";
    merged += header_names::accept_encoding;
    headers.set(header_names::vary, std::move(merged));
  }
}

/// Appends the decimal representation of value to out (hot path: no fmt).
void append_uint(std::string& out, std::uint64_t value) {
  char buf[20];
  const auto [end, ec] = std::to_chars(buf, buf + sizeof(buf), value);
  (void)ec;
  out.append(buf, static_cast<std::size_t>(end - buf));
}

/// Formats value into buf and returns the view (for a header value).
std::string_view format_uint(char* buf, std::size_t size, std::uint64_t value) {
  const auto [end, ec] = std::to_chars(buf, buf + size, value);
  (void)ec;
  return std::string_view{buf, static_cast<std::size_t>(end - buf)};
}

/// Appends one chunk in chunked transfer encoding to out.
void frame_chunk(std::string& out, std::string_view data) {
  char header[20];
  const auto [end, ec] = std::to_chars(header, header + sizeof(header), data.size(), 16);
  (void)ec;
  out.append(header, static_cast<std::size_t>(end - header));
  out += "\r\n";
  out.append(data.data(), data.size());
  out += "\r\n";
}

void set_tcp_nodelay(std::int32_t fd) {
  const std::int32_t one = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
}

[[nodiscard]] bool is_io_timeout(const dojio::ErrorCode& error) {
  return std::holds_alternative<dojio::IoError>(error) && std::get<dojio::IoError>(error).value == -ETIMEDOUT;
}

[[nodiscard]] std::string_view memory_body_view(const ServerResponseBuilder::Body& body) {
  if (const auto* text = std::get_if<std::pmr::string>(&body)) {
    return *text;
  }
  if (const auto* bytes = std::get_if<std::pmr::vector<std::byte>>(&body)) {
    if (bytes->empty()) {
      return {};
    }
    return {reinterpret_cast<const char*>(bytes->data()), bytes->size()};
  }
  return {};
}

} // namespace

/// Server implementation state shared by the accept loop and connection fibers.
struct HttpServer::Impl {
  dojio::FileDescriptor fd{-1};
  dojio::IpEndpoint endpoint{};
  ServerOptions options;
  dojio::SharedValue<tls::Context> tls_context;
  std::chrono::milliseconds tls_handshake_timeout{10000};
  std::uint16_t bound_port = 0;
  std::string date_cache;
  std::time_t date_time = 0;
  bool stop_requested = false;
  std::unique_ptr<dojio::effio::Promise<void>> stop_signal;
  std::uint32_t active_connections = 0;

  [[nodiscard]] std::string_view current_date() {
    const std::time_t now = std::time(nullptr);
    if (now != date_time || date_cache.empty()) {
      date_time = now;
      date_cache = http_date_now();
    }
    return date_cache;
  }

  [[nodiscard]] std::string_view safe_server_name() const noexcept {
    if (options.server_name.empty()) {
      return {};
    }
    if (is_valid_header_value(options.server_name)) {
      return options.server_name;
    }
    return "kiwaii/0.1";
  }

  static dojio::Result<std::unique_ptr<Impl>> create(dojio::IpEndpoint ep, ServerOptions opts,
                                                     dojio::SharedValue<tls::Context> tls_ctx,
                                                     std::chrono::milliseconds hs_timeout);
};

namespace {

/// Plain TCP transport for ServerConnection.
struct PlainTransport {
  dojio::FileDescriptor fd{-1};
  kiwaii::detail::IoBuffer rx;

  PlainTransport(dojio::FileDescriptor socket_fd, std::uint32_t read_buffer_size)
      : fd(socket_fd), rx(read_buffer_size) {}

  [[nodiscard]] bool handshake(std::chrono::milliseconds) { return true; }

  [[nodiscard]] bool write(std::string_view data, std::chrono::milliseconds timeout) {
    if (dojio::effio::check_cancelled()) {
      return false;
    }
    return kiwaii::detail::send_all(fd, data, timeout).has_value();
  }

  /// Receives more bytes into input. Returns 1 on data, 0 on EOF, -2 on timeout, -1 on error.
  [[nodiscard]] int recv_more(std::string& input, std::chrono::milliseconds timeout, std::chrono::milliseconds) {
    if (dojio::effio::check_cancelled()) {
      return -1;
    }
    rx.reset();
    auto received = kiwaii::detail::io_with_timeout(dojio::recv(fd, std::move(rx)), timeout);
    if (!received.has_value()) {
      if (is_io_timeout(received.error())) {
        return -2; // timeout of the current phase deadline
      }
      return -1;
    }
    rx = std::move(received->buffer);
    if (received->size == 0) {
      return 0;
    }
    input.append(rx.data(), static_cast<std::size_t>(received->size));
    return 1;
  }

  void close(std::chrono::milliseconds) {
    if (fd) {
      kiwaii::detail::close_fd(fd);
      fd = dojio::FileDescriptor{-1};
    }
  }
};

/// TLS transport for ServerConnection, pumping an OpenSSL memory-BIO Session
/// over the non-blocking dojio socket.
struct TlsTransport {
  dojio::FileDescriptor fd{-1};
  std::unique_ptr<tls::Session> session;
  kiwaii::detail::IoBuffer rx;
  std::vector<std::byte> plain_buf;
  std::string tls_out;
  std::chrono::milliseconds handshake_timeout{10000};

  TlsTransport(dojio::FileDescriptor socket_fd, std::unique_ptr<tls::Session> tls_session,
               std::uint32_t read_buffer_size, std::chrono::milliseconds hs_timeout)
      : fd(socket_fd), session(std::move(tls_session)), rx(read_buffer_size),
        plain_buf(static_cast<std::size_t>(std::max<std::uint32_t>(read_buffer_size, 512U))),
        handshake_timeout(hs_timeout) {}

  [[nodiscard]] bool flush_tls_output(std::chrono::milliseconds timeout) {
    for (;;) {
      const std::uint64_t pending = session->pending_output();
      if (pending == 0) {
        return true;
      }
      tls_out.resize(static_cast<std::size_t>(pending));
      const std::uint64_t drained =
          session->drain_output(std::span<std::byte>{reinterpret_cast<std::byte*>(tls_out.data()), tls_out.size()});
      if (drained == 0) {
        return true;
      }
      auto sent =
          kiwaii::detail::send_all(fd, std::string_view{tls_out.data(), static_cast<std::size_t>(drained)}, timeout);
      if (!sent.has_value()) {
        return false;
      }
    }
  }

  /// Reads raw encrypted bytes from fd and feeds them to the TLS session.
  /// Returns 1 on data, 0 on EOF, -2 on timeout, -1 on error.
  [[nodiscard]] int raw_tls_read(std::chrono::milliseconds timeout) {
    if (dojio::effio::check_cancelled()) {
      return -1;
    }
    rx.reset();
    auto received = kiwaii::detail::io_with_timeout(dojio::recv(fd, std::move(rx)), timeout);
    if (!received.has_value()) {
      if (is_io_timeout(received.error())) {
        return -2;
      }
      return -1;
    }
    rx = std::move(received->buffer);
    if (received->size == 0) {
      return 0;
    }
    session->feed(std::span<const std::byte>{reinterpret_cast<const std::byte*>(rx.data()),
                                             static_cast<std::size_t>(received->size)});
    return 1;
  }

  [[nodiscard]] bool handshake(std::chrono::milliseconds write_timeout) {
    const bool has_deadline = handshake_timeout.count() > 0;
    const auto deadline =
        has_deadline ? std::chrono::steady_clock::now() + handshake_timeout : std::chrono::steady_clock::time_point{};
    auto remaining_timeout = [&]() -> std::optional<std::chrono::milliseconds> {
      if (!has_deadline) {
        return write_timeout;
      }
      const auto rem =
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
      if (rem.count() <= 0) {
        return std::nullopt;
      }
      return rem;
    };

    for (;;) {
      if (dojio::effio::check_cancelled()) {
        return false;
      }
      const auto timeout = remaining_timeout();
      if (!timeout.has_value()) {
        return false;
      }
      const auto status = session->handshake();
      switch (status) {
      case tls::Session::Status::Ok:
        if (session->pending_output() > 0) {
          if (!flush_tls_output(*timeout)) {
            return false;
          }
        }
        return true;
      case tls::Session::Status::WantWrite:
        if (!flush_tls_output(*timeout)) {
          return false;
        }
        break;
      case tls::Session::Status::WantRead: {
        if (session->pending_output() > 0) {
          if (!flush_tls_output(*timeout)) {
            return false;
          }
        }
        const auto read_timeout = remaining_timeout();
        if (!read_timeout.has_value()) {
          return false;
        }
        if (raw_tls_read(*read_timeout) <= 0) {
          return false;
        }
        break;
      }
      case tls::Session::Status::Closed:
      case tls::Session::Status::Error:
      default:
        // Best-effort flush of any TLS alert generated by OpenSSL.
        if (session->pending_output() > 0 && !dojio::effio::check_cancelled()) {
          static_cast<void>(flush_tls_output(std::chrono::milliseconds{500}));
        }
        return false;
      }
    }
  }

  [[nodiscard]] bool write(std::string_view data, std::chrono::milliseconds timeout) {
    if (dojio::effio::check_cancelled()) {
      return false;
    }
    std::uint64_t offset = 0;
    const std::uint64_t size = static_cast<std::uint64_t>(data.size());
    while (offset < size || session->pending_output() > 0) {
      if (dojio::effio::check_cancelled()) {
        return false;
      }
      if (session->pending_output() > 0) {
        if (!flush_tls_output(timeout)) {
          return false;
        }
        continue;
      }
      std::uint64_t written = 0;
      const auto status =
          session->write(std::span<const std::byte>{reinterpret_cast<const std::byte*>(data.data()) + offset,
                                                    static_cast<std::size_t>(size - offset)},
                         written);
      offset += written;
      switch (status) {
      case tls::Session::Status::Ok:
        if (written == 0) {
          return false;
        }
        break;
      case tls::Session::Status::WantWrite:
        break;
      case tls::Session::Status::WantRead:
        if (raw_tls_read(timeout) <= 0) {
          return false;
        }
        break;
      case tls::Session::Status::Closed:
      case tls::Session::Status::Error:
      default:
        if (session->pending_output() > 0 && !dojio::effio::check_cancelled()) {
          static_cast<void>(flush_tls_output(std::chrono::milliseconds{500}));
        }
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] int recv_more(std::string& input, std::chrono::milliseconds timeout,
                              std::chrono::milliseconds write_timeout) {
    const bool has_deadline = timeout.count() > 0;
    const auto deadline =
        has_deadline ? std::chrono::steady_clock::now() + timeout : std::chrono::steady_clock::time_point{};
    for (;;) {
      if (dojio::effio::check_cancelled()) {
        return -1;
      }
      std::uint64_t n = 0;
      const auto status = session->read(plain_buf, n);
      switch (status) {
      case tls::Session::Status::Ok:
        if (n > 0) {
          input.append(reinterpret_cast<const char*>(plain_buf.data()), static_cast<std::size_t>(n));
          return 1;
        }
        break;
      case tls::Session::Status::Closed:
        return 0;
      case tls::Session::Status::WantWrite:
        if (!flush_tls_output(write_timeout)) {
          return -1;
        }
        break;
      case tls::Session::Status::WantRead: {
        if (session->pending_output() > 0) {
          if (!flush_tls_output(write_timeout)) {
            return -1;
          }
        }
        std::chrono::milliseconds read_timeout = timeout;
        if (has_deadline) {
          read_timeout =
              std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
          if (read_timeout.count() <= 0) {
            return -2;
          }
        }
        const int raw = raw_tls_read(read_timeout);
        if (raw <= 0) {
          return raw;
        }
        break;
      }
      case tls::Session::Status::Error:
      default:
        if (session->pending_output() > 0 && !dojio::effio::check_cancelled()) {
          static_cast<void>(flush_tls_output(std::chrono::milliseconds{500}));
        }
        return -1;
      }
    }
  }

  void close(std::chrono::milliseconds write_timeout) {
    if (fd) {
      if (session && session->handshake_completed() && !dojio::effio::check_cancelled()) {
        static_cast<void>(session->shutdown());
        if (session->pending_output() > 0) {
          const auto close_timeout = write_timeout.count() > 0
                                         ? std::min(write_timeout, std::chrono::milliseconds{1000})
                                         : std::chrono::milliseconds{1000};
          static_cast<void>(flush_tls_output(close_timeout));
        }
      }
      kiwaii::detail::close_fd(fd);
      fd = dojio::FileDescriptor{-1};
    }
  }
};

using ServerTransport = std::variant<PlainTransport, TlsTransport>;

} // namespace

/// Direct-style connection handler running on its own fiber.
struct ServerConnection {
  ServerConnection(HttpServer::Impl& server, ServerTransport transport, detail::RequestHandlerBase& handler)
      : server_(server), transport_(std::move(transport)), handler_(handler),
        arena_(arena_storage_.data(), arena_storage_.size(), server.options.resource),
        parser_(server.options.max_header_size, server.options.max_body_size, &arena_, &arena_),
        stream_chunk_size_(server.options.stream_chunk_size != 0 ? server.options.stream_chunk_size : 256 * 1024) {}

  void run();

  void close_if_open() {
    std::visit([this](auto& transport) { transport.close(server_.options.write_timeout); }, transport_);
  }

private:
  [[nodiscard]] bool handshake() {
    return std::visit([this](auto& transport) { return transport.handshake(server_.options.write_timeout); },
                      transport_);
  }

  [[nodiscard]] bool write(std::string_view data) {
    return std::visit([this, data](auto& transport) { return transport.write(data, server_.options.write_timeout); },
                      transport_);
  }

  [[nodiscard]] bool flush_out();

  void send_error(ParseError error, bool& close_after);
  bool handle_request(Request& request, bool& close_after);
  bool send_response(const Request& request, ServerResponseBuilder& response, bool& close_after);
  bool stream_file_response(const Request& request, ServerResponseBuilder& response, bool& close_after);
  bool stream_source_response(const Request& request, ServerResponseBuilder& response, bool& close_after);

  void serialize_memory_response(const Request& request, ServerResponseBuilder& response, std::string& out,
                                 bool& close_after);
  void serialize_head_only(const Request& request, ServerResponseBuilder& response, std::string& out, bool chunked,
                           std::optional<std::uint64_t> content_length, bool& close_after);
  [[nodiscard]] bool decompress_request(Request& request, bool& close_after);

  /// Receives more bytes into input. Returns 1 on data, 0 on EOF, -2 on timeout, -1 on error.
  int recv_more(std::string& input, std::chrono::milliseconds timeout) {
    return std::visit(
        [this, &input, timeout](auto& transport) {
          return transport.recv_more(input, timeout, server_.options.write_timeout);
        },
        transport_);
  }

  HttpServer::Impl& server_;
  ServerTransport transport_;
  detail::RequestHandlerBase& handler_;
  std::array<std::byte, 16 * 1024> arena_storage_{};
  std::pmr::monotonic_buffer_resource arena_;
  RequestParser parser_;
  std::string out_;
  std::vector<std::byte> stream_buffer_;
  std::uint64_t stream_chunk_size_ = 0;
};

bool ServerConnection::flush_out() {
  if (out_.empty()) {
    return true;
  }
  if (!write(out_)) {
    out_.clear();
    return false;
  }
  out_.clear();
  return true;
}

void ServerConnection::send_error(ParseError error, bool& close_after) {
  close_after = true;
  const Status status = status_for_error(error);
  const std::string reason{reason_phrase(status)};
  const std::string text{text_for_error(error)};
  out_ += "HTTP/1.1 ";
  append_uint(out_, value(status));
  out_ += ' ';
  out_ += reason;
  out_ += "\r\n";
  if (!server_.safe_server_name().empty()) {
    out_ += header_names::server;
    out_ += ": ";
    out_ += server_.safe_server_name();
    out_ += "\r\n";
  }
  if (server_.options.auto_date()) {
    out_ += header_names::date;
    out_ += ": ";
    out_ += server_.current_date();
    out_ += "\r\n";
  }
  out_ += header_names::content_type;
  out_ += ": text/plain; charset=utf-8\r\n";
  out_ += header_names::content_length;
  out_ += ": ";
  append_uint(out_, text.size() + 1U);
  out_ += "\r\nconnection: close\r\n\r\n";
  out_ += text;
  out_ += '\n';
}

bool ServerConnection::decompress_request(Request& request, bool& close_after) {
  if (!server_.options.decompress_requests()) {
    return true;
  }
  const auto content_encoding = request.header(header_names::content_encoding);
  if (!content_encoding.has_value() || content_encoding->empty()) {
    return true;
  }
  const auto encoding = parse_encoding(*content_encoding);
  if (!encoding.has_value()) {
    send_error(ParseError::UnsupportedContentEncoding, close_after);
    return false;
  }
  if (*encoding == Encoding::Identity) {
    return true;
  }
  auto decoded = decompress(*encoding, request.body, server_.options.max_decompressed_request_body_size);
  if (!decoded.has_value()) {
    send_error(ParseError::BadRequestLine, close_after);
    return false;
  }
  request.body = std::pmr::string{*decoded, &arena_};
  HeadersWriter rewritten{&arena_};
  for (const auto& [name, header_value] : request.headers) {
    if (!header_name_equals(name, header_names::content_encoding)) {
      rewritten.append(name, header_value);
    }
  }
  char length_buf[20];
  rewritten.set(header_names::content_length,
                format_uint(length_buf, sizeof(length_buf), static_cast<std::uint64_t>(request.body.size())));
  auto blob = rewritten.finalize();
  if (blob.has_value()) {
    auto reader = HeadersReader::create(std::move(*blob));
    if (reader.has_value()) {
      request.headers = std::move(*reader);
    }
  }
  return true;
}

void ServerConnection::serialize_head_only(const Request& request, ServerResponseBuilder& response, std::string& out,
                                           bool chunked, std::optional<std::uint64_t> content_length,
                                           bool& close_after) {
  out += to_string(request.version);
  out += ' ';
  append_uint(out, value(response.status));
  out += ' ';
  out += reason_phrase(response.status);
  out += "\r\n";
  bool has_date = false;
  bool has_server = false;
  bool has_connection = false;
  std::string_view handler_connection;
  for (const auto& [name, header_value] : response.headers) {
    if (!is_valid_header_name(name) || !is_valid_header_value(header_value)) {
      continue;
    }
    if (header_name_equals(name, header_names::transfer_encoding) ||
        header_name_equals(name, header_names::content_length)) {
      continue;
    }
    if (header_name_equals(name, header_names::connection)) {
      has_connection = true;
      handler_connection = header_value;
      continue;
    }
    if (header_name_equals(name, header_names::date)) {
      has_date = true;
    } else if (header_name_equals(name, header_names::server)) {
      has_server = true;
    }
    out += name;
    out += ": ";
    out += header_value;
    out += "\r\n";
  }
  if (!has_date && server_.options.auto_date()) {
    out += header_names::date;
    out += ": ";
    out += server_.current_date();
    out += "\r\n";
  }
  if (!has_server && !server_.safe_server_name().empty()) {
    out += header_names::server;
    out += ": ";
    out += server_.safe_server_name();
    out += "\r\n";
  }
  if (chunked) {
    out += header_names::transfer_encoding;
    out += ": chunked\r\n";
  } else if (content_length.has_value() && !content_length_forbidden(response.status)) {
    char len_buf[20];
    out += header_names::content_length;
    out += ": ";
    out += format_uint(len_buf, sizeof(len_buf), *content_length);
    out += "\r\n";
  }
  if (!request.keep_alive()) {
    out += header_names::connection;
    out += ": close\r\n";
    close_after = true;
  } else if (has_connection) {
    out += header_names::connection;
    out += ": ";
    out += handler_connection;
    out += "\r\n";
    if (connection_has_close(handler_connection)) {
      close_after = true;
    }
  } else if (request.version == Version::Http10) {
    out += header_names::connection;
    out += ": keep-alive\r\n";
  }
  out += "\r\n";
}

void ServerConnection::serialize_memory_response(const Request& request, ServerResponseBuilder& response,
                                                 std::string& out, bool& close_after) {
  const bool head_only = request.method == Method::Head;
  const bool send_body = !head_only && !body_forbidden(response.status);
  std::string_view body = memory_body_view(response.body);
  if (server_.options.compression() && send_body && body.size() >= server_.options.compression_min_size &&
      !response.headers.contains(header_names::content_encoding)) {
    const auto accept = request.header(header_names::accept_encoding).value_or("");
    if (const auto encoding = select_encoding(accept); encoding.has_value() && *encoding != Encoding::Identity) {
      auto compressed = compress(*encoding, body, server_.options.compression_level, 0);
      if (compressed.has_value()) {
        response.body.emplace<std::pmr::string>(*compressed, &arena_);
        body = memory_body_view(response.body);
        response.headers.set(header_names::content_encoding, std::string{to_string(*encoding)});
        add_vary_accept_encoding(response.headers);
      }
    }
  }
  out += to_string(request.version);
  out += ' ';
  append_uint(out, value(response.status));
  out += ' ';
  out += reason_phrase(response.status);
  out += "\r\n";
  bool has_date = false;
  bool has_server = false;
  bool has_connection = false;
  std::string_view handler_connection;
  for (const auto& [name, header_value] : response.headers) {
    if (!is_valid_header_name(name) || !is_valid_header_value(header_value)) {
      continue;
    }
    if (header_name_equals(name, header_names::transfer_encoding) ||
        header_name_equals(name, header_names::content_length)) {
      continue;
    }
    if (header_name_equals(name, header_names::connection)) {
      has_connection = true;
      handler_connection = header_value;
      continue;
    }
    if (header_name_equals(name, header_names::date)) {
      has_date = true;
    } else if (header_name_equals(name, header_names::server)) {
      has_server = true;
    }
    out += name;
    out += ": ";
    out += header_value;
    out += "\r\n";
  }
  if (!has_date && server_.options.auto_date()) {
    out += header_names::date;
    out += ": ";
    out += server_.current_date();
    out += "\r\n";
  }
  if (!has_server && !server_.safe_server_name().empty()) {
    out += header_names::server;
    out += ": ";
    out += server_.safe_server_name();
    out += "\r\n";
  }
  if (!content_length_forbidden(response.status)) {
    char len_buf[20];
    out += header_names::content_length;
    out += ": ";
    out += format_uint(len_buf, sizeof(len_buf), static_cast<std::uint64_t>(body.size()));
    out += "\r\n";
  }
  if (!request.keep_alive()) {
    out += header_names::connection;
    out += ": close\r\n";
    close_after = true;
  } else if (has_connection) {
    out += header_names::connection;
    out += ": ";
    out += handler_connection;
    out += "\r\n";
    if (connection_has_close(handler_connection)) {
      close_after = true;
    }
  } else if (request.version == Version::Http10) {
    out += header_names::connection;
    out += ": keep-alive\r\n";
  }
  out += "\r\n";
  if (send_body) {
    out.append(body.data(), body.size());
  }
}

bool ServerConnection::stream_file_response(const Request& request, ServerResponseBuilder& response,
                                            bool& close_after) {
  auto& file_body = std::get<ServerResponseBuilder::FileBody>(response.body);
  const dojio::FileDescriptor source = file_body.descriptor;
  const bool head_only = request.method == Method::Head;
  const bool send_body = !head_only && !body_forbidden(response.status);
  const std::uint64_t total_size = file_body.size;
  const std::uint64_t start_offset = file_body.offset;

  if (!request.keep_alive()) {
    close_after = true;
  }
  serialize_head_only(request, response, out_, false, total_size, close_after);
  if (!send_body) {
    kiwaii::detail::close_fd(source);
    file_body.descriptor = dojio::FileDescriptor{-1};
    return true;
  }
  if (!flush_out()) {
    kiwaii::detail::close_fd(source);
    file_body.descriptor = dojio::FileDescriptor{-1};
    return false;
  }
  std::uint64_t offset = start_offset;
  std::uint64_t remaining = total_size;
  if (stream_buffer_.size() < static_cast<std::size_t>(stream_chunk_size_)) {
    stream_buffer_.resize(static_cast<std::size_t>(stream_chunk_size_));
  }
  bool ok = true;
  while (remaining > 0) {
    const std::uint64_t wanted = std::min<std::uint64_t>(remaining, stream_chunk_size_);
    try {
      auto read = dojio::effio::pread(source, offset,
                                      std::span<std::byte>{stream_buffer_.data(), static_cast<std::size_t>(wanted)});
      if (!read.has_value() || read->size == 0) {
        ok = false;
        break;
      }
      const std::string_view chunk{reinterpret_cast<const char*>(stream_buffer_.data()),
                                   static_cast<std::size_t>(read->size)};
      if (!write(chunk)) {
        ok = false;
        break;
      }
      offset += read->size;
      remaining -= read->size;
    } catch (...) {
      ok = false;
      break;
    }
  }
  kiwaii::detail::close_fd(source);
  file_body.descriptor = dojio::FileDescriptor{-1};
  return ok;
}

bool ServerConnection::stream_source_response(const Request& request, ServerResponseBuilder& response,
                                              bool& close_after) {
  auto& stream = std::get<dojio::BoxPtr<BodySource>>(response.body);
  if (!stream) {
    return true;
  }
  const bool head_only = request.method == Method::Head;
  const bool send_body = !head_only && !body_forbidden(response.status);
  const std::optional<std::uint64_t> announced = stream->size();
  if (!request.keep_alive()) {
    close_after = true;
  }
  serialize_head_only(request, response, out_, !announced.has_value(), announced, close_after);
  if (!send_body) {
    stream.reset();
    return true;
  }
  if (!flush_out()) {
    stream.reset();
    return false;
  }
  std::uint64_t written = 0;
  bool ok = true;
  for (;;) {
    auto chunk = stream->next();
    if (!chunk.has_value()) {
      ok = false;
      break;
    }
    if (chunk->empty()) {
      break;
    }
    const std::string_view data{reinterpret_cast<const char*>(chunk->data()), chunk->size()};
    if (announced.has_value() && written + data.size() > *announced) {
      ok = false;
      break;
    }
    if (!announced.has_value()) {
      out_.clear();
      frame_chunk(out_, data);
      if (!flush_out()) {
        ok = false;
        break;
      }
    } else if (!write(data)) {
      ok = false;
      break;
    }
    written += data.size();
  }
  if (ok && announced.has_value() && written != *announced) {
    ok = false;
  }
  if (ok && !announced.has_value()) {
    out_ = "0\r\n\r\n";
    ok = flush_out();
  }
  stream.reset();
  return ok;
}

bool ServerConnection::send_response(const Request& request, ServerResponseBuilder& response, bool& close_after) {
  return std::visit(
      [&](auto& body) -> bool {
        using Body = std::decay_t<decltype(body)>;
        static_cast<void>(body);
        if constexpr (std::is_same_v<Body, std::pmr::string> || std::is_same_v<Body, std::pmr::vector<std::byte>>) {
          serialize_memory_response(request, response, out_, close_after);
          if (out_.size() > server_.options.max_output_buffer_size) {
            return flush_out();
          }
          return true;
        } else if constexpr (std::is_same_v<Body, ServerResponseBuilder::FileBody>) {
          return stream_file_response(request, response, close_after);
        } else {
          return stream_source_response(request, response, close_after);
        }
      },
      response.body);
}

bool ServerConnection::handle_request(Request& request, bool& close_after) {
  if (!decompress_request(request, close_after)) {
    return true; // send_error already populated out_ and close_after
  }
  dojio::Result<ServerResponseBuilder> result = tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
  try {
    result = handler_.call(request);
  } catch (...) {
    result = tl::unexpected(dojio::ErrorCode{dojio::IoError{-EIO}});
  }
  if (!result.has_value()) {
    ServerResponseBuilder error_response{&arena_};
    error_response.status = Status::InternalServerError;
    error_response.headers.set(header_names::content_type, "text/plain; charset=utf-8");
    error_response.body = "internal server error\n";
    return send_response(request, error_response, close_after);
  }
  ServerResponseBuilder response = std::move(*result);
  if (!request.keep_alive()) {
    close_after = true;
  }
  return send_response(request, response, close_after);
}

void ServerConnection::run() {
  if (!handshake()) {
    close_if_open();
    return;
  }
  const auto& opt = server_.options;
  std::string input;
  std::size_t input_pos = 0;
  bool close_after = false;
  bool eof = false;
  bool need_drive_body = false;
  std::chrono::steady_clock::time_point head_deadline{};
  bool head_deadline_set = false;
  std::chrono::steady_clock::time_point body_window_start{};
  std::uint64_t body_window_bytes = 0;

  while (!close_after && !eof && !dojio::effio::check_cancelled()) {
    // Parse as many complete requests as the currently buffered bytes allow.
    for (;;) {
      if (parser_.head_pending() && parser_.head_bytes() > 0 && !head_deadline_set &&
          opt.header_read_timeout.count() > 0) {
        head_deadline = std::chrono::steady_clock::now() + opt.header_read_timeout;
        head_deadline_set = true;
      }
      if (dojio::effio::check_cancelled()) {
        close_after = true;
        break;
      }
      const std::string_view available = std::string_view{input}.substr(input_pos);
      if (available.empty() && !need_drive_body &&
          !(parser_.framing() != RequestParser::Framing::None && parser_.content_length() == 0)) {
        break;
      }
      const std::string_view feed_view = available.empty() && need_drive_body ? std::string_view{} : available;
      auto fed = parser_.feed(feed_view);
      input_pos = input.size() - fed.rest.size();
      need_drive_body = false;
      switch (fed.step) {
      case RequestParser::Step::NeedMore:
        break;
      case RequestParser::Step::Error:
        send_error(fed.error, close_after);
        break;
      case RequestParser::Step::Head: {
        if (parser_.framing() != RequestParser::Framing::None && parser_.request().expect_continue()) {
          out_ += to_string(parser_.request().version);
          out_ += " 100 Continue\r\n\r\n";
          if (!flush_out()) {
            close_after = true;
            break;
          }
        }
        if (fed.rest.empty()) {
          need_drive_body = true;
        }
        break;
      }
      case RequestParser::Step::Message: {
        {
          Request request = parser_.take_request();
          parser_.reset();
          head_deadline_set = false;
          body_window_start = {};
          body_window_bytes = 0;
          if (dojio::effio::check_cancelled()) {
            close_after = true;
          } else {
            const bool ok = handle_request(request, close_after);
            if (!ok || dojio::effio::check_cancelled()) {
              close_after = true;
            }
          }
        }
        arena_.release();
        break;
      }
      }
      if (close_after || fed.step == RequestParser::Step::NeedMore) {
        break;
      }
      if (fed.step == RequestParser::Step::Head && fed.rest.empty() && !need_drive_body) {
        break;
      }
      if (parser_.head_pending() && parser_.head_bytes() > 0 && !head_deadline_set &&
          opt.header_read_timeout.count() > 0) {
        head_deadline = std::chrono::steady_clock::now() + opt.header_read_timeout;
        head_deadline_set = true;
      }
    }

    if (input_pos >= input.size()) {
      input.clear();
      input_pos = 0;
    } else if (input_pos > 0) {
      input.erase(0, input_pos);
      input_pos = 0;
    }
    if (close_after) {
      break;
    }
    if (!flush_out()) {
      break;
    }
    if (eof) {
      break;
    }

    // Choose the deadline of the next receive.
    std::chrono::milliseconds timeout{0};
    enum class Phase : std::uint8_t { Idle, Head, Body };
    Phase phase = Phase::Idle;
    if (parser_.head_pending() && parser_.head_bytes() > 0) {
      phase = Phase::Head;
      if (opt.header_read_timeout.count() > 0) {
        if (!head_deadline_set) {
          head_deadline = std::chrono::steady_clock::now() + opt.header_read_timeout;
          head_deadline_set = true;
        }
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(head_deadline - std::chrono::steady_clock::now());
        if (remaining.count() <= 0) {
          break;
        }
        timeout = remaining;
      }
    } else if (parser_.framing() != RequestParser::Framing::None) {
      phase = Phase::Body;
      if (opt.body_read_timeout.count() > 0) {
        if (body_window_start == std::chrono::steady_clock::time_point{}) {
          body_window_start = std::chrono::steady_clock::now();
          body_window_bytes = parser_.body_bytes();
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            body_window_start + opt.body_read_timeout - std::chrono::steady_clock::now());
        if (remaining.count() <= 0) {
          const std::uint64_t received = parser_.body_bytes();
          const std::uint64_t delta = received > body_window_bytes ? received - body_window_bytes : 0;
          const std::uint64_t window_ms = static_cast<std::uint64_t>(opt.body_read_timeout.count());
          const auto lhs = static_cast<unsigned __int128>(delta) * 1000U;
          const auto rhs = static_cast<unsigned __int128>(opt.min_body_read_rate) * window_ms;
          if (delta == 0 || (opt.min_body_read_rate != 0 && lhs < rhs)) {
            break;
          }
          body_window_start = std::chrono::steady_clock::now();
          body_window_bytes = received;
        } else {
          timeout = remaining;
        }
      }
    } else if (opt.keep_alive_timeout.count() > 0) {
      timeout = opt.keep_alive_timeout;
    }

    if (dojio::effio::check_cancelled()) {
      break;
    }
    const int received = recv_more(input, timeout);
    if (received == 0) {
      eof = true;
    } else if (received == -2) {
      if (phase == Phase::Body && opt.body_read_timeout.count() > 0) {
        const std::uint64_t bytes = parser_.body_bytes();
        const std::uint64_t delta = bytes > body_window_bytes ? bytes - body_window_bytes : 0;
        const std::uint64_t window_ms = static_cast<std::uint64_t>(opt.body_read_timeout.count());
        const auto lhs = static_cast<unsigned __int128>(delta) * 1000U;
        const auto rhs = static_cast<unsigned __int128>(opt.min_body_read_rate) * window_ms;
        if (delta == 0 || (opt.min_body_read_rate != 0 && lhs < rhs)) {
          break;
        }
        body_window_start = std::chrono::steady_clock::now();
        body_window_bytes = bytes;
        continue;
      }
      break;
    } else if (received < 0) {
      break;
    }
  }
  if (!out_.empty()) {
    static_cast<void>(flush_out());
  }
  close_if_open();
}

HttpServer::HttpServer(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

std::pmr::memory_resource* HttpServer::resource() const noexcept {
  return impl_ ? impl_->options.resource : std::pmr::get_default_resource();
}
HttpServer::HttpServer(HttpServer&& other) noexcept = default;
HttpServer& HttpServer::operator=(HttpServer&& other) noexcept = default;

HttpServer::~HttpServer() {
  if (impl_ && impl_->fd) {
    kiwaii::detail::close_fd_safe(impl_->fd);
    impl_->fd = dojio::FileDescriptor{-1};
  }
}

dojio::Result<std::unique_ptr<HttpServer::Impl>>
HttpServer::Impl::create(dojio::IpEndpoint endpoint, ServerOptions options,
                         dojio::SharedValue<tls::Context> tls_context,
                         std::chrono::milliseconds tls_handshake_timeout) {
  if (options.read_buffer_size < 512 || options.read_buffer_size > 16 * 1024 * 1024 || options.max_connections == 0 ||
      options.backlog <= 0 || options.max_output_buffer_size == 0 || options.stream_chunk_size > 64 * 1024 * 1024 ||
      options.compression_level < 1 || options.compression_level > 9) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  const bool ipv6 = std::holds_alternative<dojio::Ipv6Endpoint>(endpoint);
  auto sock =
      dojio::create_socket(ipv6 ? dojio::AddressFamily::Inet6 : dojio::AddressFamily::Inet, dojio::SocketType::Stream,
                           dojio::SocketProtocol::Tcp, dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
  if (!sock.has_value()) {
    return tl::unexpected(sock.error());
  }
  const dojio::FileDescriptor fd = *sock;
  const std::int32_t one = 1;
  ::setsockopt(fd.value(), SOL_SOCKET, SO_REUSEADDR, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
  if (options.reuse_port()) {
    ::setsockopt(fd.value(), SOL_SOCKET, SO_REUSEPORT, &one, static_cast<socklen_t>(sizeof(one))); // C API boundary
  }
  if (options.tcp_nodelay()) {
    set_tcp_nodelay(fd.value());
  }
  auto bound = std::visit([fd](const auto& ep) { return dojio::effio::bind(fd, ep); }, endpoint);
  if (!bound.has_value()) {
    kiwaii::detail::close_fd(fd);
    return tl::unexpected(bound.error());
  }
  auto listening = dojio::effio::listen(fd, options.backlog);
  if (!listening.has_value()) {
    kiwaii::detail::close_fd(fd);
    return tl::unexpected(listening.error());
  }
  sockaddr_storage address{};
  socklen_t address_len = static_cast<socklen_t>(sizeof(address));
  std::uint16_t port = 0;
  if (::getsockname(fd.value(), reinterpret_cast<sockaddr*>(&address), &address_len) == 0) { // C API boundary
    if (address.ss_family == AF_INET) {
      port = static_cast<std::uint16_t>(ntohs(reinterpret_cast<sockaddr_in*>(&address)->sin_port)); // C API boundary
    } else if (address.ss_family == AF_INET6) {
      port = static_cast<std::uint16_t>(ntohs(reinterpret_cast<sockaddr_in6*>(&address)->sin6_port)); // C API boundary
    }
  }
  auto impl = std::make_unique<Impl>();
  impl->fd = fd;
  impl->endpoint = endpoint;
  impl->options = std::move(options);
  impl->tls_context = std::move(tls_context);
  impl->tls_handshake_timeout = tls_handshake_timeout;
  impl->bound_port = port;
  impl->stop_signal = std::make_unique<dojio::effio::Promise<void>>();
  return impl;
}

dojio::Result<HttpServer> HttpServer::listen(dojio::IpEndpoint endpoint, ServerOptions options) {
  auto impl = Impl::create(endpoint, std::move(options), {}, std::chrono::milliseconds{0});
  if (!impl.has_value()) {
    return tl::unexpected(impl.error());
  }
  return HttpServer{std::move(*impl)};
}

dojio::Result<HttpServer> HttpServer::listen_tls(dojio::IpEndpoint endpoint, TlsServerOptions options) {
  tls::ServerConfig tls_config;
  tls_config.cert_file = options.cert_file;
  tls_config.key_file = options.key_file;
  tls_config.cert_pem = options.cert_pem;
  tls_config.key_pem = options.key_pem;
  tls_config.client_ca_file = options.client_ca_file;
  tls_config.cipher_suites = options.cipher_suites;
  tls_config.min_version = options.min_version;
  tls_config.max_version = options.max_version;
  tls_config.require_client_cert = options.require_client_cert;

  auto ctx = tls::Context::create_server(tls_config);
  if (!ctx.has_value()) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-EINVAL}});
  }
  const std::chrono::milliseconds hs_timeout = options.handshake_timeout;
  ServerOptions base_options = static_cast<ServerOptions>(std::move(options));
  auto impl = Impl::create(endpoint, std::move(base_options), std::move(*ctx), hs_timeout);
  if (!impl.has_value()) {
    return tl::unexpected(impl.error());
  }
  return HttpServer{std::move(*impl)};
}

dojio::Result<void> HttpServer::serve_impl(dojio::BoxPtr<detail::RequestHandlerBase> handler) {
  if (!impl_ || !impl_->fd || !handler) {
    return tl::unexpected(dojio::ErrorCode{dojio::IoError{-ENOTCONN}});
  }
  Impl* impl = impl_.get();
  detail::RequestHandlerBase* handler_ptr = handler.get();
  auto result = dojio::effio::Switch::run([&](dojio::effio::Switch& sw) -> dojio::Result<void> {
    std::uint32_t consecutive_errors = 0;
    while (!impl->stop_requested && !sw.is_cancelled()) {
      auto accepted = dojio::effio::first(
          [&]() -> dojio::Result<dojio::AcceptResult> {
            return dojio::effio::accept(impl->fd, SOCK_NONBLOCK | SOCK_CLOEXEC);
          },
          [&]() -> dojio::Result<dojio::AcceptResult> {
            auto stopped = impl->stop_signal->await();
            static_cast<void>(stopped);
            return tl::unexpected(dojio::ErrorCode{dojio::Cancelled{}});
          });
      if (impl->stop_requested || sw.is_cancelled()) {
        break;
      }
      if (!accepted.has_value()) {
        if (kiwaii::detail::is_cancelled(accepted.error()) && dojio::effio::check_cancelled()) {
          break;
        }
        consecutive_errors += 1;
        if (consecutive_errors >= 16U) {
          sw.cancel();
          return tl::unexpected(accepted.error());
        }
        static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{1}));
        continue;
      }
      consecutive_errors = 0;
      const dojio::FileDescriptor client_fd = accepted->fd;
      if (impl->active_connections >= impl->options.max_connections) {
        kiwaii::detail::close_fd(client_fd);
        continue;
      }
      if (impl->options.tcp_nodelay()) {
        set_tcp_nodelay(client_fd.value());
      }
      impl->active_connections += 1;
      sw.fork([impl, handler_ptr, client_fd]() mutable {
        if (impl->tls_context) {
          auto session = tls::Session::create_server(*impl->tls_context);
          if (!session.has_value()) {
            kiwaii::detail::close_fd(client_fd);
            impl->active_connections -= 1;
            return;
          }
          ServerTransport transport{std::in_place_type<TlsTransport>, client_fd, std::move(*session),
                                    impl->options.read_buffer_size, impl->tls_handshake_timeout};
          ServerConnection connection{*impl, std::move(transport), *handler_ptr};
          try {
            connection.run();
          } catch (...) {
            connection.close_if_open();
          }
        } else {
          ServerTransport transport{std::in_place_type<PlainTransport>, client_fd, impl->options.read_buffer_size};
          ServerConnection connection{*impl, std::move(transport), *handler_ptr};
          try {
            connection.run();
          } catch (...) {
            connection.close_if_open();
          }
        }
        impl->active_connections -= 1;
      });
    }
    sw.cancel();
    return {};
  });
  if (impl->fd) {
    kiwaii::detail::close_fd(impl->fd);
    impl->fd = dojio::FileDescriptor{-1};
  }
  return result;
}

void HttpServer::stop() noexcept {
  if (!impl_) {
    return;
  }
  impl_->stop_requested = true;
  if (impl_->stop_signal) {
    impl_->stop_signal->resolve();
  }
}

std::uint16_t HttpServer::port() const noexcept { return impl_ ? impl_->bound_port : 0; }

dojio::IpEndpoint HttpServer::endpoint() const noexcept {
  if (!impl_) {
    return dojio::IpEndpoint{dojio::Ipv4Endpoint{}};
  }
  return impl_->endpoint;
}

bool HttpServer::is_tls() const noexcept { return impl_ != nullptr && static_cast<bool>(impl_->tls_context); }

} // namespace kiwaii::http
