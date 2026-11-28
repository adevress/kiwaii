#include <kiwaii/dns/resolver.hpp>

#include <cerrno>
#include <cstddef>
#include <memory>
#include <span>
#include <utility>
#include <vector>

#include <dojio/contracts.hpp>
#include <dojio/fd.hpp>
#include <dojio/operations.hpp>
#include <dojio/result.hpp>

#include <kiwaii/dns/name.hpp>
#include <kiwaii/dns/resolv_conf.hpp>

namespace kiwaii::dns {

namespace {

/// Maximum size of one TCP read chunk.
constexpr std::uint64_t tcp_chunk_size = 4096;

/// One in-flight resolution: a UDP query with retransmissions and a TCP
/// fallback when the response is truncated.
class Query : public std::enable_shared_from_this<Query> {
public:
  Query(dojio::RingEngine& engine, const ResolverOptions& options, std::vector<dojio::Ipv4Endpoint> servers,
        std::vector<std::string> candidates, RecordType type, ResolveCallback callback, std::uint16_t id)
      : engine_(engine), options_(options), servers_(std::move(servers)), candidates_(std::move(candidates)),
        type_(type), callback_(std::move(callback)), id_(id) {}

  void start() { start_candidate(); }

private:
  enum class TcpStage : std::uint8_t { Length, Body };

  // ---- candidate / server progression ------------------------------------

  void start_candidate() {
    if (done_) {
      return;
    }
    wire_query_ = build_query(id_, candidates_[candidate_index_], type_, RecordClass::In, options_.recursion_desired);
    attempt_ = 0;
    server_index_ = 0;
    start_udp();
  }

  void retry_or_fail(dojio::ErrorCode error) {
    if (done_) {
      return;
    }
    close_fd();
    attempt_ += 1;
    if (attempt_ < options_.attempts) {
      start_udp();
      return;
    }
    attempt_ = 0;
    server_index_ += 1;
    if (server_index_ < servers_.size()) {
      start_udp();
      return;
    }
    complete(tl::unexpected(error));
  }

  // ---- UDP ---------------------------------------------------------------

  void start_udp() {
    if (done_) {
      return;
    }
    close_fd();
    auto sock = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp,
                                     dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
    if (!sock.has_value()) {
      complete(tl::unexpected(sock.error()));
      return;
    }
    fd_ = *sock;
    auto self = shared_from_this();
    engine_.submit(
        dojio::connect(fd_, servers_[server_index_]),
        [self](dojio::RingEngine&, dojio::Result<dojio::ConnectResult> r) { self->udp_connected(std::move(r)); });
  }

  void udp_connected(dojio::Result<dojio::ConnectResult> r) {
    if (done_) {
      return;
    }
    if (!r.has_value()) {
      retry_or_fail(r.error());
      return;
    }
    arm_timer();
    auto self = shared_from_this();
    engine_.submit(dojio::send(fd_, wire_query_),
                   [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::vector<std::uint8_t>>> sr) {
                     self->udp_sent(std::move(sr));
                   });
  }

  void udp_sent(dojio::Result<dojio::SendResult<std::vector<std::uint8_t>>> r) {
    if (done_) {
      return;
    }
    if (!r.has_value()) {
      retry_or_fail(r.error());
      return;
    }
    std::vector<std::uint8_t> buffer(static_cast<std::size_t>(options_.max_udp_response), 0);
    auto self = shared_from_this();
    engine_.submit(dojio::recv(fd_, std::move(buffer)),
                   [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::vector<std::uint8_t>>> rr) {
                     self->udp_received(std::move(rr));
                   });
  }

  void udp_received(dojio::Result<dojio::RecvResult<std::vector<std::uint8_t>>> r) {
    if (done_) {
      return;
    }
    cancel_timer();
    if (!r.has_value() || r->size == 0) {
      retry_or_fail(r.has_value() ? dojio::ErrorCode{dojio::IoError{-ECONNRESET}} : r.error());
      return;
    }
    auto message = parse_message(std::span<const std::uint8_t>(r->buffer.data(), static_cast<std::size_t>(r->size)));
    if (!message.has_value()) {
      retry_or_fail(message.error());
      return;
    }
    if (message->id != id_) {
      retry_or_fail(dojio::IoError{-EBADMSG});
      return;
    }
    if (message->truncated) {
      start_tcp(); // retry over TCP (RFC 1035 section 4.2.2)
      return;
    }
    handle_response(std::move(*message));
  }

  // ---- TCP fallback ------------------------------------------------------

  void start_tcp() {
    if (done_) {
      return;
    }
    close_fd();
    auto sock = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp,
                                     dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
    if (!sock.has_value()) {
      complete(tl::unexpected(sock.error()));
      return;
    }
    fd_ = *sock;
    tcp_accum_.clear();
    tcp_send_offset_ = 0;
    tcp_stage_ = TcpStage::Length;
    auto self = shared_from_this();
    engine_.submit(
        dojio::connect(fd_, servers_[server_index_]),
        [self](dojio::RingEngine&, dojio::Result<dojio::ConnectResult> r) { self->tcp_connected(std::move(r)); });
  }

  void tcp_connected(dojio::Result<dojio::ConnectResult> r) {
    if (done_) {
      return;
    }
    if (!r.has_value()) {
      retry_or_fail(r.error());
      return;
    }
    arm_timer();
    // DNS over TCP frames the message with a two-byte length prefix (RFC 1035 4.2.2)
    tcp_send_buf_.clear();
    tcp_send_buf_.push_back(static_cast<std::uint8_t>((wire_query_.size() >> 8) & 0xFF));
    tcp_send_buf_.push_back(static_cast<std::uint8_t>(wire_query_.size() & 0xFF));
    tcp_send_buf_.insert(tcp_send_buf_.end(), wire_query_.begin(), wire_query_.end());
    tcp_send_offset_ = 0;
    submit_tcp_send();
  }

  void submit_tcp_send() {
    const std::string_view view{reinterpret_cast<const char*>(tcp_send_buf_.data()) + tcp_send_offset_,
                                tcp_send_buf_.size() - tcp_send_offset_};
    auto self = shared_from_this();
    engine_.submit(dojio::send(fd_, view),
                   [self](dojio::RingEngine&, dojio::Result<dojio::SendResult<std::string_view>> r) {
                     self->tcp_sent(std::move(r));
                   });
  }

  void tcp_sent(dojio::Result<dojio::SendResult<std::string_view>> r) {
    if (done_) {
      return;
    }
    if (!r.has_value() || r->size == 0) {
      retry_or_fail(r.has_value() ? dojio::ErrorCode{dojio::IoError{-EIO}} : r.error());
      return;
    }
    tcp_send_offset_ += r->size;
    if (tcp_send_offset_ < tcp_send_buf_.size()) {
      submit_tcp_send();
      return;
    }
    submit_tcp_recv();
  }

  void submit_tcp_recv() {
    std::vector<std::uint8_t> chunk(static_cast<std::size_t>(tcp_chunk_size), 0);
    auto self = shared_from_this();
    engine_.submit(dojio::recv(fd_, std::move(chunk)),
                   [self](dojio::RingEngine&, dojio::Result<dojio::RecvResult<std::vector<std::uint8_t>>> r) {
                     self->tcp_received(std::move(r));
                   });
  }

  void tcp_received(dojio::Result<dojio::RecvResult<std::vector<std::uint8_t>>> r) {
    if (done_) {
      return;
    }
    if (!r.has_value() || r->size == 0) {
      retry_or_fail(r.has_value() ? dojio::ErrorCode{dojio::IoError{-ECONNRESET}} : r.error());
      return;
    }
    tcp_accum_.insert(tcp_accum_.end(), r->buffer.begin(), r->buffer.begin() + static_cast<std::ptrdiff_t>(r->size));
    if (tcp_stage_ == TcpStage::Length) {
      if (tcp_accum_.size() < 2) {
        submit_tcp_recv();
        return;
      }
      tcp_body_length_ = (static_cast<std::uint64_t>(tcp_accum_[0]) << 8) | static_cast<std::uint64_t>(tcp_accum_[1]);
      tcp_stage_ = TcpStage::Body;
    }
    if (tcp_accum_.size() < 2 + tcp_body_length_) {
      submit_tcp_recv();
      return;
    }
    cancel_timer();
    auto message =
        parse_message(std::span<const std::uint8_t>(tcp_accum_.data() + 2, static_cast<std::size_t>(tcp_body_length_)));
    if (!message.has_value()) {
      retry_or_fail(message.error());
      return;
    }
    if (message->id != id_) {
      retry_or_fail(dojio::IoError{-EBADMSG});
      return;
    }
    handle_response(std::move(*message));
  }

  // ---- shared helpers ----------------------------------------------------

  void arm_timer() {
    timer_generation_ += 1;
    const std::uint64_t generation = timer_generation_;
    auto self = shared_from_this();
    timer_id_ = engine_.submit(dojio::Timer{options_.timeout},
                               [self, generation](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> r) {
                                 if (self->timer_generation_ != generation) {
                                   return;
                                 }
                                 self->timer_id_ = dojio::k_invalid_operation_id;
                                 if (!r.has_value() || self->done_) {
                                   return;
                                 }
                                 self->retry_or_fail(dojio::IoError{-ETIMEDOUT});
                               });
  }

  void cancel_timer() {
    if (timer_id_.value != 0) {
      engine_.cancel(timer_id_);
      timer_id_ = dojio::k_invalid_operation_id;
    }
  }

  void close_fd() {
    if (fd_) {
      engine_.submit(dojio::close(fd_), [](dojio::RingEngine&, dojio::Result<dojio::CloseResult>) {});
      fd_ = dojio::FileDescriptor{-1};
    }
  }

  void handle_response(Message message) {
    if (message.rcode == ResponseCode::NameError) {
      // NXDOMAIN: try the next search-domain candidate, if any
      if (candidate_index_ + 1 < candidates_.size()) {
        candidate_index_ += 1;
        start_candidate();
        return;
      }
      complete(tl::unexpected(dojio::IoError{-ENOENT}));
      return;
    }
    if (message.rcode != ResponseCode::NoError) {
      complete(tl::unexpected(dojio::IoError{-EIO}));
      return;
    }
    complete(std::move(message.answers));
  }

  void complete(dojio::Result<std::vector<ResourceRecord>> result) {
    if (done_) {
      return;
    }
    done_ = true;
    cancel_timer();
    close_fd();
    ResolveCallback callback = std::move(callback_);
    callback(std::move(result));
  }

  dojio::RingEngine& engine_;
  ResolverOptions options_;
  std::vector<dojio::Ipv4Endpoint> servers_;
  std::vector<std::string> candidates_;
  RecordType type_;
  ResolveCallback callback_;
  std::uint16_t id_;
  std::uint64_t candidate_index_ = 0;
  std::uint64_t server_index_ = 0;
  std::uint32_t attempt_ = 0;
  std::vector<std::uint8_t> wire_query_;
  dojio::FileDescriptor fd_;
  dojio::OperationId timer_id_{dojio::k_invalid_operation_id};
  std::uint64_t timer_generation_ = 0;
  bool done_ = false;
  // TCP state
  TcpStage tcp_stage_ = TcpStage::Length;
  std::vector<std::uint8_t> tcp_send_buf_;
  std::uint64_t tcp_send_offset_ = 0;
  std::vector<std::uint8_t> tcp_accum_;
  std::uint64_t tcp_body_length_ = 0;
};

} // namespace

Resolver::Resolver(dojio::RingEngine& engine, ResolverOptions options, std::vector<dojio::Ipv4Endpoint> nameservers)
    : engine_(&engine), options_(std::move(options)), nameservers_(std::move(nameservers)) {}

tl::expected<Resolver, dojio::DojioError> Resolver::create(dojio::RingEngine& engine, ResolverOptions options) {
  std::vector<dojio::Ipv4Endpoint> servers = options.nameservers;
  if (servers.empty()) {
    auto conf = load_resolv_conf();
    if (!conf.has_value()) {
      return tl::unexpected(dojio::DojioError{dojio::ErrorOpcode::NotSupported,
                                              "dns: cannot read /etc/resolv.conf and no nameserver was provided"});
    }
    for (const auto& nameserver : conf->nameservers) {
      auto endpoint = dojio::Ipv4Endpoint::parse(nameserver.address, nameserver.port);
      if (endpoint.has_value()) {
        servers.push_back(*endpoint); // IPv6 nameservers cannot be queried over dojio's IPv4 connect
      }
    }
    if (options.search.empty()) {
      options.search = conf->search;
    }
    options.timeout = std::chrono::milliseconds{conf->timeout_ms};
    options.attempts = conf->attempts;
  }
  if (servers.empty()) {
    return tl::unexpected(
        dojio::DojioError{dojio::ErrorOpcode::NotSupported, "dns: no usable IPv4 nameserver configured"});
  }
  return Resolver(engine, std::move(options), std::move(servers));
}

void Resolver::resolve(std::string_view name, RecordType type, ResolveCallback callback) {
  const std::string normalized = normalize_name(name);
  std::vector<std::string> candidates;
  const bool fully_qualified = !name.empty() && name.back() == '.';
  if (!fully_qualified && !options_.search.empty()) {
    for (const auto& domain : options_.search) {
      candidates.push_back(normalized + "." + domain);
    }
  }
  candidates.push_back(normalized);
  const std::uint16_t id = next_id_;
  next_id_ = static_cast<std::uint16_t>(next_id_ + 1);
  auto query =
      std::make_shared<Query>(*engine_, options_, nameservers_, std::move(candidates), type, std::move(callback), id);
  query->start();
}

} // namespace kiwaii::dns
