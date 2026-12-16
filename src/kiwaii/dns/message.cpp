#include <kiwaii/dns/message.hpp>

#include <cerrno>

#include <fmt/format.h>

#include <kiwaii/dns/name.hpp>

namespace kiwaii::dns {

namespace {

constexpr std::uint16_t read_u16(std::span<const std::uint8_t> data, std::uint64_t offset) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[static_cast<std::size_t>(offset)]) << 8) |
                                    static_cast<std::uint16_t>(data[static_cast<std::size_t>(offset + 1)]));
}

constexpr std::uint32_t read_u32(std::span<const std::uint8_t> data, std::uint64_t offset) {
  return (static_cast<std::uint32_t>(data[static_cast<std::size_t>(offset)]) << 24) |
         (static_cast<std::uint32_t>(data[static_cast<std::size_t>(offset + 1)]) << 16) |
         (static_cast<std::uint32_t>(data[static_cast<std::size_t>(offset + 2)]) << 8) |
         static_cast<std::uint32_t>(data[static_cast<std::size_t>(offset + 3)]);
}

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
  out.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

/// Parses one resource record starting at offset (advanced past it).
dojio::Result<ResourceRecord> parse_record(std::span<const std::uint8_t> data, std::uint64_t& offset) {
  ResourceRecord record;
  auto name = decode_name(data, offset);
  if (!name.has_value()) {
    return tl::unexpected(name.error());
  }
  record.name = std::move(*name);
  if (offset + 10 > data.size()) {
    return tl::unexpected(dojio::IoError{-EBADMSG});
  }
  record.type = static_cast<RecordType>(read_u16(data, offset));
  record.klass = static_cast<RecordClass>(read_u16(data, offset + 2));
  record.ttl = read_u32(data, offset + 4);
  const std::uint16_t rdlength = read_u16(data, offset + 8);
  offset += 10;
  if (offset + rdlength > data.size()) {
    return tl::unexpected(dojio::IoError{-EBADMSG});
  }
  const std::uint64_t rdata_start = offset;
  switch (record.type) {
  case RecordType::A:
    if (record.klass != RecordClass::In) {
      record.rdata.assign(data.begin() + static_cast<std::ptrdiff_t>(rdata_start),
                          data.begin() + static_cast<std::ptrdiff_t>(rdata_start + rdlength));
      break;
    }
    if (rdlength != 4) {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
    // store the IPv4 address in host byte order
    record.ipv4 = (static_cast<std::uint32_t>(data[static_cast<std::size_t>(rdata_start)]) << 24) |
                  (static_cast<std::uint32_t>(data[static_cast<std::size_t>(rdata_start + 1)]) << 16) |
                  (static_cast<std::uint32_t>(data[static_cast<std::size_t>(rdata_start + 2)]) << 8) |
                  static_cast<std::uint32_t>(data[static_cast<std::size_t>(rdata_start + 3)]);
    break;
  case RecordType::Aaaa:
    if (record.klass != RecordClass::In) {
      record.rdata.assign(data.begin() + static_cast<std::ptrdiff_t>(rdata_start),
                          data.begin() + static_cast<std::ptrdiff_t>(rdata_start + rdlength));
      break;
    }
    if (rdlength != 16) {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
    for (std::uint64_t i = 0; i < 16; i += 1) {
      record.ipv6[static_cast<std::size_t>(i)] = data[static_cast<std::size_t>(rdata_start + i)];
    }
    break;
  case RecordType::Cname:
  case RecordType::Ns:
  case RecordType::Ptr: {
    // Clamp view to rdata end so decode_name cannot read into subsequent records
    // while still permitting valid backward compression pointers.
    const std::uint64_t rdata_end = rdata_start + rdlength;
    std::uint64_t name_offset = rdata_start;
    auto target = decode_name(data.subspan(0, static_cast<std::size_t>(rdata_end)), name_offset);
    if (!target.has_value() || name_offset != rdata_end) {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
    record.target = std::move(*target);
    break;
  }
  case RecordType::Txt: {
    std::uint64_t pos = rdata_start;
    const std::uint64_t end = rdata_start + rdlength;
    while (pos < end) {
      const std::uint8_t length = data[static_cast<std::size_t>(pos)];
      pos += 1;
      if (pos + length > end) {
        return tl::unexpected(dojio::IoError{-EBADMSG});
      }
      record.strings.emplace_back(reinterpret_cast<const char*>(data.data() + static_cast<std::ptrdiff_t>(pos)),
                                  static_cast<std::size_t>(length));
      pos += length;
    }
    break;
  }
  default:
    record.rdata.assign(data.begin() + static_cast<std::ptrdiff_t>(rdata_start),
                        data.begin() + static_cast<std::ptrdiff_t>(rdata_start + rdlength));
    break;
  }
  offset = rdata_start + rdlength;
  return record;
}

dojio::Result<void> parse_record_section(std::span<const std::uint8_t> data, std::uint64_t& offset, std::uint16_t count,
                                         std::vector<ResourceRecord>& out, std::uint32_t& total_records) {
  // Each wire RR requires at least 11 bytes (1-byte name + 10-byte fixed header).
  // Reject impossible header counts before reserving to prevent 800,000x memory amplification.
  constexpr std::uint64_t k_min_rr_wire_bytes = 11;
  constexpr std::uint32_t k_max_total_records = 1024;
  if (offset > static_cast<std::uint64_t>(data.size())) {
    return tl::unexpected(dojio::IoError{-EBADMSG});
  }
  const std::uint64_t max_possible = (static_cast<std::uint64_t>(data.size()) - offset) / k_min_rr_wire_bytes;
  if (static_cast<std::uint64_t>(count) > max_possible ||
      total_records + static_cast<std::uint32_t>(count) > k_max_total_records) {
    return tl::unexpected(dojio::IoError{-EBADMSG});
  }
  total_records += static_cast<std::uint32_t>(count);
  out.reserve(static_cast<std::size_t>(count));
  for (std::uint16_t i = 0; i < count; i += 1) {
    auto record = parse_record(data, offset);
    if (!record.has_value()) {
      return tl::unexpected(record.error());
    }
    out.push_back(std::move(*record));
  }
  return {};
}

} // namespace

std::string_view to_string(RecordType type) {
  switch (type) {
  case RecordType::A:
    return "A";
  case RecordType::Ns:
    return "NS";
  case RecordType::Cname:
    return "CNAME";
  case RecordType::Soa:
    return "SOA";
  case RecordType::Ptr:
    return "PTR";
  case RecordType::Mx:
    return "MX";
  case RecordType::Txt:
    return "TXT";
  case RecordType::Aaaa:
    return "AAAA";
  case RecordType::Srv:
    return "SRV";
  case RecordType::Opt:
    return "OPT";
  case RecordType::Any:
    return "ANY";
  }
  return "UNKNOWN";
}

std::optional<RecordType> parse_record_type(std::string_view token) {
  std::string upper;
  upper.reserve(token.size());
  for (const char c : token) {
    upper.push_back((c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c);
  }
  if (upper == "A") {
    return RecordType::A;
  }
  if (upper == "NS") {
    return RecordType::Ns;
  }
  if (upper == "CNAME") {
    return RecordType::Cname;
  }
  if (upper == "SOA") {
    return RecordType::Soa;
  }
  if (upper == "PTR") {
    return RecordType::Ptr;
  }
  if (upper == "MX") {
    return RecordType::Mx;
  }
  if (upper == "TXT") {
    return RecordType::Txt;
  }
  if (upper == "AAAA") {
    return RecordType::Aaaa;
  }
  if (upper == "SRV") {
    return RecordType::Srv;
  }
  if (upper == "ANY") {
    return RecordType::Any;
  }
  return std::nullopt;
}

std::string_view to_string(RecordClass klass) { return klass == RecordClass::Any ? "ANY" : "IN"; }

std::string_view to_string(ResponseCode rcode) {
  switch (rcode) {
  case ResponseCode::NoError:
    return "NOERROR";
  case ResponseCode::FormatError:
    return "FORMERR";
  case ResponseCode::ServerFailure:
    return "SERVFAIL";
  case ResponseCode::NameError:
    return "NXDOMAIN";
  case ResponseCode::NotImplemented:
    return "NOTIMP";
  case ResponseCode::Refused:
    return "REFUSED";
  }
  return "RCODE?";
}

std::vector<std::uint8_t> build_query(std::uint16_t id, std::string_view name, RecordType type, RecordClass klass,
                                      bool recursion_desired) {
  std::vector<std::uint8_t> out;
  out.reserve(512);
  append_u16(out, id);
  append_u16(out, recursion_desired ? 0x0100 : 0x0000); // flags: RD only
  append_u16(out, 1);                                   // QDCOUNT
  append_u16(out, 0);                                   // ANCOUNT
  append_u16(out, 0);                                   // NSCOUNT
  append_u16(out, 0);                                   // ARCOUNT
  auto wire_name = encode_name(name);
  if (wire_name.has_value()) {
    out.insert(out.end(), wire_name->begin(), wire_name->end());
  } else {
    out.push_back(0); // malformed name: query the root rather than fail here
  }
  append_u16(out, static_cast<std::uint16_t>(type));
  append_u16(out, static_cast<std::uint16_t>(klass));
  return out;
}

dojio::Result<Message> parse_message(std::span<const std::uint8_t> data) {
  if (data.size() < 12) {
    return tl::unexpected(dojio::IoError{-EBADMSG});
  }
  Message message;
  message.id = read_u16(data, 0);
  const std::uint16_t flags = read_u16(data, 2);
  message.set_is_response((flags & 0x8000) != 0);
  message.set_authoritative((flags & 0x0400) != 0);
  message.set_truncated((flags & 0x0200) != 0);
  message.set_recursion_desired((flags & 0x0100) != 0);
  message.set_recursion_available((flags & 0x0080) != 0);
  message.rcode = static_cast<ResponseCode>(flags & 0x000F);
  const std::uint16_t qdcount = read_u16(data, 4);
  const std::uint16_t ancount = read_u16(data, 6);
  const std::uint16_t nscount = read_u16(data, 8);
  const std::uint16_t arcount = read_u16(data, 10);

  std::uint64_t offset = 12;
  // Each wire question requires at least 5 bytes (1-byte root + 2 type + 2 class).
  constexpr std::uint64_t k_min_question_wire_bytes = 5;
  if (static_cast<std::uint64_t>(qdcount) >
      (static_cast<std::uint64_t>(data.size()) - offset) / k_min_question_wire_bytes) {
    return tl::unexpected(dojio::IoError{-EBADMSG});
  }
  message.questions.reserve(static_cast<std::size_t>(qdcount));
  for (std::uint16_t i = 0; i < qdcount; i += 1) {
    Question question;
    auto name = decode_name(data, offset);
    if (!name.has_value()) {
      return tl::unexpected(name.error());
    }
    question.name = std::move(*name);
    if (offset + 4 > data.size()) {
      return tl::unexpected(dojio::IoError{-EBADMSG});
    }
    question.type = static_cast<RecordType>(read_u16(data, offset));
    question.klass = static_cast<RecordClass>(read_u16(data, offset + 2));
    offset += 4;
    message.questions.push_back(std::move(question));
  }

  std::uint32_t total_records = 0;
  auto answers = parse_record_section(data, offset, ancount, message.answers, total_records);
  if (!answers.has_value()) {
    return tl::unexpected(answers.error());
  }
  auto authority = parse_record_section(data, offset, nscount, message.authority, total_records);
  if (!authority.has_value()) {
    return tl::unexpected(authority.error());
  }
  auto additional = parse_record_section(data, offset, arcount, message.additional, total_records);
  if (!additional.has_value()) {
    return tl::unexpected(additional.error());
  }
  return message;
}

std::string ipv4_to_string(std::uint32_t address_host_order) {
  return fmt::format("{}.{}.{}.{}", (address_host_order >> 24) & 0xFF, (address_host_order >> 16) & 0xFF,
                     (address_host_order >> 8) & 0xFF, address_host_order & 0xFF);
}

std::string ipv6_to_string(const std::array<std::uint8_t, 16>& address) {
  // RFC 5952 canonical form: lowercase hex, longest run of zero groups replaced
  // by "::", no leading zeros.
  std::array<std::uint16_t, 8> groups{};
  for (std::uint64_t i = 0; i < 8; i += 1) {
    groups[static_cast<std::size_t>(i)] =
        static_cast<std::uint16_t>((static_cast<std::uint16_t>(address[static_cast<std::size_t>(i * 2)]) << 8) |
                                   static_cast<std::uint16_t>(address[static_cast<std::size_t>(i * 2 + 1)]));
  }
  std::uint64_t best_start = 8;
  std::uint64_t best_length = 0;
  std::uint64_t run_start = 0;
  std::uint64_t run_length = 0;
  for (std::uint64_t i = 0; i < 8; i += 1) {
    if (groups[static_cast<std::size_t>(i)] == 0) {
      if (run_length == 0) {
        run_start = i;
      }
      run_length += 1;
      if (run_length > best_length) {
        best_length = run_length;
        best_start = run_start;
      }
    } else {
      run_length = 0;
    }
  }
  if (best_length < 2) {
    best_start = 8;
    best_length = 0;
  }
  std::string out;
  for (std::uint64_t i = 0; i < 8; i += 1) {
    if (i == best_start) {
      out += "::";
      i += best_length - 1;
      continue;
    }
    if (!out.empty() && out.back() != ':') {
      out += ':';
    }
    out += fmt::format("{:x}", groups[static_cast<std::size_t>(i)]);
  }
  if (out.empty()) {
    out = "::";
  }
  return out;
}

} // namespace kiwaii::dns
