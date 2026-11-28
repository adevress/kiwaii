#include <kiwaii/http/headers.hpp>

#include <algorithm>
#include <cctype>

namespace kiwaii::http {

namespace {

[[nodiscard]] char lower_char(char c) {
  const auto u = static_cast<unsigned char>(c);
  if (u >= 'A' && u <= 'Z') {
    return static_cast<char>(u + ('a' - 'A'));
  }
  return c;
}

} // namespace

bool header_name_equals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::uint64_t i = 0; i < static_cast<std::uint64_t>(a.size()); i += 1) {
    if (lower_char(a[static_cast<std::size_t>(i)]) != lower_char(b[static_cast<std::size_t>(i)])) {
      return false;
    }
  }
  return true;
}

void Headers::set(std::string name, std::string value) {
  erase(name);
  entries_.emplace_back(std::move(name), std::move(value));
}

std::optional<std::string_view> Headers::get(std::string_view name) const {
  for (const auto& [n, v] : entries_) {
    if (header_name_equals(n, name)) {
      return std::string_view{v};
    }
  }
  return std::nullopt;
}

std::vector<std::string_view> Headers::get_all(std::string_view name) const {
  std::vector<std::string_view> out;
  for (const auto& [n, v] : entries_) {
    if (header_name_equals(n, name)) {
      out.emplace_back(v);
    }
  }
  return out;
}

bool Headers::erase(std::string_view name) {
  const auto old_size = entries_.size();
  entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                [&](const Entry& e) { return header_name_equals(e.first, name); }),
                 entries_.end());
  return entries_.size() != old_size;
}

} // namespace kiwaii::http
