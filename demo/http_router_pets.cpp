// kiwaii HTTP Router REST API demo: cats & dogs registry.
//
// Demonstrates kiwaii::http::Router, RouteGroup prefix scoping, path/query/body
// parameter extraction, explicit and automatic HEAD handling, and direct-style
// ServerResponseBuilder helpers.
//
// Endpoints (under configurable --prefix, default "/api/v1"):
//   POST   <prefix>/cats                 Create a cat (name & age via query/form/JSON)
//   PUT    <prefix>/cats/{{name}}        Upsert a cat (age via query/form/JSON)
//   PUT    <prefix>/cats/{{name}}/{{age}} Upsert a cat via path parameters
//   GET    <prefix>/cats                 List all cats
//   HEAD   <prefix>/cats                 Count/headers for all cats
//   GET    <prefix>/cats/{{name}}        Fetch one cat
//   HEAD   <prefix>/cats/{{name}}        Inspect one cat's metadata headers
//   DELETE <prefix>/cats/{{name}}        Remove one cat
//   (identical routes under <prefix>/dogs)
//   GET    <prefix>/pets                 List both cats and dogs (automatic HEAD fallback)
//
// Usage:
//   demo_http_router_pets --port 8080
//   demo_http_router_pets --self-test

#include <signal.h>

#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include <fmt/format.h>

#include <dojio/dojio.hpp>

#include <kiwaii/kiwaii.hpp>

namespace http = kiwaii::http;

namespace {

struct Options {
  std::string bind = "127.0.0.1";
  std::string prefix = "/api/v1";
  std::uint16_t port = 8080;
  bool self_test = false;
};

struct Pet {
  std::string species;
  std::string name;
  std::uint32_t age = 0;
};

/// In-memory pet store owned by the single-threaded server fiber scheduler.
struct PetStore {
  std::map<std::string, Pet> cats;
  std::map<std::string, Pet> dogs;

  std::map<std::string, Pet>& table(std::string_view species) { return species == "cat" ? cats : dogs; }
  const std::map<std::string, Pet>& table(std::string_view species) const { return species == "cat" ? cats : dogs; }
};

std::atomic<bool> g_stop_requested{false};
void handle_sigint(int) { g_stop_requested.store(true); }

void print_usage() {
  fmt::print("usage: demo_http_router_pets [options]\n"
             "  -b, --bind ADDR      address to bind (default \"127.0.0.1\")\n"
             "  -p, --port PORT      port to listen on (default 8080)\n"
             "      --prefix PATH    URL prefix for the API (default \"/api/v1\")\n"
             "      --self-test      run an end-to-end client/server self-test and exit\n"
             "  -h, --help           print this help and exit\n");
}

bool parse_options(int argc, char** argv, Options& options) {
  for (int i = 1; i < argc; i += 1) {
    const std::string_view arg = argv[i];
    const bool has_value = (i + 1) < argc;
    if (arg == "-h" || arg == "--help") {
      print_usage();
      std::exit(0);
    }
    if (arg == "--self-test") {
      options.self_test = true;
    } else if ((arg == "-b" || arg == "--bind") && has_value) {
      i += 1;
      options.bind = argv[i];
    } else if ((arg == "-p" || arg == "--port") && has_value) {
      i += 1;
      options.port = static_cast<std::uint16_t>(std::strtoul(argv[i], nullptr, 10)); // C API boundary
    } else if (arg == "--prefix" && has_value) {
      i += 1;
      options.prefix = argv[i];
    } else {
      fmt::print(stderr, "demo_http_router_pets: unknown or incomplete argument '{}'\n", arg);
      print_usage();
      return false;
    }
  }
  return true;
}

/// Escapes a string for safe inclusion inside a JSON string literal.
std::string escape_json(std::string_view input) {
  std::string out;
  out.reserve(input.size() + 4);
  for (const char c : input) {
    switch (c) {
    case '"':
      out += "\\\"";
      break;
    case '\\':
      out += "\\\\";
      break;
    case '\b':
      out += "\\b";
      break;
    case '\f':
      out += "\\f";
      break;
    case '\n':
      out += "\\n";
      break;
    case '\r':
      out += "\\r";
      break;
    case '\t':
      out += "\\t";
      break;
    default:
      if (static_cast<unsigned char>(c) < 0x20U) {
        out += fmt::format("\\u{:04x}", static_cast<unsigned char>(c));
      } else {
        out.push_back(c);
      }
      break;
    }
  }
  return out;
}

std::string pet_to_json(const Pet& pet) {
  return fmt::format("{{\"species\":\"{}\",\"name\":\"{}\",\"age\":{}}}", escape_json(pet.species),
                     escape_json(pet.name), pet.age);
}

std::string pet_list_to_json(const std::map<std::string, Pet>& table) {
  std::string out = "[";
  bool first = true;
  for (const auto& [key, pet] : table) {
    static_cast<void>(key);
    if (!first) {
      out += ",";
    }
    first = false;
    out += pet_to_json(pet);
  }
  out += "]";
  return out;
}

/// Parses an unsigned 32-bit integer strictly (no trailing characters).
std::optional<std::uint32_t> parse_u32(std::string_view raw) {
  if (raw.empty()) {
    return std::nullopt;
  }
  std::uint32_t value = 0;
  const char* begin = raw.data();
  const char* end = begin + raw.size();
  const auto [ptr, ec] = std::from_chars(begin, end, value, 10);
  if (ec != std::errc{} || ptr != end) {
    return std::nullopt;
  }
  return value;
}

/// Looks up key in a "k1=v1&k2=v2" query or form-urlencoded string.
std::optional<std::string_view> find_kv_param(std::string_view encoded, std::string_view key) {
  std::size_t pos = 0;
  while (pos < encoded.size()) {
    const std::size_t amp = encoded.find('&', pos);
    const std::string_view pair = amp == std::string_view::npos ? encoded.substr(pos) : encoded.substr(pos, amp - pos);
    const std::size_t eq = pair.find('=');
    if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
      return pair.substr(eq + 1);
    }
    if (amp == std::string_view::npos) {
      break;
    }
    pos = amp + 1;
  }
  return std::nullopt;
}

/// Lightweight extraction of a flat JSON field ("name":"..." or "age":123) for
/// the demo's tiny payload format (without external JSON dependencies).
std::optional<std::string_view> find_json_field(std::string_view body, std::string_view key) {
  const std::string needle = fmt::format("\"{}\"", key);
  const std::size_t kpos = body.find(needle);
  if (kpos == std::string_view::npos) {
    return std::nullopt;
  }
  std::size_t pos = body.find(':', kpos + needle.size());
  if (pos == std::string_view::npos) {
    return std::nullopt;
  }
  pos += 1;
  while (pos < body.size() && (body[pos] == ' ' || body[pos] == '\t' || body[pos] == '\r' || body[pos] == '\n')) {
    pos += 1;
  }
  if (pos >= body.size()) {
    return std::nullopt;
  }
  if (body[pos] == '"') {
    const std::size_t start = pos + 1;
    const std::size_t end = body.find('"', start);
    if (end == std::string_view::npos) {
      return std::nullopt;
    }
    return body.substr(start, end - start);
  }
  const std::size_t start = pos;
  while (pos < body.size() && body[pos] >= '0' && body[pos] <= '9') {
    pos += 1;
  }
  if (pos == start) {
    return std::nullopt;
  }
  return body.substr(start, pos - start);
}

/// Extracts parameter key from query string, form-urlencoded body, or flat JSON body.
std::optional<std::string_view> extract_param(const http::Request& req, std::string_view key) {
  if (const auto q = find_kv_param(req.query(), key); q.has_value()) {
    return q;
  }
  const std::string_view body{req.body.data(), req.body.size()};
  if (body.empty()) {
    return std::nullopt;
  }
  if (body.front() == '{') {
    return find_json_field(body, key);
  }
  return find_kv_param(body, key);
}

/// Validates a pet name (non-empty, safe token characters).
bool is_valid_pet_name(std::string_view name) {
  if (name.empty() || name.size() > 64) {
    return false;
  }
  for (const char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

/// Registers CRUD + HEAD routes for one species ("cat" -> "/cats", "dog" -> "/dogs").
void register_species_routes(http::RouteGroup& api, PetStore& store, std::string species, std::string segment) {
  auto group = api.group(segment);
  const std::string group_prefix{group.prefix()};

  // GET /<prefix>/<segment> (list all pets of this species)
  group.get("/", [&store, species](const http::Request&) {
    const auto& table = store.table(species);
    auto response = http::ServerResponseBuilder::json(http::Status::Ok, pet_list_to_json(table));
    response.headers.set("x-total-count", std::to_string(table.size()));
    return response;
  });

  // Explicit HEAD /<prefix>/<segment> (returns count without serializing JSON)
  group.head("/", [&store, species](const http::Request&) {
    const auto& table = store.table(species);
    auto response = http::ServerResponseBuilder::empty(http::Status::Ok);
    response.headers.set(http::header_names::content_type, "application/json; charset=utf-8");
    response.headers.set("x-total-count", std::to_string(table.size()));
    return response;
  });

  // POST /<prefix>/<segment> (create a new pet from query/form/JSON name & age)
  group.post("/", [&store, species, group_prefix](const http::Request& req) {
    const auto name = extract_param(req, "name");
    const auto age_raw = extract_param(req, "age");
    if (!name.has_value() || !is_valid_pet_name(*name)) {
      return http::ServerResponseBuilder::json(http::Status::BadRequest, "{\"error\":\"missing or invalid 'name'\"}");
    }
    const auto age = age_raw.has_value() ? parse_u32(*age_raw) : std::nullopt;
    if (!age.has_value() || *age > 100U) {
      return http::ServerResponseBuilder::json(http::Status::BadRequest, "{\"error\":\"missing or invalid 'age'\"}");
    }
    auto& table = store.table(species);
    const std::string key{*name};
    if (table.find(key) != table.end()) {
      return http::ServerResponseBuilder::json(http::Status::Conflict, "{\"error\":\"pet already exists\"}");
    }
    const Pet pet{species, key, *age};
    table.emplace(key, pet);
    auto response = http::ServerResponseBuilder::json(http::Status::Created, pet_to_json(pet));
    response.headers.set(http::header_names::location, group_prefix + "/" + key);
    return response;
  });

  // PUT /<prefix>/<segment>/{{name}} (upsert pet with age in query/form/JSON)
  group.put("/{{name}}", [&store, species](const http::Request& req, const http::RouteParams& params) {
    const std::string_view name = params.get("name");
    if (!is_valid_pet_name(name)) {
      return http::ServerResponseBuilder::json(http::Status::BadRequest, "{\"error\":\"invalid 'name'\"}");
    }
    const auto age_raw = extract_param(req, "age");
    const auto age = age_raw.has_value() ? parse_u32(*age_raw) : std::nullopt;
    if (!age.has_value() || *age > 100U) {
      return http::ServerResponseBuilder::json(http::Status::BadRequest, "{\"error\":\"missing or invalid 'age'\"}");
    }
    auto& table = store.table(species);
    const std::string key{name};
    const bool existed = table.find(key) != table.end();
    const Pet pet{species, key, *age};
    table[key] = pet;
    return http::ServerResponseBuilder::json(existed ? http::Status::Ok : http::Status::Created, pet_to_json(pet));
  });

  // PUT /<prefix>/<segment>/{{name}}/{{age}} (upsert pet using path parameters only)
  group.put("/{{name}}/{{age}}", [&store, species](const http::Request&, const http::RouteParams& params) {
    const std::string_view name = params.get("name");
    const auto age = params.get_uint<std::uint32_t>("age");
    if (!is_valid_pet_name(name) || !age.has_value() || *age > 100U) {
      return http::ServerResponseBuilder::json(http::Status::BadRequest, "{\"error\":\"invalid name or age\"}");
    }
    auto& table = store.table(species);
    const std::string key{name};
    const bool existed = table.find(key) != table.end();
    const Pet pet{species, key, *age};
    table[key] = pet;
    return http::ServerResponseBuilder::json(existed ? http::Status::Ok : http::Status::Created, pet_to_json(pet));
  });

  // GET /<prefix>/<segment>/{{name}}
  group.get("/{{name}}", [&store, species](const http::Request&, const http::RouteParams& params) {
    const auto& table = store.table(species);
    const auto it = table.find(std::string{params.get("name")});
    if (it == table.end()) {
      return http::ServerResponseBuilder::json(http::Status::NotFound, "{\"error\":\"pet not found\"}");
    }
    auto response = http::ServerResponseBuilder::json(http::Status::Ok, pet_to_json(it->second));
    response.headers.set("x-pet-species", it->second.species);
    response.headers.set("x-pet-name", it->second.name);
    response.headers.set("x-pet-age", std::to_string(it->second.age));
    return response;
  });

  // Explicit HEAD /<prefix>/<segment>/{{name}} (metadata headers, zero JSON body work)
  group.head("/{{name}}", [&store, species](const http::Request&, const http::RouteParams& params) {
    const auto& table = store.table(species);
    const auto it = table.find(std::string{params.get("name")});
    if (it == table.end()) {
      return http::ServerResponseBuilder::empty(http::Status::NotFound);
    }
    auto response = http::ServerResponseBuilder::empty(http::Status::Ok);
    response.headers.set(http::header_names::content_type, "application/json; charset=utf-8");
    response.headers.set("x-pet-species", it->second.species);
    response.headers.set("x-pet-name", it->second.name);
    response.headers.set("x-pet-age", std::to_string(it->second.age));
    return response;
  });

  // DELETE /<prefix>/<segment>/{{name}}
  group.del("/{{name}}", [&store, species](const http::Request&, const http::RouteParams& params) {
    auto& table = store.table(species);
    const std::size_t erased = table.erase(std::string{params.get("name")});
    if (erased == 0) {
      return http::ServerResponseBuilder::json(http::Status::NotFound, "{\"error\":\"pet not found\"}");
    }
    return http::ServerResponseBuilder::empty(http::Status::NoContent);
  });
}

void build_router(http::Router& router, PetStore& store, std::string_view prefix) {
  auto api = router.group(prefix);
  register_species_routes(api, store, "cat", "/cats");
  register_species_routes(api, store, "dog", "/dogs");

  // Combined listing under <prefix>/pets (HEAD automatically falls back to GET).
  api.get("/pets", [&store](const http::Request&) {
    const std::string body =
        fmt::format("{{\"cats\":{},\"dogs\":{}}}", pet_list_to_json(store.cats), pet_list_to_json(store.dogs));
    auto response = http::ServerResponseBuilder::json(http::Status::Ok, body);
    response.headers.set("x-total-count", std::to_string(store.cats.size() + store.dogs.size()));
    return response;
  });

  router.set_not_found([](const http::Request& req) {
    return http::ServerResponseBuilder::json(
        http::Status::NotFound,
        fmt::format("{{\"error\":\"route not found\",\"path\":\"{}\"}}", escape_json(req.path())));
  });
}

http::Url make_url(std::uint16_t port, std::string_view target) {
  http::Url url;
  url.scheme = "http";
  url.host = "127.0.0.1";
  url.port = port;
  url.target = std::pmr::string{target};
  return url;
}

int run_self_test(const std::string& prefix) {
  std::atomic<bool> stop_server{false};
  auto port_promise = dojio::SharedValue<std::promise<std::uint16_t>>::make();
  auto port_future = port_promise->get_future();

  std::thread server_thread([&stop_server, prefix, port_promise = std::move(port_promise)]() mutable {
    auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&]() -> std::uint16_t {
      PetStore store;
      http::Router router;
      build_router(router, store, prefix);
      auto server = http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(0));
      if (!server.has_value()) {
        port_promise->set_value(0);
        return 0;
      }
      const std::uint16_t bound_port = server->port();
      port_promise->set_value(bound_port);
      auto* server_ptr = &*server;
      auto served = dojio::effio::Switch::run([&](dojio::effio::Switch& sw) -> dojio::Result<void> {
        sw.fork([&stop_server, server_ptr]() {
          while (!stop_server.load() && !dojio::effio::check_cancelled()) {
            static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
          }
          server_ptr->stop();
        });
        auto res = server_ptr->serve(router);
        sw.cancel();
        return res;
      });
      static_cast<void>(served);
      return bound_port;
    });
    static_cast<void>(run);
  });

  const std::uint16_t port = port_future.get();
  if (port == 0) {
    stop_server.store(true);
    server_thread.join();
    fmt::print(stderr, "self-test: failed to start server\n");
    return 1;
  }

  auto client_result = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 256}}, [&]() -> bool {
    auto client = http::Client::create();
    if (!client.has_value()) {
      return false;
    }
    auto send_req = [&](http::Method method, std::string_view target, std::string_view body = {},
                        std::string_view content_type = {}) -> dojio::Result<http::Response> {
      http::ClientRequestBuilder req;
      req.method = method;
      req.url = make_url(port, target);
      if (!body.empty()) {
        req.headers.set(http::header_names::content_type, content_type);
        req.body.emplace<std::pmr::string>().assign(body.data(), body.size());
      }
      return client->send(std::move(req));
    };

    const std::string base = prefix.back() == '/' ? prefix.substr(0, prefix.size() - 1) : prefix;

    // 1. POST cat via JSON body
    auto r1 = send_req(http::Method::Post, base + "/cats", "{\"name\":\"Mittens\",\"age\":3}", "application/json");
    if (!r1.has_value() || r1->status != http::Status::Created ||
        std::string_view{r1->body}.find("\"Mittens\"") == std::string_view::npos) {
      fmt::print(stderr, "self-test: POST cat failed\n");
      return false;
    }

    // 2. POST dog via query parameters
    auto r2 = send_req(http::Method::Post, base + "/dogs?name=Rex&age=5");
    if (!r2.has_value() || r2->status != http::Status::Created ||
        std::string_view{r2->body}.find("\"Rex\"") == std::string_view::npos) {
      fmt::print(stderr, "self-test: POST dog failed\n");
      return false;
    }

    // 3. PUT cat update via form body
    auto r3 = send_req(http::Method::Put, base + "/cats/Mittens", "age=4", "application/x-www-form-urlencoded");
    if (!r3.has_value() || r3->status != http::Status::Ok ||
        std::string_view{r3->body}.find("\"age\":4") == std::string_view::npos) {
      fmt::print(stderr, "self-test: PUT cat update failed\n");
      return false;
    }

    // 4. PUT dog create via path parameters /dogs/{{name}}/{{age}}
    auto r4 = send_req(http::Method::Put, base + "/dogs/Luna/2");
    if (!r4.has_value() || r4->status != http::Status::Created) {
      fmt::print(stderr, "self-test: PUT dog path params failed\n");
      return false;
    }

    // 5. GET cat by name
    auto r5 = send_req(http::Method::Get, base + "/cats/Mittens");
    if (!r5.has_value() || r5->status != http::Status::Ok || r5->header("x-pet-age").value_or("") != "4") {
      fmt::print(stderr, "self-test: GET cat failed\n");
      return false;
    }

    // 6. HEAD cat by name (empty body, metadata headers present)
    auto r6 = send_req(http::Method::Head, base + "/cats/Mittens");
    if (!r6.has_value() || r6->status != http::Status::Ok || !r6->body.empty() ||
        r6->header("x-pet-species").value_or("") != "cat" || r6->header("x-pet-age").value_or("") != "4") {
      fmt::print(stderr, "self-test: HEAD cat failed\n");
      return false;
    }

    // 7. HEAD /pets (automatic HEAD fallback to GET)
    auto r7 = send_req(http::Method::Head, base + "/pets");
    if (!r7.has_value() || r7->status != http::Status::Ok || !r7->body.empty() ||
        r7->header("x-total-count").value_or("") != "3") {
      fmt::print(stderr, "self-test: HEAD pets fallback failed\n");
      return false;
    }

    // 8. GET /pets (combined list)
    auto r8 = send_req(http::Method::Get, base + "/pets");
    if (!r8.has_value() || r8->status != http::Status::Ok ||
        std::string_view{r8->body}.find("Mittens") == std::string_view::npos ||
        std::string_view{r8->body}.find("Rex") == std::string_view::npos ||
        std::string_view{r8->body}.find("Luna") == std::string_view::npos) {
      fmt::print(stderr, "self-test: GET pets failed\n");
      return false;
    }

    // 9. DELETE dog and verify 404 afterwards
    auto r9 = send_req(http::Method::Delete, base + "/dogs/Rex");
    if (!r9.has_value() || r9->status != http::Status::NoContent) {
      fmt::print(stderr, "self-test: DELETE dog failed\n");
      return false;
    }
    auto r10 = send_req(http::Method::Get, base + "/dogs/Rex");
    if (!r10.has_value() || r10->status != http::Status::NotFound) {
      fmt::print(stderr, "self-test: GET deleted dog did not return 404\n");
      return false;
    }

    // 10. Custom JSON 404 on unknown route
    auto r11 = send_req(http::Method::Get, "/unknown/path");
    if (!r11.has_value() || r11->status != http::Status::NotFound ||
        std::string_view{r11->body}.find("route not found") == std::string_view::npos) {
      fmt::print(stderr, "self-test: custom 404 failed\n");
      return false;
    }

    return true;
  });

  stop_server.store(true);
  server_thread.join();

  if (!client_result.has_value() || !*client_result) {
    return 1;
  }
  fmt::print("demo_http_router_pets self-test: all 10 REST API checks passed on prefix '{}'\n", prefix);
  return 0;
}

} // namespace

int main(int argc, char** argv) {
  Options options;
  if (!parse_options(argc, argv, options)) {
    return 2;
  }
  if (options.self_test) {
    return run_self_test(options.prefix);
  }

  ::signal(SIGINT, handle_sigint);  // C API boundary
  ::signal(SIGTERM, handle_sigint); // C API boundary

  const auto endpoint = dojio::Ipv4Endpoint::parse(options.bind, options.port);
  if (!endpoint.has_value()) {
    fmt::print(stderr, "demo_http_router_pets: invalid bind address '{}'\n", options.bind);
    return 2;
  }

  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&]() -> int {
    PetStore store;
    http::Router router;
    build_router(router, store, options.prefix);

    auto server = http::HttpServer::listen(*endpoint);
    if (!server.has_value()) {
      fmt::print(stderr, "demo_http_router_pets: failed to listen on {}:{}\n", options.bind, options.port);
      return 1;
    }
    fmt::print("kiwaii pets REST API listening on http://{}:{}{}\n"
               "  try: curl -X POST 'http://{}:{}{}/cats?name=Mittens&age=3'\n"
               "       curl -X PUT  'http://{}:{}{}/dogs/Rex/5'\n"
               "       curl -i      'http://{}:{}{}/pets'\n"
               "       curl -I      'http://{}:{}{}/cats/Mittens'\n",
               options.bind, server->port(), options.prefix, options.bind, server->port(), options.prefix, options.bind,
               server->port(), options.prefix, options.bind, server->port(), options.prefix, options.bind,
               server->port(), options.prefix);

    auto* server_ptr = &*server;
    auto served = dojio::effio::Switch::run([&](dojio::effio::Switch& sw) -> dojio::Result<void> {
      sw.fork([server_ptr]() {
        while (!g_stop_requested.load() && !dojio::effio::check_cancelled()) {
          static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{50}));
        }
        server_ptr->stop();
      });
      auto res = server_ptr->serve(router);
      sw.cancel();
      return res;
    });
    return served.has_value() ? 0 : 1;
  });

  if (!run.has_value()) {
    fmt::print(stderr, "demo_http_router_pets: scheduler error\n");
    return 1;
  }
  return *run;
}
