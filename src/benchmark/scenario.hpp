#pragma once
#include <cstdint>
#include <string>
#include <string_view>

namespace turtle::submission {

struct Case {
  std::string auth, scenario, role;
  std::string name() const { return auth + "-" + scenario + "-" + role; }
};

inline constexpr std::string_view cad = "ping", sad1 = "hello", sad2 = "pong";
inline constexpr std::uint16_t benchmark_server_port = 4433;

constexpr char scenario_id(std::string_view label) noexcept {
  return label.size() == 2 && label.front() == 'S' &&
                 label.back() >= '0' && label.back() <= '4'
             ? label.back() : '\0';
}

struct ScenarioShape {
  bool request = false;
  bool greeting = false;
  bool reply = false;
};

constexpr ScenarioShape scenario_shape(char scenario) noexcept {
  switch (scenario) {
  case '1': return {.request = true};
  case '2': return {.greeting = true};
  case '3': return {.request = true, .reply = true};
  case '4': return {.request = true, .greeting = true, .reply = true};
  default: return {};
  }
}

enum class Endpoint {
  handshake_complete, request_write_accepted, request_validated,
  cf_transport_receive, greeting_full_read, reply_first_read, reply_write_accepted
};

constexpr Endpoint endpoint(char valid_id, bool server) noexcept {
  switch (valid_id) {
  case '1': return server ? Endpoint::request_validated : Endpoint::request_write_accepted;
  case '2': return server ? Endpoint::cf_transport_receive : Endpoint::greeting_full_read;
  case '3':
  case '4': return server ? Endpoint::reply_write_accepted : Endpoint::reply_first_read;
  default: return Endpoint::handshake_complete;
  }
}

constexpr const char *name(Endpoint event) noexcept {
  switch (event) {
  case Endpoint::handshake_complete: return "handshake_complete";
  case Endpoint::request_write_accepted: return "request_write_accepted";
  case Endpoint::request_validated: return "request_validated";
  case Endpoint::cf_transport_receive: return "cf_transport_receive";
  case Endpoint::greeting_full_read: return "greeting_full_read";
  case Endpoint::reply_first_read: return "reply_first_read";
  case Endpoint::reply_write_accepted: return "reply_write_accepted";
  }
  return "";
}

} // namespace turtle::submission
