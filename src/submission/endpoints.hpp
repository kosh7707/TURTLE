#pragma once
namespace turtle::submission {

struct ScenarioShape {
  bool request = false;
  bool greeting = false;
  bool reply = false;
};

constexpr ScenarioShape scenario_shape(char scenario) {
  switch (scenario) {
  case '1': return {.request = true};
  case '2': return {.greeting = true};
  case '3': return {.request = true, .reply = true};
  case '4': return {.request = true, .greeting = true, .reply = true};
  default: return {};
  }
}

constexpr bool uses_finished_receipt(char scenario, bool server) {
  return scenario == '2' && server;
}

constexpr const char *end_event(char scenario, bool server) {
  switch (scenario) {
  case '0': return "handshake_complete";
  case '1': return server ? "request_validated" : "request_write_accepted";
  case '2': return server ? "cf_transport_receive" : "greeting_full_read";
  case '3':
  case '4': return server ? "reply_write_accepted" : "reply_first_read";
  default: return "";
  }
}

} // namespace turtle::submission
