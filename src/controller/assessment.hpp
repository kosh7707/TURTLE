#pragma once
#include "controller/result.hpp"
#include "evidence/csv.hpp"
#include "evidence/maps.hpp"
#include "evidence/transport_schema.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <utility>

namespace turtle::submission {
namespace fs = std::filesystem;
inline void evidence(bool ok, std::string_view message) {
  if (!ok) throw std::runtime_error(std::string(message));
}
inline bool match_hex(std::string_view hex, std::string_view bytes) noexcept {
  constexpr std::string_view digits = "0123456789abcdef";
  if (hex.size() != bytes.size() * 2)
    return false;
  for (size_t i = 0; i < bytes.size(); ++i) {
    const auto byte = static_cast<unsigned char>(bytes[i]);
    if (hex[i * 2] != digits[byte >> 4] || hex[i * 2 + 1] != digits[byte & 15])
      return false;
  }
  return true;
}

inline void check_application(const fs::path &path, const std::string &scenario, bool server) {
  const char id = scenario_id(scenario);
  const auto [request, greet, reply] = scenario_shape(id);
  const std::string mismatch = "application transcript mismatch";
  CsvInput file(path);
  Record row;
  const auto next = [&](std::string_view event, std::string_view message) -> std::string_view {
    evidence(file.next(row) && row.at("event") == event && row.at("message") == message, mismatch);
    const auto &hex = row.at("hex");
    evidence(hex.size() % 2 == 0 && hex.size()/2 == number<size_t>(row.at("bytes")), "invalid application byte count");
    return hex;
  };
  const auto transfer = [&](std::string_view event, std::string_view message,
                            std::string_view remaining, bool offer = false) {
    while (!remaining.empty()) {
      if (offer)
        evidence(match_hex(next("write_attempt", message), remaining), mismatch);
      const auto chunk = next(event, message);
      const auto bytes = chunk.size() / 2;
      evidence(bytes && bytes <= remaining.size() &&
               match_hex(chunk, remaining.substr(0, bytes)), mismatch);
      remaining.remove_prefix(bytes);
    }
  };
  const auto read = [&](std::string_view message, std::string_view payload) {
    transfer("read_return", message, payload);
    evidence(match_hex(next("validated", message), payload), mismatch);
  };
  // These are role-local log sequences, not an ordering between TLS peers.
  // The bridge reports greeting writes during accept, without write_attempt.
  if (server && greet)
    transfer("write_accepted", "SAD1", sad1);
  if (!server && id == '2')
    read("SAD1", sad1);
  evidence(next("handshake_complete", "").empty(), mismatch);
  if (server) {
    if (request)
      read("CAD", cad);
    if (reply)
      transfer("write_accepted", "SAD2", sad2, true);
  } else {
    if (request)
      transfer("write_accepted", "CAD", cad, true);
    // S4 splits a combined SAD1/SAD2 TLS read into separate log rows.
    if (id == '4')
      read("SAD1", sad1);
    if (reply)
      read("SAD2", sad2);
  }
  evidence(!file.next(row), mismatch);
}
inline uint64_t check_transport(const fs::path &path, uint64_t cf_record_end,
                                const std::optional<WallInterval> &handshake) {
  CsvInput file(path);
  Record row;
  std::array<bool, 2> positive{};
  std::array<uint64_t, 2> direction_ends{};
  std::size_t rows = 0;
  uint64_t received_bytes = 0, receipt_time = 0, last_end = 0;
  while (file.next(row)) {
    evidence(rows++ < max_transport_rows, "transport row limit exceeded");
    auto start = number<uint64_t>(row.at("start_ns")), end = number<uint64_t>(row.at("end_ns"));
    auto requested = number<uint64_t>(row.at("requested"));
    auto written = number<int64_t>(row.at("result"));
    const auto &dir = row.at("direction");
    const auto &mark = row.at("cf_record_end");
    evidence(start && end >= start && (dir == "send" || dir == "recv") &&
             (written <= 0 || static_cast<uint64_t>(written) <= requested), "invalid transport return");
    evidence(last_end <= end, "non-monotonic transport return time");
    last_end = end;
    const bool sent = dir == "send";
    // Capture allows one pending call per direction. Calls in opposing
    // directions may nest, and equal timestamps cannot establish an overlap.
    evidence(direction_ends[sent] <= start, "overlapping calls in the same transport direction");
    direction_ends[sent] = end;
    if (!mark.empty())
      evidence(cf_record_end && !receipt_time && written > 0 && !sent &&
               number<uint64_t>(mark) == cf_record_end, "invalid client Finished transport marker");
    if (written <= 0) continue;
    if (!handshake || (handshake->start <= start && end <= handshake->end))
      positive[sent] = true;
    if (sent || !cf_record_end) continue;
    const auto bytes = static_cast<uint64_t>(written);
    evidence(bytes <= UINT64_MAX - received_bytes, "transport receive offset overflow");
    const auto after = received_bytes + bytes;
    if (!mark.empty()) {
      evidence(received_bytes < cf_record_end && cf_record_end <= after,
               "client Finished offset outside marked transport return");
      receipt_time = end;
    }
    received_bytes = after;
  }
  evidence(positive[0] && positive[1],
           handshake ? "missing successful bidirectional transport inside S0 wall"
                     : "missing successful bidirectional transport");
  return receipt_time;
}

inline CounterResult verify_counters(const Record &measured, bool wall_available) {
  const auto &status = measured.at("pmu_status"), &reason = measured.at("pmu_reason");
  const auto &cycles = measured.at("cycles");
  const auto &enabled = measured.at("pmu_enabled_ns"), &running = measured.at("pmu_running_ns");
  using measure::CycleStatus;
  if (status == measure::name(CycleStatus::available)) {
    evidence(wall_available && reason.empty(), "invalid available counter status");
    const auto time = number<uint64_t>(enabled);
    evidence(time > 0 && time == number<uint64_t>(running), "invalid counter interval");
    return {CycleStatus::available, number<uint64_t>(cycles), {}};
  }

  using namespace measure::cycle_diagnostic;
  const auto *diagnostic = find(reason);
  evidence(diagnostic && status == measure::name(diagnostic->status) && cycles.empty(),
           "invalid unavailable counter status");
  // The role reports an unobserved boundary before evaluating PMU status.
  evidence(!wall_available == (diagnostic == &boundary_unobserved),
           "invalid unavailable counter status");
  if (diagnostic == &counter_not_continuously_scheduled) {
    evidence(number<uint64_t>(running) < number<uint64_t>(enabled),
             "invalid counter scheduling interval");
  } else {
    evidence(enabled.empty() && running.empty(), "unexpected counter interval");
  }
  return {diagnostic->status, std::nullopt, reason};
}

inline std::optional<uint64_t> optional_clock(std::string_view raw) {
  if (raw.empty())
    return std::nullopt;
  const auto value = number<uint64_t>(raw);
  evidence(value && raw == std::to_string(value), "invalid role-local timestamp");
  return value;
}

inline void assess_measurement(const Case &c, const Record &measured,
                               const fs::path &transport_path, Result &result) {
  evidence(measured.at("transport_status") == "complete", "continuous transport coverage not confirmed");
  const auto scenario = scenario_id(c.scenario);
  evidence(scenario != '\0', "invalid measurement scenario");
  const auto expected_event = endpoint(scenario, c.role == "server");
  evidence(measured.at("end_event") == name(expected_event), "wrong local timing endpoint");

  const auto &wall_status = measured.at("wall_status");
  const auto &wall = measured.at("wall_ns");
  const auto start = optional_clock(measured.at("start_ns"));
  const auto end = optional_clock(measured.at("end_ns"));
  std::optional<WallInterval> interval;
  if (wall_status == "available") {
    evidence(start && end && *end >= *start && *end - *start == number<uint64_t>(wall),
             "invalid role-local elapsed interval");
    interval = WallInterval{*start, *end};
  } else {
    evidence(wall_status == "unavailable" && wall.empty() && !(start && end),
             "invalid unavailable wall evidence");
  }
  const bool needs_finished_receipt = expected_event == Endpoint::cf_transport_receive;
  const auto &record_end = measured.at("cf_record_end");
  uint64_t receipt_offset = 0;
  if (needs_finished_receipt && interval) {
    receipt_offset = number<uint64_t>(record_end);
    evidence(receipt_offset != 0, "invalid client Finished record offset");
  } else {
    evidence(record_end.empty() && (!needs_finished_receipt || !end),
             "unexpected client Finished receipt evidence");
  }
  // Only S0 requires positive sends and receives within the whole interval.
  const auto receipt_time = check_transport(transport_path, receipt_offset,
                                            scenario == '0' ? interval : std::nullopt);
  if (interval && needs_finished_receipt)
    evidence(receipt_time && receipt_time == interval->end, "client Finished record does not match transport return");

  result.wall = interval;
  result.event = expected_event;
  // Invalid PMU records cannot erase a proved wall observation.
  result.pmu.reason = "invalid_counter_evidence";
  result.pmu = verify_counters(measured, interval.has_value());
  if (!result.wall)
    result.reason = needs_finished_receipt ? "client_finished_transport_receipt_unobserved" : "task_end_unobserved";
  else
    result.state = AttemptState::passed;
}

struct RoleEvidence {
  std::string base;
  Record row;

  explicit RoleEvidence(std::string prefix)
      : base(std::move(prefix)), row(read_role(base + ".csv")) {}
};

inline void verify_tls_session(const Record &r, bool authenticate_peer) {
  evidence(r.at("tls13") == "1" && r.at("resumed") == "0" && r.at("early_data") == "0",
           "fresh TLS 1.3 session not confirmed");
  const auto &cert = r.at("peer_cert_present"), &verified = r.at("peer_verified");
  const auto session_flag = [](std::string_view value) {
    return value.empty() || value == "0" || value == "1";
  };
  evidence(session_flag(cert) && session_flag(verified) && !(cert == "0" && verified == "1"),
           "invalid peer authentication evidence");
  if (authenticate_peer)
    evidence(r.at("peer_cert_present") == "1" && r.at("peer_verified") == "1", "peer authentication not confirmed");
}

inline void prove_task(const Case &c, const RoleEvidence &client, const RoleEvidence &server) {
  const auto &cr = client.row, &sr = server.row;
  evidence(cr.at("remote_port") == sr.at("local_port") && cr.at("local_port") == sr.at("remote_port") &&
           number<uint16_t>(cr.at("local_port")) > 0 && number<uint16_t>(sr.at("local_port")) > 0,
           "unmatched TCP connection");
  verify_tls_session(cr, true);
  verify_tls_session(sr, c.auth == "mtls");
  if (scenario_shape(scenario_id(c.scenario)).greeting)
    evidence(sr.at("server_first") == "1", "server-first greeting path not confirmed");
  check_application(client.base + ".app.csv", c.scenario, false);
  check_application(server.base + ".app.csv", c.scenario, true);
}

inline void verify_metric_sources(const RoleEvidence &client, const RoleEvidence &server,
                                  const fs::path &build, const std::vector<fs::path> &libs) {
  const char *setting = std::getenv("TURTLE_TCP_NODELAY");
  const char *tcp = setting && std::string_view(setting) == "off" ? "0" : "1";
  evidence(client.row.at("tcp_nodelay") == tcp && server.row.at("tcp_nodelay") == tcp,
           "socket TCP_NODELAY mismatch");
  evidence(process_maps(client.base + ".maps", build / "bin/client", libs) == MapsState::matched &&
           process_maps(server.base + ".maps", build / "bin/server", libs) == MapsState::matched,
           "linked library not verified in role maps");
}

inline void verify_unmeasured_peer(const Record &peer, const std::string &base) {
  const std::string issue = "unexpected instrumentation on unmeasured role";
  for (const auto *key : {"wall_status", "pmu_status", "transport_status"})
    evidence(peer.at(key) == "not_collected", issue);
  for (const auto *key : {"wall_ns", "cycles", "start_ns", "end_ns", "end_event",
                         "pmu_reason", "pmu_enabled_ns", "pmu_running_ns", "cf_record_end"})
    evidence(peer.at(key).empty(), issue);
  evidence(!fs::exists(base + ".transport.csv"), issue);
}

// Reconcile the control claim and the owned PID before attributing a native
// failure. Missing or contradictory receipts are not failed TLS exchanges.
inline std::optional<AttemptState> native_failure(std::string_view status) {
  if (status == "unsupported")
    return AttemptState::unsupported;
  if (status == "unavailable")
    return AttemptState::insufficient_evidence;
  if (status == "failed" || status == "timeout" || status == "aborted")
    return AttemptState::failed;
  return std::nullopt;
}

inline fs::path role_base(const fs::path &dir, const std::string &id, size_t side) {
  return dir / (id + (side == 0 ? ".client" : ".server"));
}

inline NativeErrorEvidence verify_native_error(const fs::path &dir, const std::string &id,
                                                size_t side, pid_t expected_pid) {
  try {
    auto path = role_base(dir, id, side);
    path += ".csv";
    const auto row = read_role(path);
    const auto &status = row.at("status"), &reason = row.at("reason");
    evidence(number<pid_t>(row.at("pid")) == expected_pid, "role PID changed");
    const auto known = native_failure(status);
    evidence(known.has_value(), "role result contradicts control reply");
    return {known, status + ":" + reason};
  } catch (const std::exception &e) {
    return {std::nullopt, "unverified:" + std::string(e.what())};
  }
}

inline Result assess(const Case &c, const fs::path &dir, const std::string &id,
                     const fs::path &build, const std::vector<fs::path> &libs,
                     pid_t client_pid, pid_t server_pid, const ExchangeReport &exchange,
                     const Profile &profile) {
  Result result;
  const std::array expected_pid{client_pid, server_pid};
  std::array<std::optional<RoleEvidence>, 2> records;
  std::array<std::optional<AttemptState>, 2> failures;
  std::array<std::string, 2> diagnostics;
  std::array<bool, 2> publication_failed{};

  for (size_t side = 0; side < exchange.terminal.size(); ++side) {
    const auto claim = exchange.terminal[side];
    publication_failed[side] = claim == ControlReply::task_evidence_error ||
                               claim == ControlReply::metrics_error;
    if (claim == ControlReply::absent) {
      diagnostics[side] = "not_reported:";
      continue;
    }
    if (claim == ControlReply::task_evidence_error) {
      diagnostics[side] = "unverified:evidence publication failed";
      continue;
    }

    if (claim == ControlReply::native_error) {
      // Released attempts already verified the claim while receiving ERROR.
      // A preparation failure has no peer grace to shorten; verify it here.
      const auto native = exchange.native[side] ? *exchange.native[side]
          : verify_native_error(dir, id, side, expected_pid[side]);
      failures[side] = native.failure;
      diagnostics[side] = native.diagnostic;
      continue;
    }

    try {
      auto &record = records[side].emplace(role_base(dir, id, side).string());
      const auto &status = record.row.at("status"), &reason = record.row.at("reason");
      evidence(number<pid_t>(record.row.at("pid")) == expected_pid[side], "role PID changed");
      evidence((claim == ControlReply::done || claim == ControlReply::metrics_error) &&
               status == "passed", "role result contradicts control reply");
      diagnostics[side] = publication_failed[side] ? "unverified:evidence publication failed"
                                                    : status + ":" + reason;
    } catch (const std::exception &e) {
      records[side].reset();
      diagnostics[side] = "unverified:" + std::string(e.what());
    }
  }

  const auto native = std::find_if(failures.begin(), failures.end(), [](const auto &failure) { return failure.has_value(); });
  if (native != failures.end()) {
    // Preserve the public priority of explicit bridge limitations.
    result.state = std::find(failures.begin(), failures.end(), AttemptState::unsupported) != failures.end()
                       ? AttemptState::unsupported
                   : std::find(failures.begin(), failures.end(), AttemptState::insufficient_evidence) != failures.end()
                       ? AttemptState::insufficient_evidence : AttemptState::failed;
    result.task = TaskProof::rejected;
  }
  if (exchange.received(ControlReply::native_error)) {
    result.reason = "client:" + diagnostics[0] + "; server:" + diagnostics[1];
    return result;
  }

  if (!exchange.released && exchange.received(ControlReply::done)) {
    result.task = TaskProof::rejected;
    result.reason = "roles reported success before the task was released";
    return result;
  }
  if (publication_failed[0] || publication_failed[1])
    result.reason = std::string("role evidence publication failed: ") +
        (publication_failed[0] && publication_failed[1] ? "client and server" :
         publication_failed[0] ? "client" : "server");
  if (exchange.received(ControlReply::task_evidence_error))
    return result;
  if (!records[0] || !records[1]) {
    if (!result.reason.empty())
      result.reason += "; ";
    result.reason += "client:" + diagnostics[0] + "; server:" + diagnostics[1];
    return result;
  }

  try {
    evidence(exchange.synchronized(), "roles did not complete the released task");
    const auto &client = *records[0], &server = *records[1];
    prove_task(c, client, server);
    result.task = TaskProof::verified;
    const auto *profile_error = check_profile(profile, client.row, server.row, c.role == "server",
                                              c.auth == "mtls", result.profile);
    if (*profile_error) {
      if (!result.reason.empty()) result.reason += "; ";
      result.reason += profile_error;
    }
    // Profile agreement and successful publication are mandatory for metric adoption.
    if (!result.reason.empty())
      return result;

    verify_metric_sources(client, server, build, libs);
    const auto &peer = c.role == "server" ? client : server;
    verify_unmeasured_peer(peer.row, peer.base);
    const auto &measured = c.role == "server" ? server : client;
    assess_measurement(c, measured.row, measured.base + ".transport.csv", result);
  } catch (const std::exception &e) {
    if (!result.reason.empty())
      result.reason += "; ";
    result.reason += e.what();
  }
  return result;
}

} // namespace turtle::submission
