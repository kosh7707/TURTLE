#pragma once
#include "measure/perf.hpp"
#include "submission/csv.hpp"
#include "submission/endpoints.hpp"
#include "submission/evidence_limits.hpp"
#include "submission/process_maps.hpp"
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
struct Case {
  std::string auth, scenario, role;
  std::string name() const { return auth + "-" + scenario + "-" + role; }
};
struct Result {
  std::string state = "insufficient_evidence", reason, task_success, wall, wall_status = "unavailable",
              cycles, pmu_status = "unavailable", pmu_reason, start, end, end_event;
};
inline void evidence(bool ok, std::string_view message) {
  if (!ok) throw std::runtime_error(std::string(message));
}
inline char scenario_id(std::string_view label) {
  return label.size() == 2 && label.front() == 'S' ? label.back() : '\0';
}
inline void check_application(const fs::path &path, const std::string &scenario, bool server) {
  const char id = scenario_id(scenario);
  const auto [request, greet, reply] = scenario_shape(id);
  constexpr std::string_view cad = "70696e67", sad1 = "68656c6c6f", sad2 = "706f6e67";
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
        evidence(next("write_attempt", message) == remaining, mismatch);
      const auto chunk = next(event, message);
      evidence(!chunk.empty() && remaining.starts_with(chunk), mismatch);
      remaining.remove_prefix(chunk.size());
    }
  };
  const auto read = [&](std::string_view message, std::string_view payload) {
    transfer("read_return", message, payload);
    evidence(next("validated", message) == payload, mismatch);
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
struct WallInterval {
  uint64_t start, end;
};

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

inline void assess_counters(const Record &measured, Result &result) {
  // Stage PMU fields until the whole counter record is consistent. On failure
  // report the bad evidence without changing the independently checked wall.
  result.pmu_reason = "invalid_counter_evidence";
  const auto &status = measured.at("pmu_status"), &reason = measured.at("pmu_reason");
  const auto &cycles = measured.at("cycles");
  const auto &enabled = measured.at("pmu_enabled_ns"), &running = measured.at("pmu_running_ns");
  if (status == measure::name(measure::CycleStatus::available)) {
    evidence(!result.wall.empty() && reason.empty(), "invalid available counter status");
    const auto time = number<uint64_t>(enabled);
    evidence(time > 0 && time == number<uint64_t>(running), "invalid counter interval");
    (void)number<uint64_t>(cycles);
  } else {
    using namespace measure::cycle_diagnostic;
    const auto *diagnostic = find(reason);
    evidence(diagnostic && status == measure::name(diagnostic->status) && cycles.empty(),
             "invalid unavailable counter status");
    // The role reports an unobserved boundary before evaluating PMU status.
    evidence(result.wall.empty() == (diagnostic == &boundary_unobserved),
             "invalid unavailable counter status");
    if (diagnostic == &counter_not_continuously_scheduled) {
      evidence(number<uint64_t>(running) < number<uint64_t>(enabled),
               "invalid counter scheduling interval");
    } else {
      evidence(enabled.empty() && running.empty(), "unexpected counter interval");
    }
  }
  result.pmu_status = status;
  result.pmu_reason = reason;
  result.cycles = cycles;
}

inline void assess_measurement(const Case &c, const Record &measured,
                               const fs::path &transport_path, Result &result) {
  evidence(measured.at("transport_status") == "complete", "continuous transport coverage not confirmed");
  result.end_event = measured.at("end_event");
  const bool server = c.role == "server";
  const auto scenario = scenario_id(c.scenario);
  evidence(result.end_event == end_event(scenario, server), "wrong local timing endpoint");

  const auto &wall_status = measured.at("wall_status");
  const auto &wall = measured.at("wall_ns");
  std::optional<WallInterval> interval;
  if (wall_status == "available") {
    const auto start = number<uint64_t>(measured.at("start_ns"));
    const auto end = number<uint64_t>(measured.at("end_ns"));
    evidence(start && end >= start && end - start == number<uint64_t>(wall),
             "invalid role-local elapsed interval");
    interval = WallInterval{start, end};
  } else {
    evidence(wall_status == "unavailable" && wall.empty(), "invalid unavailable wall evidence");
  }
  const bool needs_finished_receipt = uses_finished_receipt(scenario, server);
  const auto &record_end = measured.at("cf_record_end");
  uint64_t receipt_offset = 0;
  if (needs_finished_receipt && interval) {
    receipt_offset = number<uint64_t>(record_end);
    evidence(receipt_offset != 0, "invalid client Finished record offset");
  } else {
    evidence(record_end.empty() && (!needs_finished_receipt || measured.at("end_ns").empty()),
             "unexpected client Finished receipt evidence");
  }
  // For S0 the task is the initial handshake itself. Other tasks can
  // capture useful transport outside their role-specific wall interval.
  const auto receipt_time = check_transport(transport_path, receipt_offset,
                                            scenario == '0' ? interval : std::nullopt);
  if (interval) {
    if (needs_finished_receipt)
      evidence(receipt_time && receipt_time == interval->end, "client Finished record does not match transport return");
    result.start = measured.at("start_ns");
    result.end = measured.at("end_ns");
    result.wall = wall;
    result.wall_status = wall_status;
  }

  assess_counters(measured, result);
  if (result.wall.empty())
    result.reason = needs_finished_receipt ? "client_finished_transport_receipt_unobserved" : "task_end_unobserved";
  else
    result.state = "passed";
}

inline Result failed_roles(const Record &client, const Record &server) {
  const auto &cs = client.at("status"), &ss = server.at("status");
  Result r;
  r.state = cs == "unsupported" || ss == "unsupported" ? "unsupported" :
            cs == "unavailable" || ss == "unavailable" ? "insufficient_evidence" : "failed";
  r.task_success = "0";
  r.reason = "client:" + cs + ":" + client.at("reason") + "; server:" + ss + ":" + server.at("reason");
  return r;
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

inline void prove_task(const Case &c, const RoleEvidence &client, const RoleEvidence &server,
                       pid_t client_pid, pid_t server_pid) {
  const auto &cr = client.row, &sr = server.row;
  evidence(number<pid_t>(cr.at("pid")) == client_pid && number<pid_t>(sr.at("pid")) == server_pid,
           "role PID changed");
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

inline Result assess(const Case &c, const fs::path &dir, const std::string &id,
                     const fs::path &build, const std::vector<fs::path> &libs,
                     pid_t client_pid, pid_t server_pid,
                     const std::string &publication_issue = {}) {
  Result result;
  try {
    const auto base = [&](const std::string &side) { return (dir / (id + "." + side)).string(); };
    const RoleEvidence client(base("client")), server(base("server"));
    if (client.row.at("status") != "passed" || server.row.at("status") != "passed") {
      evidence(publication_issue.empty(), "role result contradicts control reply");
      return failed_roles(client.row, server.row);
    }

    prove_task(c, client, server, client_pid, server_pid);
    result.task_success = "1";
    // The authenticated exchange can be proved without maps or transport.
    // An explicit publication failure vetoes all metrics, even if files exist.
    if (!publication_issue.empty()) {
      result.reason = publication_issue;
      return result;
    }

    verify_metric_sources(client, server, build, libs);
    const auto &peer = c.role == "server" ? client : server;
    verify_unmeasured_peer(peer.row, c.role == "client" ? server.base : client.base);
    const auto &measured = c.role == "server" ? server : client;
    assess_measurement(c, measured.row, base(c.role) + ".transport.csv", result);
  } catch (const std::exception &e) {
    if (result.wall.empty()) result.wall_status = "unavailable";
    result.reason = publication_issue.empty() ? e.what()
                                             : publication_issue + "; " + e.what();
  }
  return result;
}
} // namespace turtle::submission
