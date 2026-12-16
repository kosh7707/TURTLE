#pragma once
#include "controller/result.hpp"
#include "evidence/application_schema.hpp"
#include "evidence/csv.hpp"
#include "evidence/maps.hpp"
#include "evidence/transport_schema.hpp"
#include <algorithm>
#include <array>
#include <charconv>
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

struct ApplicationWitness {
  bool valid = true;
  uint64_t first_read = 0, first_reply = 0;
};

// Witness fields qualify timing; a contradiction here does not erase valid
// plaintext evidence for a completed task.
class ReadWitnessCheck {
  const bool expected_;
  ApplicationWitness result_;
  uint64_t call_ = 0, last_time_ = 0, stream_end_ = 0;
  bool last_was_greeting_ = false;

public:
  explicit ReadWitnessCheck(bool expected) noexcept : expected_(expected) {}

  void inspect(const Record &row, std::string_view event, std::string_view message,
               size_t bytes) {
    if (!result_.valid)
      return;
    std::array<std::string_view, read_witness_fields.size()> raw;
    for (size_t i = 0; i < raw.size(); ++i) {
      const auto it = row.find(read_witness_fields[i]);
      raw[i] = it == row.end() ? std::string_view{} : std::string_view(it->second);
    }
    if (!expected_ || event != "read_return") {
      result_.valid = std::all_of(raw.begin(), raw.end(), [](auto field) { return field.empty(); });
      return;
    }
    std::array<uint64_t, raw.size()> values{};
    for (size_t i = 0; i < values.size(); ++i) {
      const auto field = raw[i];
      if (field.empty() || (field.size() > 1 && field.front() == '0')) {
        result_.valid = false;
        return;
      }
      const auto end = field.data() + field.size();
      const auto [last, error] = std::from_chars(field.data(), end, values[i]);
      if (error != std::errc{} || last != end) {
        result_.valid = false;
        return;
      }
    }
    const auto [call, ns, begin, end] = values;
    const bool split = call_ && call == call_ && last_was_greeting_ &&
                       message == "SAD2" && ns == last_time_;
    const bool next_call = call == call_ + 1 && ns >= last_time_;
    if (!ns || (!split && !next_call) || begin != stream_end_ || end <= begin ||
        end - begin != bytes) {
      result_.valid = false;
      return;
    }
    if (!call_)
      result_.first_read = ns;
    if (message == "SAD2" && !result_.first_reply)
      result_.first_reply = ns;
    call_ = call;
    last_time_ = ns;
    stream_end_ = end;
    last_was_greeting_ = message == "SAD1";
  }

  ApplicationWitness result() const noexcept { return result_; }
};

inline ApplicationWitness check_application(const fs::path &path, const std::string &task,
                                            bool server, bool expect_witness = false) {
  const char id = task_id(task);
  const auto [request, greet, reply] = task_shape(id);
  const std::string mismatch = "application transcript mismatch";
  CsvInput file(path);
  Record row;
  ReadWitnessCheck witness(expect_witness);
  const auto next = [&](std::string_view event, std::string_view message) -> std::string_view {
    evidence(file.next(row) && row.at("event") == event && row.at("message") == message, mismatch);
    const auto &hex = row.at("hex");
    evidence(hex.size() % 2 == 0 && hex.size()/2 == number<size_t>(row.at("bytes")), "invalid application byte count");
    witness.inspect(row, event, message, hex.size() / 2);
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
  return witness.result();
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

inline std::optional<uint64_t> optional_clock(std::string_view raw) {
  if (raw.empty())
    return std::nullopt;
  const auto value = number<uint64_t>(raw);
  evidence(value && raw == std::to_string(value), "invalid role-local timestamp");
  return value;
}

inline bool transport_hooks_enabled() {
  const char *setting = std::getenv("TURTLE_TRANSPORT_HOOKS");
  return !setting || std::string_view(setting) != "off";
}

inline void assess_measurement(const Case &c, const Record &measured,
                               const fs::path &transport_path, const ApplicationWitness &app,
                               Result &result) {
  const bool hooks_on = transport_hooks_enabled();
  if (hooks_on) {
    evidence(measured.at("transport_status") == "complete", "continuous transport coverage not confirmed");
  } else {
    evidence(measured.at("transport_status") == "not_collected" &&
                 !fs::exists(transport_path) &&
                 std::all_of(std::begin(profile_wire_fields), std::end(profile_wire_fields),
                             [&](auto field) { return measured.at(field).empty(); }),
             "unexpected transport instrumentation when hooks are disabled");
  }
  const auto task = task_id(c.task);
  evidence(task != '\0', "invalid measurement task");
  const auto expected_event = endpoint(task, c.role == "server");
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
  if (expected_event == Endpoint::reply_first_read) {
    evidence(app.first_read && app.first_reply && (!start || *start <= app.first_read),
             "invalid application read witness");
    evidence(!end || *end == app.first_reply,
             "application read witness does not match timing endpoint");
  }
  const bool needs_finished_receipt = expected_event == Endpoint::cf_transport_receive;
  evidence(hooks_on || !needs_finished_receipt, "transport receipt endpoint requires transport hooks");
  const auto &record_end = measured.at("cf_record_end");
  uint64_t receipt_offset = 0;
  if (needs_finished_receipt && interval) {
    receipt_offset = number<uint64_t>(record_end);
    evidence(receipt_offset != 0, "invalid client Finished record offset");
  } else {
    evidence(record_end.empty() && (!needs_finished_receipt || !end),
             "unexpected client Finished receipt evidence");
  }
  if (hooks_on) {
    // Only S0 requires positive sends and receives within the whole interval.
    const auto receipt_time = check_transport(transport_path, receipt_offset,
                                              task == '0' ? interval : std::nullopt);
    if (interval && needs_finished_receipt)
      evidence(receipt_time && receipt_time == interval->end, "client Finished record does not match transport return");
  }

  result.wall = interval;
  result.event = expected_event;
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

inline ApplicationWitness prove_local_task(const Case &c, const RoleEvidence &role, bool server) {
  const auto &r = role.row;
  const auto local = number<uint16_t>(r.at("local_port")), remote = number<uint16_t>(r.at("remote_port"));
  evidence(local && remote, "unmatched TCP connection");
  evidence((server ? local : remote) == benchmark_server_port, "incorrect fixed server TCP port");
  verify_tls_session(r, !server || c.auth == "mtls");
  if (server && task_shape(task_id(c.task)).greeting)
    evidence(r.at("server_first") == "1", "server-first greeting path not confirmed");
  else
    evidence(r.at("server_first").empty(), "unexpected server-first greeting");
  const bool witness = !server && c.role == "client" &&
                       endpoint(task_id(c.task), false) == Endpoint::reply_first_read;
  return check_application(role.base + ".app.csv", c.task, server, witness);
}

inline std::array<ApplicationWitness, 2> prove_task(const Case &c, const RoleEvidence &client,
                                                     const RoleEvidence &server) {
  const auto &cr = client.row, &sr = server.row;
  evidence(cr.at("remote_port") == sr.at("local_port") && cr.at("local_port") == sr.at("remote_port"),
           "unmatched TCP connection");
  return {prove_local_task(c, client, false), prove_local_task(c, server, true)};
}

inline void verify_metric_source(const RoleEvidence &role, const fs::path &exe,
                                 const std::vector<fs::path> &libs) {
  const char *setting = std::getenv("TURTLE_TCP_NODELAY");
  const char *tcp = setting && std::string_view(setting) == "off" ? "0" : "1";
  evidence(role.row.at("tcp_nodelay") == tcp, "socket TCP_NODELAY mismatch");
  evidence(process_maps(role.base + ".maps", exe, libs) == MapsState::matched,
           "linked library not verified in role maps");
}

inline void verify_unmeasured_peer(const Record &peer, const std::string &base) {
  const std::string issue = "unexpected instrumentation on unmeasured role";
  for (const auto *key : {"wall_status", "transport_status"})
    evidence(peer.at(key) == "not_collected", issue);
  for (const auto *key : {"wall_ns", "start_ns", "end_ns", "end_event", "cf_record_end"})
    evidence(peer.at(key).empty(), issue);
  evidence(!fs::exists(base + ".transport.csv"), issue);
}

// Reconcile the control claim and the owned PID before attributing a native
// failure. Missing or contradictory receipts are not failed TLS exchanges.
inline std::optional<AttemptState> native_failure(std::string_view status, std::string_view reason) {
  if (status == "unsupported")
    return AttemptState::unsupported;
  if (status == "unavailable")
    return AttemptState::insufficient_evidence;
  // Direct TCP syscalls have attributable timeout status. A bridge error can
  // leave errno stale and cannot be identified as transport loss from errno.
  if (status == "timeout" && (reason == "tcp_connect" || reason == "tcp_accept"))
    return AttemptState::timeout;
  if (status == "failed" || status == "timeout" || status == "aborted")
    return AttemptState::failed;
  return std::nullopt;
}

inline fs::path role_base(const fs::path &dir, const std::string &id, size_t side) {
  return dir / (id + (side == 0 ? ".client" : ".server"));
}

inline NativeErrorEvidence verify_native_error(const fs::path &dir, const std::string &id,
                                                size_t side, pid_t expected_pid, bool armed) {
  try {
    auto path = role_base(dir, id, side);
    path += ".csv";
    const auto row = read_role(path);
    const auto &status = row.at("status"), &reason = row.at("reason");
    evidence(number<pid_t>(row.at("pid")) == expected_pid, "role PID changed");
    const auto known = native_failure(status, reason);
    evidence(known.has_value(), "role result contradicts control reply");
    if (known == AttemptState::timeout) {
      evidence(!armed && reason == (side == 0 ? "tcp_connect" : "tcp_accept"),
               "direct TCP timeout contradicts role or phase");
      constexpr const char *downstream[] = {
        "tcp_nodelay", "local_port", "remote_port", "wall_ns", "start_ns", "end_ns",
        "tls13", "resumed", "early_data", "peer_cert_present", "peer_verified",
        "server_first", "peer_signature_scheme", "cf_record_end"
      };
      const auto blank = [&](auto field) { return row.at(field).empty(); };
      const auto &wall = row.at("wall_status"), &transport = row.at("transport_status");
      evidence(std::all_of(std::begin(downstream), std::end(downstream), blank) &&
               std::all_of(std::begin(profile_wire_fields), std::end(profile_wire_fields), blank) &&
               ((wall == "unavailable" &&
                 (transport == "incomplete" || (!transport_hooks_enabled() && transport == "not_collected"))) ||
                (wall == "not_collected" && transport == "not_collected")),
               "direct TCP timeout contains post-connect evidence");
    }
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
    publication_failed[side] = publication_error_reply(claim);
    result.terminal_evidence_fault |= publication_failed[side];
    if (claim == ControlReply::absent) {
      diagnostics[side] = "not_reported:";
      continue;
    }
    if (claim == ControlReply::task_evidence_error) {
      diagnostics[side] = "unverified:evidence publication failed";
      continue;
    }

    if (native_error_reply(claim)) {
      // Released attempts already verified the claim while receiving ERROR.
      // A preparation failure has no peer grace to shorten; verify it here.
      const auto native = exchange.native[side] ? *exchange.native[side]
          : verify_native_error(dir, id, side, expected_pid[side], exchange.armed[side]);
      failures[side] = native.failure;
      diagnostics[side] = native.diagnostic;
      result.terminal_evidence_fault |= !native.failure;
      if (publication_failed[side])
        diagnostics[side] += "; role evidence publication failed";
      continue;
    }

    try {
      auto &record = records[side].emplace(role_base(dir, id, side).string());
      const auto &status = record.row.at("status"), &reason = record.row.at("reason");
      evidence(number<pid_t>(record.row.at("pid")) == expected_pid[side], "role PID changed");
      evidence((claim == ControlReply::done || claim == ControlReply::metrics_error) &&
               status == "passed" && reason.empty(), "role result contradicts control reply");
      diagnostics[side] = publication_failed[side] ? "unverified:evidence publication failed"
                                                    : status + ":" + reason;
    } catch (const std::exception &e) {
      result.terminal_evidence_fault = true;
      records[side].reset();
      diagnostics[side] = "unverified:" + std::string(e.what());
    }
  }

  const auto native = std::find_if(failures.begin(), failures.end(), [](const auto &failure) { return failure.has_value(); });
  if (native != failures.end()) {
    // Preserve the public priority of explicit bridge limitations.
    for (auto state : {AttemptState::unsupported, AttemptState::insufficient_evidence,
                       AttemptState::failed, AttemptState::timeout})
      if (std::find(failures.begin(), failures.end(), state) != failures.end()) {
        result.state = state;
        break;
      }
    result.task = TaskProof::rejected;
  }
  const bool premature_done = !exchange.released && exchange.received(ControlReply::done);
  result.terminal_evidence_fault |= premature_done;
  const auto *client_record = records[0] ? &records[0]->row : nullptr;
  const auto *server_record = records[1] ? &records[1]->row : nullptr;
  const bool measure_server = c.role == "server";
  const bool mtls = c.auth == "mtls";
  const bool hooks_on = transport_hooks_enabled();
  const auto profile_error = [&] {
    return check_profile(profile, client_record, server_record, measure_server, mtls,
                         result.profile, hooks_on);
  };

  // DONE declares that this role published its own complete evidence. In a
  // partial exchange, check that claim without asking for the missing peer.
  if (exchange.released && (!client_record || !server_record)) {
    for (size_t side = 0; side < records.size(); ++side) {
      if (exchange.terminal[side] != ControlReply::done || !records[side])
        continue;
      try {
        const auto &role = *records[side];
        const bool server = side == 1;
        const auto app = prove_local_task(c, role, server);
        const auto *error = profile_error();
        evidence(!*error, error);
        verify_metric_source(role, build / (server ? "bin/server" : "bin/client"), libs);
        evidence(app.valid, "invalid application read witness");
        if (server == measure_server) {
          Result local;
          assess_measurement(c, role.row, role.base + ".transport.csv", app, local);
          evidence(local.wall.has_value(), local.reason);
        } else {
          verify_unmeasured_peer(role.row, role.base);
        }
      } catch (const std::exception &e) {
        diagnostics[side] = "unverified:" + std::string(e.what());
        result.terminal_evidence_fault = true;
      }
    }
  }

  if (std::any_of(exchange.terminal.begin(), exchange.terminal.end(), native_error_reply)) {
    result.reason = "client:" + diagnostics[0] + "; server:" + diagnostics[1];
    if (premature_done)
      result.reason += "; roles reported success before the task was released";
    return result;
  }

  if (publication_failed[0] || publication_failed[1])
    result.reason = std::string("role evidence publication failed: ") +
        (publication_failed[0] && publication_failed[1] ? "client and server" :
         publication_failed[0] ? "client" : "server");
  if (premature_done) {
    result.task = TaskProof::rejected;
    if (!result.reason.empty()) result.reason += "; ";
    result.reason += "roles reported success before the task was released";
    return result;
  }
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
    const auto app = prove_task(c, client, server);
    result.task = TaskProof::verified;
    const auto *error = profile_error();
    if (*error) {
      if (!result.reason.empty()) result.reason += "; ";
      result.reason += error;
    }
    // Profile agreement and successful publication are mandatory for metric adoption.
    if (!result.reason.empty())
      return result;

    verify_metric_source(client, build / "bin/client", libs);
    verify_metric_source(server, build / "bin/server", libs);
    evidence(app[0].valid && app[1].valid, "invalid application read witness");
    const auto &peer = c.role == "server" ? client : server;
    verify_unmeasured_peer(peer.row, peer.base);
    const auto &measured = c.role == "server" ? server : client;
    assess_measurement(c, measured.row, measured.base + ".transport.csv",
                       app[c.role == "server"], result);
  } catch (const std::exception &e) {
    if (!result.reason.empty())
      result.reason += "; ";
    result.reason += e.what();
  }
  return result;
}

} // namespace turtle::submission
