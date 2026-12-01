#pragma once

#include "controller/result.hpp"
#include "evidence/csv.hpp"
#include "network/network.hpp"

#include <filesystem>
#include <initializer_list>
#include <ostream>
#include <sys/types.h>
#include <utility>

namespace turtle::submission {

inline Fields append_fields(Fields fields, Fields suffix) {
  for (auto &field : suffix)
    fields.push_back(std::move(field));
  return fields;
}

inline const Fields requested_profile_columns{
    "requested_group", "requested_signature_scheme", "requested_suite"};
inline const Fields profile_observation_columns{
    "profile_status", "client_key_shares", "negotiated_group", "negotiated_suite",
    "hrr", "selected_psk", "offered_psk", "server_signature_scheme", "client_signature_scheme"};

inline std::string code_point(std::uint16_t id) { return id ? std::to_string(id) : ""; }

inline Fields requested_profile_values(const Profile &p) {
  return {code_point(p.group), code_point(p.signature), code_point(p.suite)};
}

inline Fields profile_observation_values(const ProfileObservation &p) {
  const auto flag = [](std::optional<bool> value) {
    return value.has_value() ? (*value ? "1" : "0") : "";
  };
  return {name(p.status), p.client_key_shares, code_point(p.group), code_point(p.suite),
          flag(p.hrr), flag(p.selected_psk), flag(p.offered_psk),
          code_point(p.server_signature), code_point(p.client_signature)};
}

inline const Fields result_columns = append_fields(append_fields({
  "auth","scenario","measured_role","purpose","attempt","connection_id","state","task_success",
  "wall_ns","wall_status","reason","start_ns","end_ns",
  "end_event","client_pid","server_pid","case_dir","client_stderr","server_stderr","network_state"
}, requested_profile_columns), profile_observation_columns);

inline const Fields case_columns = append_fields({
  "auth","scenario","measured_role","state","requested_samples","attempted_samples",
  "task_successes","verified_samples","wall_samples","reason","case_dir","timeout_ms",
  "timed_out_samples","missing_samples","requested_warmups","attempted_warmups",
  "timed_out_warmups","max_consecutive_timeouts"
}, requested_profile_columns);

inline Fields result_values(const Result &r) {
  return {name(r.state), name(r.task), r.wall ? std::to_string(r.wall->elapsed()) : "",
          r.wall ? "available" : "unavailable", r.reason,
          r.wall ? std::to_string(r.wall->start) : "", r.wall ? std::to_string(r.wall->end) : "",
          r.event ? name(*r.event) : ""};
}

struct Summary {
  uint64_t attempted = 0, successes = 0, accepted = 0, timed_out = 0;
  uint64_t attempted_warmups = 0, timed_out_warmups = 0;
};

inline void write_case(std::ostream &out, const Case &c, const std::filesystem::path &path,
                       AttemptState state, const std::string &reason, const Profile &profile,
                       const Summary &summary, unsigned samples, unsigned warmups,
                       std::int64_t timeout_ms, unsigned max_timeouts) {
  const auto accepted = std::to_string(summary.accepted);
  write_row(out, append_fields({c.auth, c.scenario, c.role, name(state), std::to_string(samples),
      std::to_string(summary.attempted), std::to_string(summary.successes), accepted, accepted,
      reason, path.string(), std::to_string(timeout_ms), std::to_string(summary.timed_out),
      std::to_string(samples - summary.accepted), std::to_string(warmups),
      std::to_string(summary.attempted_warmups), std::to_string(summary.timed_out_warmups),
      std::to_string(max_timeouts)}, requested_profile_values(profile)));
  out.flush();
  if (!out)
    throw std::runtime_error("could not flush case summary");
}

struct AttemptRow {
  Purpose purpose;
  uint64_t index;
  std::string id;
  pid_t client, server;
  Result result;
};

// Publish measurements only after this role pair's link window is resolved. One
// row at a time crosses the disk spool, even for very large sample counts.
class CaseRows {
  using Path = std::filesystem::path;
  Path relative_, file_;
  Case case_;
  Profile profile_;
  std::ofstream spool_;

  inline static const Fields pending_columns = append_fields({"purpose","attempt","connection_id","client_pid",
      "server_pid","state","task_success","reason","start_ns","end_ns","end_event"},
      profile_observation_columns);
  static constexpr const char *network_unavailable = "sample window network evidence unavailable";

  static const char *purpose_name(Purpose purpose) noexcept {
    return purpose == Purpose::warmup ? "warmup" : "sample";
  }

  template <typename T>
  static T decode(std::string_view text, std::initializer_list<T> candidates) {
    for (const auto value : candidates)
      if (name(value) == text)
        return value;
    throw std::runtime_error("invalid pending attempt disposition");
  }

  AttemptRow read_attempt(const Record &raw) const {
    using enum AttemptState;
    const auto &stage = raw.at("purpose");
    if (stage != "sample" && stage != "warmup")
      throw std::runtime_error("invalid pending attempt purpose");
    AttemptRow row{stage == "sample" ? Purpose::sample : Purpose::warmup,
                   number<uint64_t>(raw.at("attempt")), raw.at("connection_id"),
                   number<pid_t>(raw.at("client_pid")), number<pid_t>(raw.at("server_pid")), {}};
    auto &r = row.result;
    r.state = decode(raw.at("state"), {passed, insufficient_evidence, unsupported, timeout, failed});
    r.task = decode(raw.at("task_success"), {TaskProof::unproved, TaskProof::rejected, TaskProof::verified});
    r.reason = raw.at("reason");
    const auto &start = raw.at("start_ns"), &end = raw.at("end_ns");
    if (!start.empty() || !end.empty()) {
      r.wall = WallInterval{number<uint64_t>(start), number<uint64_t>(end)};
      if (r.wall->start == 0 || r.wall->end < r.wall->start)
        throw std::runtime_error("invalid pending attempt wall interval");
    }
    const auto &event = raw.at("end_event");
    if (!event.empty()) {
      const auto expected = endpoint(scenario_id(case_.scenario), case_.role == "server");
      r.event = decode(event, {expected});
    }
    using enum ProfileStatus;
    r.profile = {
      decode(raw.at("profile_status"), {not_checked, matched, mismatch, unobserved}),
      raw.at("client_key_shares"),
      profile_id(raw.at("negotiated_group")).value_or(0),
      profile_id(raw.at("negotiated_suite")).value_or(0),
      profile_id(raw.at("server_signature_scheme")).value_or(0),
      profile_id(raw.at("client_signature_scheme")).value_or(0),
      profile_flag(raw.at("hrr")), profile_flag(raw.at("selected_psk")), profile_flag(raw.at("offered_psk"))
    };
    return row;
  }

  Fields fields(const AttemptRow &row, const char *network_state) const {
    Fields values{case_.auth, case_.scenario, case_.role, purpose_name(row.purpose),
                  std::to_string(row.index), row.id};
    for (auto &field : result_values(row.result))
      values.push_back(std::move(field));
    values.push_back(std::to_string(row.client));
    values.push_back(std::to_string(row.server));
    values.push_back(relative_.string());
    values.push_back((relative_ / "client.stderr").string());
    values.push_back((relative_ / "server.stderr").string());
    values.emplace_back(network_state);
    return append_fields(append_fields(std::move(values), requested_profile_values(profile_)),
                         profile_observation_values(row.result.profile));
  }

public:
  CaseRows(const Path &dir, Path relative, Case benchmark, Profile profile)
      : relative_(std::move(relative)), file_(dir / "attempts.pending.csv"),
        case_(std::move(benchmark)), profile_(profile), spool_(file_) {
    write_row(spool_, pending_columns);
  }

  void append(const AttemptRow &attempt) {
    const auto &r = attempt.result;
    write_row(spool_, append_fields({purpose_name(attempt.purpose), std::to_string(attempt.index), attempt.id,
                       std::to_string(attempt.client), std::to_string(attempt.server), name(r.state),
                       name(r.task), r.reason, r.wall ? std::to_string(r.wall->start) : "",
                       r.wall ? std::to_string(r.wall->end) : "", r.event ? name(*r.event) : ""},
                       profile_observation_values(r.profile)));
    spool_.flush();
    if (!spool_)
      throw std::runtime_error("could not flush attempt spool");
  }

  void publish(std::ostream &results, Summary &summary, WindowVerdict network) {
    spool_.close();
    if (!spool_)
      throw std::runtime_error("could not finish attempt spool");
    const bool network_ok = network == WindowVerdict::verified;
    CsvInput input(file_);
    Record raw;
    while (input.next(raw)) {
      auto row = read_attempt(raw);
      const bool sample = row.purpose == Purpose::sample;
      auto &r = row.result;
      if (sample) {
        ++summary.attempted;
        summary.timed_out += r.state == AttemptState::timeout;
        summary.successes += r.task == TaskProof::verified;
        if (!network_ok) {
          if (r.state == AttemptState::passed) {
            r.state = AttemptState::insufficient_evidence;
            r.reason = network_unavailable;
          }
          r.wall.reset();
        }
        if (r.state == AttemptState::passed && (!r.wall || !r.event ||
            r.task != TaskProof::verified || r.profile.status != ProfileStatus::matched))
          throw std::runtime_error("incomplete passed attempt in spool");
        summary.accepted += r.state == AttemptState::passed;
      } else {
        ++summary.attempted_warmups;
        summary.timed_out_warmups += r.state == AttemptState::timeout;
      }
      write_row(results, fields(row, sample ? (network_ok ? "verified" : "unverified") : "not_sample"));
    }
    results.flush();
    if (!results)
      throw std::runtime_error("could not publish per-connection results");
    std::filesystem::remove(file_);
  }
};

} // namespace turtle::submission
