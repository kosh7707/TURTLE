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

inline const Fields result_columns{
  "auth","scenario","measured_role","purpose","attempt","connection_id","state","task_success",
  "wall_ns","wall_status","cycles","pmu_status","pmu_reason","reason","start_ns","end_ns",
  "end_event","client_pid","server_pid","case_dir","client_stderr","server_stderr","network_state"
};

inline Fields result_values(const Result &r) {
  return {name(r.state), name(r.task), r.wall ? std::to_string(r.wall->elapsed()) : "",
          r.wall ? "available" : "unavailable",
          r.pmu.cycles ? std::to_string(*r.pmu.cycles) : "",
          measure::name(r.pmu.status), r.pmu.reason, r.reason,
          r.wall ? std::to_string(r.wall->start) : "", r.wall ? std::to_string(r.wall->end) : "",
          r.event ? name(*r.event) : ""};
}

struct Summary {
  unsigned attempted = 0, successes = 0, verified = 0, wall = 0, cycles = 0, timed_out = 0;
  AttemptState state = AttemptState::passed;
  std::string reason;

  void issue(AttemptState next, const std::string &why) {
    // The dispositions are declared in order of severity.
    if (next > state) {
      state = next;
      reason = why;
    }
  }
};

struct AttemptRow {
  Purpose purpose;
  unsigned index;
  std::string id;
  pid_t client, server;
  Result result;
};

// Publish measurements only after the case's link window is resolved. One
// row at a time crosses the disk spool, even for very large sample counts.
class CaseRows {
  using Path = std::filesystem::path;
  Path relative_, file_;
  Case case_;
  std::ofstream spool_;

  inline static const Fields pending_columns{"purpose","attempt","connection_id","client_pid",
      "server_pid","state","task_success","reason","start_ns","end_ns","end_event",
      "pmu_status","cycles","pmu_reason"};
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
    using measure::CycleStatus;
    const auto &stage = raw.at("purpose");
    if (stage != "sample" && stage != "warmup")
      throw std::runtime_error("invalid pending attempt purpose");
    AttemptRow row{stage == "sample" ? Purpose::sample : Purpose::warmup,
                   number<unsigned>(raw.at("attempt")), raw.at("connection_id"),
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
    r.pmu.status = decode(raw.at("pmu_status"), {CycleStatus::available, CycleStatus::unsupported,
                                               CycleStatus::unavailable, CycleStatus::missing});
    const auto &cycles = raw.at("cycles");
    if (!cycles.empty())
      r.pmu.cycles = number<uint64_t>(cycles);
    r.pmu.reason = raw.at("pmu_reason");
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
    return values;
  }

public:
  CaseRows(const Path &dir, Path relative, Case benchmark)
      : relative_(std::move(relative)), file_(dir / "attempts.pending.csv"),
        case_(std::move(benchmark)), spool_(file_) {
    write_row(spool_, pending_columns);
  }

  void append(const AttemptRow &attempt) {
    const auto &r = attempt.result;
    write_row(spool_, {purpose_name(attempt.purpose), std::to_string(attempt.index), attempt.id,
                       std::to_string(attempt.client), std::to_string(attempt.server), name(r.state),
                       name(r.task), r.reason, r.wall ? std::to_string(r.wall->start) : "",
                       r.wall ? std::to_string(r.wall->end) : "", r.event ? name(*r.event) : "",
                       measure::name(r.pmu.status), r.pmu.cycles ? std::to_string(*r.pmu.cycles) : "",
                       r.pmu.reason});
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
          r.pmu = {measure::CycleStatus::unavailable, std::nullopt, network_unavailable};
        }
        summary.verified += r.state == AttemptState::passed;
        summary.wall += r.wall.has_value();
        summary.cycles += r.pmu.cycles.has_value();
      }
      if (sample || r.task != TaskProof::verified)
        summary.issue(r.state, r.reason);
      write_row(results, fields(row, sample ? (network_ok ? "verified" : "unverified") : "not_sample"));
    }
    results.flush();
    if (!results)
      throw std::runtime_error("could not publish per-connection results");
    std::filesystem::remove(file_);
  }
};

} // namespace turtle::submission
