#pragma once

#include "controller/assessment.hpp"
#include "controller/case_results.hpp"
#include "controller/exchange.hpp"

#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace turtle::submission {

inline std::string connection_id() {
  std::ifstream in("/proc/sys/kernel/random/uuid");
  std::string id;
  evidence(bool(in >> id) && id.size() == 36 && id.find_first_not_of("0123456789abcdef-") == id.npos,
           "could not allocate connection ID");
  return id;
}

struct CaseOptions {
  fs::path build, root, credentials;
  std::vector<fs::path> libs;
  Profile profile;
  unsigned warmups, repetitions, max_consecutive_timeouts;
  std::chrono::milliseconds timeout;
  double rtt, loss;
};

class CaseRunner {
  struct Attempt {
    AttemptState disposition = AttemptState::passed;
    std::string reason;
    bool pair_reusable = true, retryable = false, setup_retry = false;

    bool passed() const noexcept { return disposition == AttemptState::passed; }
  };

  struct CohortOutcome {
    Attempt last;
    WindowVerdict network = WindowVerdict::unverified;
    std::string window_fault, runtime_fault;

    AttemptState state() const noexcept {
      if (!runtime_fault.empty()) return AttemptState::failed;
      if (!window_fault.empty()) return AttemptState::insufficient_evidence;
      return last.disposition;
    }

    std::string reason() const {
      std::string text = last.reason;
      for (const auto *fault : {&window_fault, &runtime_fault}) {
        if (fault->empty() || *fault == last.reason) continue;
        if (!text.empty()) text += "; ";
        text += *fault;
      }
      return text;
    }
  };

  const CaseOptions options_;
  std::ostream &cases_, &results_;

  Fields args(bool server, const Case &c, const fs::path &dir) const {
    const std::string role = server ? "server" : "client";
    const auto &p = options_.profile;
    return {(options_.build / "bin" / role).string(), Network::server_ip,
            std::to_string(benchmark_server_port), dir.string(),
            role == c.role ? "measured" : "peer", c.task, c.auth, options_.credentials.string(),
            std::to_string(p.group), std::to_string(p.signature), std::to_string(p.suite)};
  }

  Attempt attempt(const Case &c, const fs::path &dir, CaseRows &rows, RoleProcess &client,
                  RoleProcess &server, Purpose purpose, uint64_t index) const {
    check_stop();
    const auto id = connection_id();
    const std::array pids{client.pid(), server.pid()};
    Exchange exchange;
    Result row;
    const auto deadline = Clock::now() + options_.timeout;
    try {
      // The same deadline covers preparation, TLS, task and role evidence.
      exchange.run(client, server, id, deadline, [&](size_t side) {
        return verify_native_error(dir, id, side, pids[side], exchange.report().armed[side]);
      });
    } catch (const RoleDeadlineExpired &) {
      row.state = AttemptState::timeout;
      row.task = TaskProof::rejected;
      row.reason = exchange.report().released ? "attempt_deadline_exceeded:completion"
                                              : "attempt_deadline_exceeded:preparation";
    } catch (const std::exception &e) {
      row.state = AttemptState::failed;
      row.reason = e.what();
    }

    const auto &report = exchange.report();
    const bool reusable = report.synchronized();
    if (!reusable) {
      client.terminate();
      server.terminate();
    }
    const bool attempt_expired = row.state == AttemptState::timeout;
    const bool control_fault = row.state == AttemptState::failed;
    std::optional<AttemptState> native_disposition;
    if (row.reason.empty() || std::any_of(report.terminal.begin(), report.terminal.end(), terminal_reply)) {
      auto checked = assess(c, dir, id, options_.build, options_.libs,
                            pids[0], pids[1], report, options_.profile);
      if (!row.reason.empty() && (attempt_expired || checked.task == TaskProof::unproved)) {
        // A missing peer is normal at a deadline. Preserve only the faults
        // actually observed on received terminal claims.
        if (checked.task != TaskProof::unproved) {
          native_disposition = checked.state;
          row.reason += "; " + checked.reason;
        } else if (checked.terminal_evidence_fault) {
          row.reason += "; unverified_role:" + checked.reason;
        }
        row.terminal_evidence_fault = checked.terminal_evidence_fault;
        row.profile = std::move(checked.profile);
      } else {
        if (!row.reason.empty())
          checked.reason += "; peer_cleanup:" + row.reason;
        row = std::move(checked);
      }
    }

    // The row records the actual attempt cutoff; the case can still stop on
    // independently proved native or evidence failures.
    const auto disposition = row.terminal_evidence_fault ? AttemptState::insufficient_evidence
                                                         : native_disposition.value_or(row.state);
    const bool setup_retry = report.setup_retry && reusable &&
                             disposition == AttemptState::insufficient_evidence && !control_fault;
    Attempt outcome{disposition, row.reason, reusable,
                    disposition == AttemptState::timeout && !control_fault, setup_retry};
    rows.append({purpose, index, id, pids[0], pids[1], std::move(row)});
    return outcome;
  }

  std::string collect_samples(Network &link, const Case &c, const fs::path &dir,
                              CaseRows &rows, RoleProcess &client, RoleProcess &server,
                              const Summary &summary, CohortOutcome &outcome) const {
    constexpr const char *unavailable = "sample window network evidence unavailable";
    try {
      if (link.begin_samples() != WindowStart::opened)
        return unavailable;
    } catch (const std::exception &e) {
      return interrupted ? "" : e.what();
    }

    auto &last = outcome.last;
    try {
      const uint64_t target = options_.repetitions - summary.accepted;
      uint64_t accepted_here = 0, attempted_here = 0;
      unsigned consecutive_setup_retries = 0;
      while (accepted_here < target) {
        ++attempted_here;
        last = attempt(c, dir, rows, client, server, Purpose::sample, summary.attempted + attempted_here);
        if (last.passed()) {
          ++accepted_here;
          consecutive_setup_retries = 0;
          continue;
        }
        if (last.setup_retry && ++consecutive_setup_retries < 100)
          continue;
        break;
      }
    } catch (const std::exception &e) {
      outcome.runtime_fault = std::string("attempt execution: ") + e.what();
      client.terminate();
      server.terminate();
      last.pair_reusable = false;
    }

    // Cancellation withholds this window's measurements, but is not a
    // claim that the link or readback failed.
    if (interrupted)
      return {};
    try {
      outcome.network = link.finish_samples();
    } catch (const std::exception &e) {
      return interrupted ? "" : e.what();
    }
    return outcome.network == WindowVerdict::unverified && !interrupted ? unavailable : "";
  }

  CohortOutcome run_pair(const Case &c, const fs::path &path, Summary &summary) const {
    const auto dir = options_.root / path;
    fs::create_directories(dir);
    CaseRows rows(dir, path, c, options_.profile);
    CohortOutcome outcome;
    const auto network_issue = [&](const char *stage, std::string detail) {
      outcome.window_fault = std::string("network ") + stage + ": " + std::move(detail) +
          "; see " + (path / "network.csv").string() + " and " + (path / "network.log").string();
    };
    auto &last = outcome.last;
    try {
      Network link(dir, options_.rtt, options_.loss, &interrupted);
      if (!link.probes_observed()) {
        network_issue("preflight", "RTT probe evidence unavailable");
      } else {
        RoleProcess server(link, true, args(true, c, dir), dir / "server.stderr");
        server.expect(ControlReply::ready, startup_deadline());
        RoleProcess client(link, false, args(false, c, dir), dir / "client.stderr");
        client.expect(ControlReply::ready, startup_deadline());

        unsigned completed_warmups = 0, consecutive_warmup_retries = 0;
        uint64_t attempted_warmups_here = 0;
        while (completed_warmups < options_.warmups) {
          ++attempted_warmups_here;
          last = attempt(c, dir, rows, client, server, Purpose::warmup,
                         summary.attempted_warmups + attempted_warmups_here);
          if (last.passed()) {
            ++completed_warmups;
            consecutive_warmup_retries = 0;
            continue;
          }
          if (last.setup_retry && ++consecutive_warmup_retries < 100)
            continue;
          break;
        }
        check_stop();
        if (last.passed()) {
          auto window_error = collect_samples(link, c, dir, rows, client, server, summary, outcome);
          if (!window_error.empty())
            network_issue("window", std::move(window_error));
        }
        check_stop();
        if (last.pair_reusable) {
          try {
            client.finish();
            server.finish();
          } catch (const std::exception &e) {
            outcome.runtime_fault = std::string("shutdown: ") + e.what();
          }
        }
      }
    } catch (const std::exception &e) {
      if (outcome.runtime_fault.empty())
        outcome.runtime_fault = e.what();
    }
    rows.publish(results_, summary, outcome.network);
    return outcome;
  }

public:
  CaseRunner(CaseOptions options, std::ostream &cases, std::ostream &results)
      : options_(std::move(options)), cases_(cases), results_(results) {}

  bool operator()(const Case &c) const {
    const auto path = fs::path("runs") / c.name();
    Summary summary;
    CohortOutcome outcome;
    unsigned consecutive_timeouts = 0;
    bool reached_cap = false;
    for (uint64_t pair = 1; !interrupted && summary.accepted < options_.repetitions; ++pair) {
      const auto before = summary.accepted;
      outcome = run_pair(c, pair == 1 ? path : path / ("pair-" + std::to_string(pair)), summary);
      if (interrupted || outcome.state() != AttemptState::timeout || !outcome.last.retryable)
        break;
      if (summary.accepted > before)
        consecutive_timeouts = 0;
      if (++consecutive_timeouts >= options_.max_consecutive_timeouts) {
        reached_cap = true;
        break;
      }
    }
    if (interrupted && outcome.runtime_fault.empty())
      outcome.runtime_fault = "run interrupted";
    const auto state = outcome.state();
    auto reason = outcome.reason();
    if (reached_cap)
      reason += "; consecutive_timeout_limit_reached";
    evidence(summary.accepted <= options_.repetitions, "sample quota exceeded");
    evidence(state != AttemptState::passed || summary.accepted == options_.repetitions,
             "successful case did not reach sample quota");
    write_case(cases_, c, path, state, reason, options_.profile, summary, options_.repetitions,
               options_.warmups, options_.timeout.count(), options_.max_consecutive_timeouts);
    std::cout << c.name() << ": " << name(state);
    if (!reason.empty()) std::cout << " (" << reason << ')';
    std::cout << std::endl;
    check_stop();
    return state == AttemptState::passed;
  }
};

} // namespace turtle::submission
