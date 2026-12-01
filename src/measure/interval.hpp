#pragma once

#include "benchmark/scenario.hpp"
#include "measure/perf.hpp"

#include <cstdint>
#include <ctime>
#include <optional>

namespace turtle::submission {

inline uint64_t monotonic_ns() noexcept {
  timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return 0;
  return static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000 + ts.tv_nsec;
}

class Interval {
  measure::ThreadCycles counters_;
  measure::CycleSnapshot start_pmu_{}, end_pmu_{};
  uint64_t start_ = 0, end_ = 0;
  Endpoint event_;
  bool measured_;

public:
  struct Evidence {
    measure::CycleSnapshot start_pmu, end_pmu;
    uint64_t start, end;
    Endpoint event;
    bool measured;
    measure::CycleDiagnostic counter;

    struct CounterDelta {
      uint64_t enabled_ns, running_ns;
      // A scheduled interval can have a known running duration but no cycles.
      std::optional<uint64_t> cycles;
    };

    struct CounterEvidence {
      measure::CycleDiagnostic diagnostic;
      std::optional<CounterDelta> delta;
    };

    std::optional<uint64_t> wall() const noexcept {
      if (start && end && end >= start)
        return end - start;
      return std::nullopt;
    }

    CounterEvidence assess_counter() const noexcept {
      using measure::CycleStatus;
      using namespace measure::cycle_diagnostic;
      if (!measured)
        return {{CycleStatus::not_collected, ""}, {}};
      if (!wall())
        return {boundary_unobserved, {}};
      if (counter.status != CycleStatus::available)
        return {counter, {}};
      // The kernel samples somewhere inside each read, not at the wall stamps.
      if (!start_pmu.read_begin_ns || start_pmu.read_end_ns > start ||
          end > end_pmu.read_begin_ns)
        return {counter_reads_do_not_bracket_wall, {}};
      if (start_pmu.tid <= 0 || end_pmu.tid != start_pmu.tid ||
          end_pmu.enabled_ns <= start_pmu.enabled_ns ||
          end_pmu.running_ns < start_pmu.running_ns || end_pmu.cycles < start_pmu.cycles)
        return {counter_delta_unobserved, {}};

      const auto enabled = end_pmu.enabled_ns - start_pmu.enabled_ns;
      const auto running = end_pmu.running_ns - start_pmu.running_ns;
      if (running > enabled)
        return {counter_delta_unobserved, {}};
      if (running < enabled)
        return {counter_not_continuously_scheduled, CounterDelta{enabled, running, {}}};
      return {{CycleStatus::available, ""},
              CounterDelta{enabled, running, end_pmu.cycles - start_pmu.cycles}};
    }
  };

  Interval(bool measured, Endpoint event) noexcept
      : counters_(measured), event_(event), measured_(measured) {}

  void start() noexcept {
    if (!measured_)
      return;
    start_pmu_ = counters_.snapshot();
    start_ = monotonic_ns();
  }

  void stop() noexcept {
    if (!measured_)
      return;
    end_ = monotonic_ns();
    end_pmu_ = counters_.snapshot();
  }

  // S2 takes this read at the transport boundary, from the same counter.
  measure::CycleSnapshot sample_counter() noexcept { return counters_.snapshot(); }

  bool finish_at(uint64_t at, measure::CycleSnapshot counter) noexcept {
    if (!start_ || at < start_)
      return false;
    end_ = at;
    end_pmu_ = counter;
    return true;
  }

  Evidence evidence() const noexcept {
    return {start_pmu_, end_pmu_, start_, end_, event_, measured_,
            {counters_.status(), counters_.reason()}};
  }
};
} // namespace turtle::submission
