#pragma once

#include <cstdint>
#include <string_view>

namespace turtle::measure {
enum class CycleStatus { not_collected, unsupported, available, missing, unavailable };
constexpr const char *name(CycleStatus status) noexcept {
  switch (status) {
  case CycleStatus::not_collected: return "not_collected";
  case CycleStatus::unsupported: return "unsupported";
  case CycleStatus::available: return "available";
  case CycleStatus::missing: return "missing";
  case CycleStatus::unavailable: return "unavailable";
  }
  return "missing";
}

struct CycleDiagnostic {
  CycleStatus status;
  const char *reason;
};

// A single reason/status contract for the collector, role writer and assessor.
namespace cycle_diagnostic {
inline constexpr CycleDiagnostic
    pmu_not_built{CycleStatus::unsupported, "pmu_not_built"},
    counter_thread_unknown{CycleStatus::unsupported, "counter_thread_unknown"},
    cycles_open_denied{CycleStatus::unsupported, "cycles_open_denied"},
    cycles_open_failed{CycleStatus::unsupported, "cycles_open_failed"},
    counter_thread_mismatch{CycleStatus::missing, "counter_thread_mismatch"},
    counter_read_clock_failed{CycleStatus::missing, "counter_read_clock_failed"},
    cycles_read_failed{CycleStatus::missing, "cycles_read_failed"},
    boundary_unobserved{CycleStatus::unavailable, "boundary_unobserved"},
    counter_reads_do_not_bracket_wall{CycleStatus::unavailable, "counter_reads_do_not_bracket_wall"},
    counter_delta_unobserved{CycleStatus::unavailable, "counter_delta_unobserved"},
    counter_not_continuously_scheduled{CycleStatus::unavailable, "counter_not_continuously_scheduled"};

inline const CycleDiagnostic *find(std::string_view reason) noexcept {
  constexpr const CycleDiagnostic *known[] = {
      &pmu_not_built, &counter_thread_unknown, &cycles_open_denied, &cycles_open_failed,
      &counter_thread_mismatch, &counter_read_clock_failed, &cycles_read_failed,
      &boundary_unobserved, &counter_reads_do_not_bracket_wall, &counter_delta_unobserved,
      &counter_not_continuously_scheduled};
  for (const auto *diagnostic : known)
    if (diagnostic->reason == reason)
      return diagnostic;
  return nullptr;
}
} // namespace cycle_diagnostic

struct CycleSnapshot {
  std::uint64_t cycles = 0, enabled_ns = 0, running_ns = 0;
  std::uint64_t read_begin_ns = 0, read_end_ns = 0;
  long tid = 0;
};

class ThreadCycles {
public:
  explicit ThreadCycles(bool requested) noexcept;
  ~ThreadCycles();
  ThreadCycles(const ThreadCycles &) = delete;
  ThreadCycles &operator=(const ThreadCycles &) = delete;

  CycleSnapshot snapshot() noexcept;
  CycleStatus status() const noexcept { return status_; }
  const char *reason() const noexcept { return reason_; }

private:
  long owner_tid_ = 0;
  int fd_ = -1;
  CycleStatus status_ = CycleStatus::not_collected;
  const char *reason_ = "";

  void unavailable(CycleDiagnostic diagnostic) noexcept;
};
} // namespace turtle::measure
