#pragma once

#include "benchmark/scenario.hpp"
#include "controller/profile.hpp"
#include "measure/perf.hpp"
#include "protocol/control.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>

namespace turtle::submission {

enum class AttemptState { passed, insufficient_evidence, unsupported, timeout, failed };

struct NativeErrorEvidence {
  std::optional<AttemptState> failure;
  std::string diagnostic;
};

struct ExchangeReport {
  std::array<ControlReply, 2> terminal{ControlReply::absent, ControlReply::absent};
  bool released = false;
  std::array<std::optional<NativeErrorEvidence>, 2> native{};

  bool received(ControlReply reply) const noexcept {
    return terminal[0] == reply || terminal[1] == reply;
  }
  bool synchronized() const noexcept {
    return released && !received(ControlReply::absent);
  }
};

enum class TaskProof { unproved, rejected, verified };
enum class Purpose { warmup, sample };

constexpr const char *name(AttemptState state) noexcept {
  switch (state) {
  case AttemptState::passed: return "passed";
  case AttemptState::insufficient_evidence: return "insufficient_evidence";
  case AttemptState::unsupported: return "unsupported";
  case AttemptState::timeout: return "timeout";
  case AttemptState::failed: return "failed";
  }
  return "";
}

constexpr const char *name(TaskProof proof) noexcept {
  switch (proof) {
  case TaskProof::unproved: return "";
  case TaskProof::rejected: return "0";
  case TaskProof::verified: return "1";
  }
  return "";
}

struct WallInterval {
  std::uint64_t start, end;
  std::uint64_t elapsed() const noexcept { return end - start; }
};

struct CounterResult {
  measure::CycleStatus status = measure::CycleStatus::unavailable;
  std::optional<std::uint64_t> cycles;
  std::string reason;
};

struct Result {
  AttemptState state = AttemptState::insufficient_evidence;
  TaskProof task = TaskProof::unproved;
  std::optional<WallInterval> wall;
  std::optional<Endpoint> event;
  CounterResult pmu;
  std::string reason;
  ProfileObservation profile;
};

} // namespace turtle::submission
