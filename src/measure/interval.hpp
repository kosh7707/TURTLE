#pragma once

#include "benchmark/scenario.hpp"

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
  uint64_t start_ = 0, end_ = 0;
  Endpoint event_;
  bool measured_;

public:
  struct Evidence {
    uint64_t start, end;
    Endpoint event;
    bool measured;

    std::optional<uint64_t> wall() const noexcept {
      if (start && end && end >= start)
        return end - start;
      return std::nullopt;
    }
  };

  Interval(bool measured, Endpoint event) noexcept
      : event_(event), measured_(measured) {}

  bool measured() const noexcept { return measured_; }

  void start() noexcept {
    if (measured_)
      start_ = monotonic_ns();
  }

  void stop() noexcept {
    if (measured_)
      end_ = monotonic_ns();
  }

  bool finish_at(uint64_t at) noexcept {
    if (!start_ || at < start_)
      return false;
    end_ = at;
    return true;
  }

  Evidence evidence() const noexcept {
    return {start_, end_, event_, measured_};
  }
};
} // namespace turtle::submission
