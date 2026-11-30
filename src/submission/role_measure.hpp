#pragma once

#include "measure/perf.hpp"
#include "submission/evidence_limits.hpp"

#include <turtle/implementation.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <ctime>
#include <optional>
#include <ostream>
#include <span>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace turtle::submission {

inline uint64_t monotonic_ns() noexcept {
  timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return 0;
  return static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000 + ts.tv_nsec;
}

class Interval;

class TransportTrace {
  struct Call {
    uint64_t start = 0;
    size_t requested = 0;
  };
  struct Row {
    Call call;
    uint64_t end;
    ptrdiff_t result;
    bool sent;
  };

public:
  using Storage = std::vector<Row>;

private:
  struct ClientFinished {
    Interval &interval;
    // Only framing is observed here; native TLS still proves which protected
    // record carried the authenticated client Finished.
    std::array<uint64_t, 1024> protected_ends{};
    size_t protected_count = 0;
    std::array<unsigned char, 5> header{};
    size_t header_size = 0, remaining = 0;
    bool protected_record = false;

    uint64_t received_bytes = 0, last_recv_begin = 0, offset = 0;
    size_t proved_row = 0; // one-based; zero means no proof
    measure::CycleSnapshot last_recv_pmu{}, finished_pmu{};
    bool accepting = false, invalid = false;

    explicit ClientFinished(Interval &interval) noexcept : interval(interval) {}
    void observe_records(const unsigned char *bytes, size_t size) noexcept;
    bool is_protected_end(uint64_t end) const noexcept {
      return std::binary_search(protected_ends.begin(),
                                protected_ends.begin() + protected_count, end);
    }
  };

  const long owner_ = syscall(SYS_gettid);
  std::array<Call, 2> pending_{};
  // Callbacks reuse initialized storage and never allocate or grow it.
  Storage rows_;
  size_t count_ = 0;
  bool covered_ = false, opened_ = false, closed_ = false;
  std::atomic<bool> invalid_{false};
  bool sent_ = false, received_ = false;
  std::optional<ClientFinished> receipt_;

  void invalidate() noexcept { invalid_.store(true, std::memory_order_relaxed); }

  bool on_owner() noexcept {
    if (syscall(SYS_gettid) == owner_)
      return !invalid_.load(std::memory_order_relaxed);
    invalidate();
    return false;
  }

  void received(const unsigned char *bytes, size_t size) noexcept;

  static void write_rows(std::ostream &out, std::span<const Row> rows,
                         size_t proved_row, uint64_t offset) {
    out << "direction,start_ns,end_ns,requested,result,cf_record_end\n";
    for (size_t i = 0; i < rows.size(); ++i) {
      const auto &row = rows[i];
      out << (row.sent ? "send" : "recv") << ',' << row.call.start << ','
          << row.end << ',' << row.call.requested << ',' << row.result << ',';
      if (proved_row == i + 1)
        out << offset;
      out << '\n';
    }
  }

  static void client_finished_record(void *context, uint64_t end_offset) noexcept {
    auto &trace = *static_cast<TransportTrace *>(context);
    if (!trace.on_owner() || !trace.receipt_)
      return;
    auto &receipt = *trace.receipt_;
    if (!trace.covered_ || !receipt.accepting || trace.pending_[0].start ||
        receipt.invalid || receipt.offset || !receipt.is_protected_end(end_offset)) {
      receipt.invalid = true;
      return;
    }
    receipt.offset = end_offset;
    // Only the last positive read's counter snapshot is retained. An older
    // matching row can establish wall time but not a cycle interval.
    if (end_offset > receipt.last_recv_begin)
      receipt.finished_pmu = receipt.last_recv_pmu;
  }

  static void coverage(void *context, int active) noexcept {
    auto &trace = *static_cast<TransportTrace *>(context);
    if (!trace.on_owner())
      return;
    if (active == 1 && !trace.opened_) {
      trace.covered_ = trace.opened_ = true;
    } else if (active == 0 && trace.covered_ &&
               !trace.pending_[0].start && !trace.pending_[1].start) {
      trace.covered_ = false;
      trace.closed_ = true;
    } else {
      trace.invalidate();
    }
  }

  static void begin(void *context, int sent, size_t requested) noexcept {
    auto &trace = *static_cast<TransportTrace *>(context);
    if (!trace.on_owner())
      return;
    auto &call = trace.pending_[sent != 0];
    if (!trace.covered_ || call.start || (sent != 0 && sent != 1))
      trace.invalidate();
    else {
      call = {monotonic_ns(), requested};
      if (!call.start)
        trace.invalidate();
    }
  }

  static void end(void *context, int sent, size_t requested, ptrdiff_t result,
                  const unsigned char *bytes) noexcept {
    const int saved_errno = errno;
    auto &trace = *static_cast<TransportTrace *>(context);
    if (trace.on_owner()) {
      const auto now = monotonic_ns();
      auto &call = trace.pending_[sent != 0];
      if (!trace.covered_ || !call.start || now < call.start ||
          requested != call.requested || (sent != 0 && sent != 1) ||
          (result > 0 && (!bytes || static_cast<size_t>(result) > requested)) ||
          trace.count_ == trace.rows_.size()) {
        trace.invalidate();
      } else {
        trace.rows_[trace.count_++] = {call, now, result, sent != 0};
        trace.sent_ |= sent != 0 && result > 0;
        trace.received_ |= sent == 0 && result > 0;
        if (!sent && result > 0 && trace.receipt_)
          trace.received(bytes, static_cast<size_t>(result));
        call = {};
      }
    }
    errno = saved_errno;
  }

public:
  struct Evidence {
    Storage rows;
    size_t count, proved_row;
    uint64_t offset;
    bool complete;

    void write(std::ostream &out) const {
      write_rows(out, std::span(rows).first(count), proved_row, offset);
    }
  };

  explicit TransportTrace(Interval *receipt_interval = nullptr, Storage reusable = {})
      : rows_(std::move(reusable)) {
    rows_.resize(max_transport_rows);
    if (receipt_interval)
      receipt_.emplace(*receipt_interval);
  }

  turtle_transport_hooks hooks() noexcept {
    return {this, coverage, begin, end,
            receipt_ ? client_finished_record : nullptr};
  }
  void accepting_client_finished(bool active) noexcept {
    if (!receipt_)
      return;
    receipt_->accepting = active;
    if (active && receipt_->received_bytes)
      receipt_->invalid = true;
  }
  uint64_t finish_client_finished() noexcept;

  void detached(bool ok) noexcept {
    if (!ok)
      invalidate();
  }
  bool complete() const noexcept {
    return !invalid_.load(std::memory_order_relaxed) && opened_ && closed_ &&
           sent_ && received_;
  }

  void write(std::ostream &out) const {
    write_rows(out, std::span(rows_).first(count_), receipt_ ? receipt_->proved_row : 0,
               receipt_ ? receipt_->offset : 0);
  }

  // Called after hooks are detached and the TLS object is gone. The writer
  // receives owned rows and scalar proof, never the live callback context.
  Evidence take_evidence() && noexcept {
    return {std::move(rows_), count_, receipt_ ? receipt_->proved_row : 0,
            receipt_ ? receipt_->offset : 0, complete()};
  }
};

class Interval {
  friend class TransportTrace;
  measure::ThreadCycles counters_;
  measure::CycleSnapshot start_pmu_{}, end_pmu_{};
  uint64_t start_ = 0, end_ = 0;
  const char *event_;
  bool measured_;

public:
  struct Evidence {
    measure::CycleSnapshot start_pmu_, end_pmu_;
    uint64_t start_, end_;
    const char *event_;
    bool measured_;
    measure::CycleStatus pmu_status;
    const char *pmu_reason;

  private:
    struct CounterDelta {
      uint64_t enabled_ns, running_ns;
      // A scheduled interval can have a known running duration but no cycles.
      std::optional<uint64_t> cycles;
    };

    struct CounterEvidence {
      measure::CycleDiagnostic diagnostic;
      std::optional<CounterDelta> delta;
    };

    bool bracketed() const noexcept {
      // The kernel samples the counter somewhere within each read. Require the
      // whole reads to bracket wall time; do not imply simultaneous endpoints.
      return wall_available() && start_pmu_.read_begin_ns &&
             start_pmu_.read_end_ns <= start_ && end_ <= end_pmu_.read_begin_ns;
    }

    std::optional<CounterDelta> counter_delta(bool reads_bracket_wall) const noexcept {
      if (!reads_bracket_wall || start_pmu_.tid <= 0 || end_pmu_.tid != start_pmu_.tid ||
          end_pmu_.enabled_ns <= start_pmu_.enabled_ns ||
          end_pmu_.running_ns < start_pmu_.running_ns ||
          end_pmu_.cycles < start_pmu_.cycles)
        return std::nullopt;
      const auto enabled = end_pmu_.enabled_ns - start_pmu_.enabled_ns;
      const auto running = end_pmu_.running_ns - start_pmu_.running_ns;
      if (running > enabled)
        return std::nullopt;
      CounterDelta delta{enabled, running, std::nullopt};
      if (running == enabled)
        delta.cycles = end_pmu_.cycles - start_pmu_.cycles;
      return delta;
    }

    CounterEvidence assess_counter() const noexcept {
      using measure::CycleStatus;
      using namespace measure::cycle_diagnostic;
      const bool reads_bracket_wall = bracketed();
      const auto delta = counter_delta(reads_bracket_wall);
      if (!measured_)
        return {{CycleStatus::not_collected, ""}, delta};
      if (!wall_available())
        return {boundary_unobserved, delta};
      if (pmu_status != CycleStatus::available)
        return {{pmu_status, pmu_reason}, delta};
      if (!reads_bracket_wall)
        return {counter_reads_do_not_bracket_wall, delta};
      if (!delta)
        return {counter_delta_unobserved, delta};
      if (!delta->cycles)
        return {counter_not_continuously_scheduled, delta};
      return {{CycleStatus::available, ""}, delta};
    }

    bool wall_available() const noexcept {
      return start_ && end_ && end_ >= start_;
    }

  public:
    void write(std::ostream &out) const {
      if (wall_available())
        out << end_ - start_;
      out << ',' << (!measured_ ? "not_collected"
                                : wall_available() ? "available" : "unavailable");
      out << ',';
      if (start_)
        out << start_;
      out << ',';
      if (end_)
        out << end_;
      out << ',' << (measured_ ? event_ : "") << ',';
      const auto [diagnostic, delta] = assess_counter();
      if (delta && delta->cycles)
        out << *delta->cycles;
      out << ',' << measure::name(diagnostic.status) << ',' << diagnostic.reason << ',';
      if (delta)
        out << delta->enabled_ns;
      out << ',';
      if (delta)
        out << delta->running_ns;
    }
  };

  Interval(bool measured, const char *event) noexcept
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

  bool wall_available() const noexcept {
    return start_ && end_ && end_ >= start_;
  }

  Evidence evidence() const noexcept {
    return {start_pmu_, end_pmu_, start_, end_, event_, measured_,
            counters_.status(), counters_.reason()};
  }
};

inline void TransportTrace::ClientFinished::observe_records(
    const unsigned char *bytes, size_t size) noexcept {
  uint64_t cursor = received_bytes - size;
  constexpr size_t plain_max = 1 << 14, protected_max = plain_max + 256;
  while (size) {
    if (!remaining) {
      while (size && header_size != header.size()) {
        header[header_size++] = *bytes++;
        --size;
        ++cursor;
      }
      if (header_size != header.size())
        return;
      header_size = 0;
      protected_record = header[0] == 23; // TLSCiphertext outer application_data
      remaining = (static_cast<size_t>(header[3]) << 8) | header[4];
      const bool framed = protected_record
          ? header[2] == 3 && remaining >= 9 && remaining <= protected_max
          : header[0] >= 20 && header[0] <= 22 && header[2] >= 1 &&
                header[2] <= 3 && remaining && remaining <= plain_max;
      if (header[1] != 3 || !framed) {
        invalid = true;
        return;
      }
    }
    const auto skip = std::min(remaining, size);
    bytes += skip;
    size -= skip;
    cursor += skip;
    remaining -= skip;
    if (!remaining && protected_record) {
      if (protected_count == protected_ends.size()) {
        invalid = true;
        return;
      }
      protected_ends[protected_count++] = cursor;
    }
  }
}

inline void TransportTrace::received(const unsigned char *bytes, size_t size) noexcept {
  auto &receipt = *receipt_;
  if (size > UINT64_MAX - receipt.received_bytes) {
    receipt.invalid = true;
    return;
  }
  receipt.last_recv_begin = receipt.received_bytes;
  receipt.received_bytes += size;
  if (!receipt.accepting || receipt.invalid || receipt.offset)
    return;
  // The return clock was already captured above. Bracket that same return
  // with the PMU read before doing any record parsing.
  receipt.last_recv_pmu = receipt.interval.counters_.snapshot();
  receipt.observe_records(bytes, size);
}

inline uint64_t TransportTrace::finish_client_finished() noexcept {
  if (!complete() || !receipt_ || receipt_->invalid || !receipt_->offset)
    return 0;
  auto &receipt = *receipt_;
  uint64_t received = 0;
  for (size_t i = 0; i < count_; ++i) {
    const auto &row = rows_[i];
    if (row.sent || row.result <= 0)
      continue;
    // The capture-side cumulative was checked for overflow for every read.
    received += static_cast<uint64_t>(row.result);
    if (receipt.offset <= received) {
      auto &interval = receipt.interval;
      if (!interval.start_ || row.end < interval.start_)
        return 0;
      interval.end_ = row.end;
      interval.end_pmu_ = receipt.finished_pmu;
      receipt.proved_row = i + 1;
      return receipt.offset;
    }
  }
  return 0;
}
} // namespace turtle::submission
