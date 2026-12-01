#pragma once

#include "evidence/transport_schema.hpp"
#include "measure/hello.hpp"
#include "measure/interval.hpp"

#include <turtle/implementation.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <thread>
#include <utility>
#include <vector>

namespace turtle::submission {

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
  struct Storage {
    std::vector<Row> rows;
    std::unique_ptr<HelloCapture> hello;
  };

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

  const std::thread::id owner_ = std::this_thread::get_id();
  std::array<Call, 2> pending_{};
  // Callbacks reuse initialized storage and never allocate or grow it.
  Storage storage_;
  size_t count_ = 0;
  bool covered_ = false, opened_ = false, closed_ = false;
  bool incomplete_attachment_ = false;
  std::atomic<bool> invalid_{false};
  bool sent_ = false, received_ = false;
  std::optional<ClientFinished> receipt_;
  const bool local_server_;

  void invalidate() noexcept { invalid_.store(true, std::memory_order_relaxed); }

  bool on_owner() noexcept {
    if (std::this_thread::get_id() == owner_)
      return !invalid_.load(std::memory_order_relaxed);
    invalidate();
    return false;
  }

  void received(const unsigned char *bytes, size_t size) noexcept;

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
    const int saved_errno = errno;
    auto &call = trace.pending_[sent != 0];
    if (!trace.covered_ || call.start || (sent != 0 && sent != 1))
      trace.invalidate();
    else {
      call = {monotonic_ns(), requested};
      if (!call.start)
        trace.invalidate();
    }
    errno = saved_errno;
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
          trace.count_ == trace.storage_.rows.size()) {
        trace.invalidate();
      } else {
        trace.storage_.rows[trace.count_++] = {call, now, result, sent != 0};
        trace.sent_ |= sent != 0 && result > 0;
        trace.received_ |= sent == 0 && result > 0;
        if (!sent && result > 0 && trace.receipt_)
          trace.received(bytes, static_cast<size_t>(result));
        if (result > 0)
          trace.storage_.hello->observe(trace.local_server_, sent != 0,
                                       {bytes, static_cast<size_t>(result)});
        call = {};
      }
    }
    errno = saved_errno;
  }

public:
  struct Evidence {
    Storage storage;
    size_t count, proved_row;
    uint64_t offset;
    bool complete;

    auto captured() const noexcept { return std::span(storage.rows).first(count); }
  };

  explicit TransportTrace(Interval *receipt_interval = nullptr, Storage reusable = {},
                          bool local_server = false)
      : storage_(std::move(reusable)), local_server_(local_server) {
    storage_.rows.resize(max_transport_rows);
    if (storage_.hello)
      storage_.hello->reset();
    else
      storage_.hello = std::make_unique<HelloCapture>();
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
  void prove_client_finished() noexcept;

  // Check the full binding span, not just the order of the observed rows.
  void attached() noexcept { incomplete_attachment_ |= !covered_; }
  void detaching() noexcept { incomplete_attachment_ |= !covered_; }
  void detached(bool ok) noexcept { incomplete_attachment_ |= !ok || !closed_; }
  bool complete() const noexcept {
    return !incomplete_attachment_ && !invalid_.load(std::memory_order_relaxed) &&
           opened_ && closed_ && sent_ && received_;
  }

  // Called after hooks are detached and the TLS object is gone. The writer
  // receives owned rows and Hello bytes, never the live callback context.
  Evidence take_evidence() && noexcept {
    const auto proved_row = receipt_ ? receipt_->proved_row : 0;
    const bool covered = complete();
    return {std::move(storage_), count_, proved_row,
            proved_row ? receipt_->offset : 0, covered};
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
  receipt.last_recv_pmu = receipt.interval.sample_counter();
  receipt.observe_records(bytes, size);
}

inline void TransportTrace::prove_client_finished() noexcept {
  if (!complete() || !receipt_ || receipt_->invalid || !receipt_->offset)
    return;
  auto &receipt = *receipt_;
  uint64_t received = 0;
  for (size_t i = 0; i < count_; ++i) {
    const auto &row = storage_.rows[i];
    if (row.sent || row.result <= 0)
      continue;
    // The capture-side cumulative was checked for overflow for every read.
    received += static_cast<uint64_t>(row.result);
    if (receipt.offset <= received) {
      if (receipt.interval.finish_at(row.end, receipt.finished_pmu))
        receipt.proved_row = i + 1;
      return;
    }
  }
}
} // namespace turtle::submission
