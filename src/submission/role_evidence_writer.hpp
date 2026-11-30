#pragma once

#include "submission/process_maps.hpp"

#include <array>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <optional>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

namespace turtle::submission::role_evidence {

struct EvidenceFiles {
  std::string path, id;
  const char *role;

  void report(const char *suffix, const std::exception &e) const {
    std::fprintf(stderr, "%s %s: evidence: %s: %s\n",
                 role, id.c_str(), suffix, e.what());
  }

  template <typename Writer>
  bool publish(const char *suffix, const Writer &write) const {
    try {
      const std::filesystem::path destination(path + suffix);
      const auto temporary = std::filesystem::path(destination.string() + ".partial");
      std::ofstream out(temporary);
      write(out);
      out.close();
      if (!out)
        throw std::runtime_error("write evidence");
      std::filesystem::rename(temporary, destination);
      return true;
    } catch (const std::exception &e) {
      report(suffix, e);
      return false;
    }
  }
};

enum class Publication { complete, metrics_unavailable, task_unavailable };

// A role may queue maps and the final batch for its current attempt in that
// order. It drains once before its terminal reply, never during TLS timing.
class EvidenceWriter {
  static constexpr std::size_t max_stages = 2;

public:
  struct Stage {
    Publication outcome = Publication::complete;
    std::exception_ptr error;
  };
  using Report = std::array<Stage, max_stages>;
  using Slot = std::size_t;

private:
  using Job = std::function<Publication()>;
  std::mutex mutex_;
  std::condition_variable changed_;
  Report report_;
  std::array<Job, max_stages> jobs_;
  Slot submitted_ = 0, completed_ = 0;
  bool stopping_ = false, started_ = false;
  std::thread worker_{[this] { work(); }};

  static Stage execute(Job job) noexcept {
    try {
      return {job(), {}};
    } catch (...) {
      return {Publication::complete, std::current_exception()};
    }
  }

  void work() {
    std::unique_lock lock(mutex_);
    started_ = true;
    changed_.notify_all();
    for (;;) {
      changed_.wait(lock, [&] { return completed_ < submitted_ || stopping_; });
      if (completed_ == submitted_)
        return;
      auto job = std::move(jobs_[completed_]);
      lock.unlock();
      // The job's owned evidence is destroyed before advertising completion.
      auto stage = execute(std::move(job));
      lock.lock();
      report_[completed_++] = std::move(stage);
      if (completed_ == submitted_)
        changed_.notify_all();
    }
  }

public:
  EvidenceWriter() {
    std::unique_lock lock(mutex_);
    changed_.wait(lock, [&] { return started_; });
  }
  ~EvidenceWriter() {
    {
      std::lock_guard lock(mutex_);
      stopping_ = true;
    }
    changed_.notify_all();
    worker_.join();
  }

  Slot submit(Job job) {
    bool idle;
    Slot slot;
    {
      std::lock_guard lock(mutex_);
      if (submitted_ >= jobs_.size())
        throw std::runtime_error("evidence stage limit");
      idle = completed_ == submitted_;
      slot = submitted_++;
      jobs_[slot] = std::move(job);
    }
    if (idle)
      changed_.notify_one();
    return slot;
  }

  Report finish() {
    std::unique_lock lock(mutex_);
    changed_.wait(lock, [&] { return completed_ == submitted_; });
    submitted_ = completed_ = 0;
    return std::exchange(report_, {});
  }
};

inline Publication publication_status(const EvidenceFiles &files, const char *stage,
                                      const EvidenceWriter::Report &report,
                                      std::optional<EvidenceWriter::Slot> slot,
                                      Publication when_failed) {
  if (!slot)
    return when_failed;
  const auto &written = report[*slot];
  if (!written.error)
    return written.outcome;
  try {
    std::rethrow_exception(written.error);
  } catch (const std::exception &e) {
    files.report(stage, e);
  } catch (...) {
    std::fprintf(stderr, "%s %s: evidence: %s: unknown exception\n",
                 files.role, files.id.c_str(), stage);
  }
  return when_failed;
}

inline std::string capture_maps() {
  // Read the live manifest while the TLS session still exists. The worker
  // can only attest the captured bytes, never a truncated or late snapshot.
  constexpr std::size_t maps_limit = 1 << 20;
  std::ifstream in("/proc/self/maps");
  if (!in)
    throw std::runtime_error("open process maps");
  std::string maps;
  std::array<char, 8192> chunk;
  do {
    in.read(chunk.data(), chunk.size());
    const auto read = static_cast<std::size_t>(in.gcount());
    if (read > maps_limit - maps.size())
      throw std::runtime_error("process maps exceed snapshot capacity");
    maps.append(chunk.data(), read);
  } while (in);
  if (!in.eof() || in.bad())
    throw std::runtime_error("read process maps");
  return maps;
}

inline std::optional<EvidenceWriter::Slot> enqueue_live_maps(
    EvidenceWriter &writer, const EvidenceFiles &files) {
  try {
    return writer.submit([files, maps = capture_maps()]() mutable {
      const bool published = files.publish(".maps", [&](std::ostream &out) {
        std::istringstream in(std::move(maps));
        if (!write_process_maps(in, out))
          throw std::runtime_error("process maps");
      });
      return published ? Publication::complete : Publication::metrics_unavailable;
    });
  } catch (const std::exception &e) {
    files.report(".maps", e);
    return std::nullopt;
  }
}

} // namespace turtle::submission::role_evidence
