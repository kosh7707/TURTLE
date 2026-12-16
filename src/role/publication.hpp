#pragma once

#include "evidence/application_schema.hpp"
#include "evidence/csv.hpp"
#include "evidence/maps.hpp"
#include "role/trial.hpp"

#include <array>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unistd.h>
#include <utility>

namespace turtle::submission {

struct EvidenceFiles {
  std::string path, id;
  const char *role;

  void report(const char *stage, const char *reason) const noexcept {
    std::fprintf(stderr, "%s %s: evidence: %s: %s\n",
                 role, id.c_str(), stage, reason);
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
      report(suffix, e.what());
    } catch (...) {
      report(suffix, "unknown publication error");
    }
    return false;
  }
};

struct SocketEvidence {
  int tcp_nodelay = -1;
  unsigned local_port = 0, remote_port = 0;
};

enum class Publication { complete, metrics_unavailable, task_unavailable };

inline void write_application(std::ostream &out, const AppLog &app) {
  constexpr char hex[] = "0123456789abcdef";
  out << application_header << '\n';
  for (const auto &row : app.captured()) {
    out << row.event << ',' << row.message << ',' << row.size << ',';
    for (size_t i = 0; i < row.size; ++i) {
      const auto byte = static_cast<unsigned char>(row.data[i]);
      out << hex[byte >> 4] << hex[byte & 15];
    }
    if (row.read.call) {
      out << ',' << row.read.call << ',';
      if (row.read.ns)
        out << row.read.ns;
      out << ',' << row.read.begin << ',' << row.read.begin + row.size;
    } else {
      out << ",,,,";
    }
    out << ',';
    if (row.event_ns)
      out << row.event_ns;
    out << '\n';
  }
}

inline void write_transport(std::ostream &out, const TransportTrace::Evidence &trace) {
  out << transport_header << '\n';
  const auto rows = trace.captured();
  for (size_t i = 0; i < rows.size(); ++i) {
    const auto &row = rows[i];
    out << (row.sent ? "send" : "recv") << ',' << row.call.start << ','
        << row.end << ',' << row.call.requested << ',' << row.result << ',';
    if (trace.proved_row == i + 1)
      out << trace.offset;
    out << '\n';
  }
}

inline void write_interval(std::ostream &out, const Interval::Evidence &timing) {
  const auto wall = timing.wall();
  if (wall)
    out << *wall;
  out << ',' << (!timing.measured ? "not_collected" : wall ? "available" : "unavailable") << ',';
  if (timing.start)
    out << timing.start;
  out << ',';
  if (timing.end)
    out << timing.end;
  out << ',' << (timing.measured ? name(timing.event) : "");
}

// A worker never owns the live Trial, socket, or callback context.
struct FinalEvidenceBatch {
  TrialEvidence trial;
  Interval::Evidence timing;
  std::optional<TransportTrace::Evidence> transport;
  Outcome outcome;
  SocketEvidence socket;

  void write_role(std::ostream &out) const {
    out << role_receipt_header << '\n';
    out << name(outcome.status) << ',' << outcome.reason << ',' << getpid() << ',';
    if (socket.tcp_nodelay >= 0)
      out << socket.tcp_nodelay;
    out << ',';
    if (socket.local_port)
      out << socket.local_port;
    out << ',';
    if (socket.remote_port)
      out << socket.remote_port;
    out << ',';
    write_interval(out, timing);
    out << ',';
    const auto &session = trial.session;
    for (const auto value : {session.tls13, session.resumed, session.early_data,
                             session.peer_cert_present, session.peer_verified}) {
      if (value >= 0)
        out << value;
      out << ',';
    }
    if (trial.server_first)
      out << 1;
    out << ',' << (!transport ? "not_collected" : transport->complete ? "complete" : "incomplete") << ',';
    if (transport && transport->offset)
      out << transport->offset;
    out << ',';
    if (session.peer_signature_scheme)
      out << session.peer_signature_scheme;
    const auto hello = transport && transport->complete && transport->storage.hello
                           ? transport->storage.hello->evidence() : HelloEvidence{};
    out << ',';
    if (hello.client_shares) {
      const auto &shares = *hello.client_shares;
      if (!shares.count)
        out << "none";
      for (size_t i = 0; i < shares.count; ++i) {
        if (i)
          out << ':';
        out << shares.ids[i];
      }
    }
    out << ',';
    if (hello.selection && hello.selection->group)
      out << hello.selection->group;
    out << ',';
    if (hello.selection)
      out << hello.selection->suite;
    out << ',';
    if (hello.hrr)
      out << (*hello.hrr ? 1 : 0);
    out << ',';
    if (hello.selection)
      out << (hello.selection->psk ? 1 : 0);
    out << ',';
    if (hello.offered_psk)
      out << (*hello.offered_psk ? 1 : 0);
    out << '\n';
  }

  Publication publish(const EvidenceFiles &files) const {
    const bool passed = outcome.passed();
    if (!passed)
      std::fprintf(stderr, "%s %s: %s (%s)\n", files.role, files.id.c_str(),
                   name(outcome.status), outcome.reason);
    const bool app_written = files.publish(".app.csv", [&](std::ostream &out) {
      write_application(out, trial.app);
    });
    const bool transport_written = !transport ||
        files.publish(".transport.csv", [&](std::ostream &out) { write_transport(out, *transport); });
    // Commit the receipt last; a native failure remains attributable even if
    // its incomplete app transcript cannot be written.
    const bool receipt_written = (!passed || app_written) &&
        files.publish(".csv", [&](std::ostream &out) { write_role(out); });
    if (!app_written || !receipt_written)
      return Publication::task_unavailable;
    return transport_written ? Publication::complete : Publication::metrics_unavailable;
  }
};

inline std::string capture_maps() {
  // Snapshot live mappings before releasing TLS; the worker sees only bytes.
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

class EvidenceWriter {
public:
  struct Report {
    bool maps_written = false;
    Publication final = Publication::task_unavailable;
    TransportTrace::Storage trace;
  };

private:
  struct MapsJob {
    EvidenceFiles files;
    std::string bytes;

    bool publish() {
      return files.publish(".maps", [&](std::ostream &out) {
        std::istringstream in(std::move(bytes));
        if (!write_process_maps(in, out))
          throw std::runtime_error("process maps");
      });
    }
  };

  struct FinalJob {
    EvidenceFiles files;
    FinalEvidenceBatch batch;
  };

  std::mutex mutex_;
  std::condition_variable changed_;
  std::optional<MapsJob> maps_;
  std::optional<FinalJob> final_;
  bool maps_submitted_ = false, final_submitted_ = false;
  bool busy_ = false, started_ = false, stopping_ = false;
  Report report_;
  std::thread worker_{[this] { work(); }};

  void work() {
    std::unique_lock lock(mutex_);
    started_ = true;
    changed_.notify_all();
    for (;;) {
      changed_.wait(lock, [&] { return maps_ || final_ || stopping_; });
      if (!maps_ && !final_)
        return;
      busy_ = true;
      if (maps_) {
        auto job = std::exchange(maps_, std::nullopt);
        lock.unlock();
        const bool written = job->publish();
        job.reset();
        lock.lock();
        report_.maps_written = written;
      } else {
        auto job = std::exchange(final_, std::nullopt);
        lock.unlock();
        const auto status = job->batch.publish(job->files);
        TransportTrace::Storage trace;
        if (job->batch.transport)
          trace = std::move(job->batch.transport->storage);
        job.reset();
        lock.lock();
        report_.final = status;
        report_.trace = std::move(trace);
      }
      busy_ = false;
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

  void submit_maps(const EvidenceFiles &files, std::string bytes) {
    {
      std::lock_guard lock(mutex_);
      if (maps_submitted_ || final_submitted_)
        throw std::runtime_error("maps stage already submitted or closed");
      maps_.emplace(MapsJob{files, std::move(bytes)});
      maps_submitted_ = true;
    }
    changed_.notify_one();
  }

  void submit_final(const EvidenceFiles &files, FinalEvidenceBatch &&batch) {
    {
      std::lock_guard lock(mutex_);
      if (final_submitted_)
        throw std::runtime_error("final stage already submitted");
      final_.emplace(FinalJob{files, std::move(batch)});
      final_submitted_ = true;
    }
    changed_.notify_one();
  }

  Report finish() {
    std::unique_lock lock(mutex_);
    changed_.wait(lock, [&] { return !maps_ && !final_ && !busy_; });
    maps_submitted_ = final_submitted_ = false;
    return std::exchange(report_, {});
  }
};

} // namespace turtle::submission
