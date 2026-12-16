#pragma once

#include "benchmark/task.hpp"
#include "measure/transport.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <optional>
#include <span>
#include <string_view>

namespace turtle::submission {
using std::string_view;

enum class AttemptStatus { passed, failed, unavailable, timeout, unsupported, aborted };

inline const char *name(AttemptStatus status) noexcept {
  switch (status) {
  case AttemptStatus::passed: return "passed";
  case AttemptStatus::failed: return "failed";
  case AttemptStatus::unavailable: return "unavailable";
  case AttemptStatus::timeout: return "timeout";
  case AttemptStatus::unsupported: return "unsupported";
  case AttemptStatus::aborted: return "aborted";
  }
  return "failed";
}

struct Outcome {
  AttemptStatus status = AttemptStatus::passed;
  const char *reason = "";

  bool passed() const noexcept { return status == AttemptStatus::passed; }
};

[[noreturn]] inline void io_failure(const char *operation) {
  throw Outcome{AttemptStatus::failed, operation};
}

inline void check(turtle_status status) {
  if (status == TURTLE_TLS_UNSUPPORTED)
    throw Outcome{AttemptStatus::unsupported, "tls_operation_unsupported"};
  if (status != TURTLE_TLS_OK)
    io_failure("tls_handshake");
}

class AppLog {
public:
  struct ReadStamp {
    size_t call;
    uint64_t ns;
    size_t begin;
  };

private:
  struct Row {
    const char *event;
    const char *message;
    std::array<char, sad1.size()> data{};
    size_t size;
    ReadStamp read;
    uint64_t event_ns;
  };

  std::array<Row, 64> rows_{};
  size_t count_ = 0;

public:
  bool add(const char *event, const char *message, string_view bytes,
           ReadStamp read = {}, uint64_t event_ns = 0) noexcept {
    if (count_ == rows_.size() || bytes.size() > rows_[0].data.size())
      return false;
    auto &row = rows_[count_++];
    row.event = event;
    row.message = message;
    row.size = bytes.size();
    row.read = read;
    row.event_ns = event_ns;
    if (row.size)
      std::memcpy(row.data.data(), bytes.data(), row.size);
    return true;
  }

  auto captured() const noexcept { return std::span(rows_).first(count_); }
};

struct TrialEvidence {
  AppLog app;
  turtle_session_info session;
  bool server_first;
};

template<bool Server>
class Trial {
  const char task_;
  const bool mutual_;
  bool started_ = false, accepting_session_ = false, accepting_greeting_ = false;
  bool app_log_complete_ = true, invalid_report_ = false;
  size_t greeting_accepted_ = 0;
  Interval &interval_;
  const Endpoint end_;
  AppLog app_;
  std::optional<turtle_session_info> session_;

  void log(const char *event, const char *message = "", string_view data = {},
           AppLog::ReadStamp read = {}, uint64_t event_ns = 0) {
    app_log_complete_ &= app_.add(event, message, data, read, event_ns);
  }

  void begin() noexcept {
    if (!started_) {
      started_ = true;
      interval_.start();
    }
  }

  void validate_session() const {
    if (invalid_report_)
      throw Outcome{AttemptStatus::failed, "invalid_session_report"};
    if (!session_)
      return;
    const auto &s = *session_;
    if (s.tls13 == 0 || s.resumed == 1 || s.early_data == 1 ||
        ((!Server || mutual_) &&
         (s.peer_cert_present == 0 || s.peer_verified == 0)))
      throw Outcome{AttemptStatus::failed, "session_policy"};
  }

  void handshake(turtle_tls *tls, bool greet, TransportTrace *client_finished) {
    accepting_session_ = true;
    accepting_greeting_ = greet;
    errno = 0;
    if (client_finished)
      client_finished->accepting_client_finished(true);
    begin();
    const auto rc = Server
        ? turtle_tls_accept(tls, greet ? reinterpret_cast<const unsigned char *>(sad1.data()) :
                                        nullptr, greet ? sad1.size() : 0)
        : turtle_tls_connect(tls);
    if (end_ == Endpoint::handshake_complete && rc == TURTLE_TLS_OK)
      interval_.stop();
    const uint64_t hs_ns = rc != TURTLE_TLS_OK || !interval_.measured() ? 0
        : end_ == Endpoint::handshake_complete ? interval_.evidence().end
        : monotonic_ns();
    accepting_session_ = accepting_greeting_ = false;
    if (client_finished)
      client_finished->accepting_client_finished(false);
    check(rc);
    if (invalid_report_ || (greeting_accepted_ && greeting_accepted_ != sad1.size()))
      throw Outcome{AttemptStatus::failed, "invalid_bridge_report"};
    validate_session();
    log("handshake_complete", "", {}, {}, hs_ns);
  }

  void send(turtle_tls *tls, string_view left, const char *message,
            bool primary_end) {
    while (!left.empty()) {
      log("write_attempt", message, left);
      errno = 0;
      const auto n = turtle_app_send(tls,
                                    reinterpret_cast<const unsigned char *>(left.data()),
                                    left.size());
      if (n > 0 && static_cast<size_t>(n) == left.size() && primary_end)
        interval_.stop();
      if (n <= 0)
        io_failure("tls_app_write");
      if (static_cast<size_t>(n) > left.size())
        throw Outcome{AttemptStatus::failed, "invalid_write_length"};
      log("write_accepted", message, left.substr(0, n));
      left.remove_prefix(n);
    }
  }

  void receive(turtle_tls *tls, string_view first, const char *message,
               string_view second = {}) {
    std::array<char, sad1.size() + sad2.size()> bytes{};
    const size_t total = first.size() + second.size();
    size_t have = 0;
    size_t read_call = 0;
    const bool witness = interval_.measured() && end_ == Endpoint::reply_first_read;
    const size_t reply_begin = second.empty() ? 0 : first.size();
    while (have != total) {
      errno = 0;
      // An S2 client's first application read can drive the handshake.
      accepting_session_ = end_ == Endpoint::greeting_full_read;
      begin();
      const auto n = turtle_app_recv(tls,
                                    reinterpret_cast<unsigned char *>(bytes.data() + have),
                                    total - have);
      // Use the same clock reading for the witness and the reply boundary.
      const auto returned = witness && n > 0 ? monotonic_ns() : 0;
      accepting_session_ = false;
      if (n < 0)
        io_failure("tls_app_read");
      if (n == 0)
        throw Outcome{AttemptStatus::failed, "app_unexpected_eof"};
      if (static_cast<size_t>(n) > total - have)
        throw Outcome{AttemptStatus::failed, "invalid_read_length"};
      const auto next = have + static_cast<size_t>(n);
      if (end_ == Endpoint::greeting_full_read && next == total)
        interval_.stop();
      if (witness && have <= reply_begin && next > reply_begin)
        interval_.finish_at(returned);
      const string_view received(bytes.data(), next);
      if (witness)
        ++read_call;
      if (have < first.size()) {
        log("read_return", message,
            received.substr(have, std::min(next, first.size()) - have),
            {read_call, returned, have});
        if (next >= first.size()) {
          auto actual = received.substr(0, first.size());
          if (actual != first)
            throw Outcome{AttemptStatus::failed, "app_payload_mismatch"};
          if (end_ == Endpoint::request_validated)
            interval_.stop();
          log("validated", message, actual);
        }
      }
      if (next > first.size()) {
        const auto offset = std::max(have, first.size());
        log("read_return", "SAD2", received.substr(offset, next - offset),
            {read_call, returned, offset});
        if (next == total) {
          auto actual = received.substr(first.size());
          if (actual != second)
            throw Outcome{AttemptStatus::failed, "app_payload_mismatch"};
          log("validated", "SAD2", actual);
        }
      }
      have = next;
    }
  }

public:
  Trial(char task, bool mutual, Interval &interval)
      : task_(task), mutual_(mutual), interval_(interval),
        end_(endpoint(task, Server)) {}

  bool receipt_session_proved() const noexcept {
    return !invalid_report_ && greeting_accepted_ == sad1.size() && session_ &&
           session_->tls13 == 1 && session_->resumed == 0 &&
           session_->early_data == 0 &&
           (!mutual_ || (session_->peer_cert_present == 1 && session_->peer_verified == 1));
  }

  static void report_session(void *context, const turtle_session_info *info) noexcept {
    auto &t = *static_cast<Trial *>(context);
    if (!t.accepting_session_ || !info || t.session_) {
      t.invalid_report_ = true;
      return;
    }
    for (const int value : {info->tls13, info->resumed, info->early_data,
                            info->peer_cert_present, info->peer_verified})
      if (value < -1 || value > 1) {
        t.invalid_report_ = true;
        return;
      }
    t.session_ = *info;
  }

  static void greeting_written(void *context, const unsigned char *bytes,
                               size_t size) noexcept {
    auto &t = *static_cast<Trial *>(context);
    if (!t.accepting_greeting_ || !bytes || !size ||
        size > sad1.size() - t.greeting_accepted_) {
      t.invalid_report_ = true;
      return;
    }
    const string_view accepted(reinterpret_cast<const char *>(bytes), size);
    if (accepted != sad1.substr(t.greeting_accepted_, size)) {
      t.invalid_report_ = true;
      return;
    }
    t.greeting_accepted_ += size;
    t.log("write_accepted", "SAD1", accepted, {},
          t.interval_.measured() ? monotonic_ns() : 0);
  }

  void run(turtle_tls *tls, TransportTrace *client_finished) {
    const auto [request, greeting, reply] = turtle::submission::task_shape(task_);
    if (end_ == Endpoint::greeting_full_read)
      receive(tls, sad1, "SAD1");
    handshake(tls, Server && greeting, client_finished);
    if constexpr (Server) {
      if (request)
        receive(tls, cad, "CAD");
      if (reply)
        send(tls, sad2, "SAD2", end_ == Endpoint::reply_write_accepted);
    } else {
      if (request)
        send(tls, cad, "CAD", end_ == Endpoint::request_write_accepted);
      if (reply) {
        if (greeting)
          receive(tls, sad1, "SAD1", sad2);
        else
          receive(tls, sad2, "SAD2");
      }
    }
    if (!app_log_complete_)
      throw Outcome{AttemptStatus::failed, "app_log_overflow"};
  }

  // Inspect callback validity after detach and TLS destruction. Do not
  // override an earlier, attributable native failure with a later callback.
  Outcome final_outcome(Outcome outcome) const noexcept {
    if (outcome.passed() && invalid_report_)
      return {AttemptStatus::failed, "invalid_bridge_report"};
    return outcome;
  }

  TrialEvidence evidence() const noexcept {
    return {app_,
            session_.value_or(turtle_session_info{-1, -1, -1, -1, -1, 0}),
            greeting_accepted_ == sad1.size() && !invalid_report_};
  }
};

} // namespace turtle::submission
