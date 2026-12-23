#pragma once

#include "controller/result.hpp"
#include "controller/role_process.hpp"

namespace turtle::submission {

class PeerCleanupExpired final : public std::runtime_error {
public:
  PeerCleanupExpired() : std::runtime_error("peer did not finish before cleanup cutoff") {}
};

class Exchange {
  ExchangeReport report_;

  bool early_terminal(size_t side, ControlReply reply) {
    if (!terminal_reply(reply))
      return false;
    report_.terminal[side] = reply;
    return true;
  }

  bool await_armed(RoleProcess::Pending pending, Clock::time_point until) {
    const auto roles = pending;
    for (size_t n = 0; n < roles.size(); ++n) {
      const auto [side, word] = RoleProcess::next_reply(pending, until);
      const auto reply = parse_reply(word);
      if (early_terminal(side, reply))
        return false;
      if ((reply != ControlReply::armed && reply != ControlReply::setup_retry) || report_.armed[side])
        throw std::runtime_error("invalid preparation reply");
      report_.armed[side] = true;
      report_.setup_retry |= (reply == ControlReply::setup_retry);
      // Do not stop reading this role while its peer is still preparing.
      pending[side] = roles[side];
    }
    return true;
  }

  bool ready_to_release(const RoleProcess::Pending &roles) {
    std::exception_ptr unreadable;
    for (size_t side = 0; side < roles.size(); ++side) {
      if (!roles[side])
        continue;
      try {
        const auto reply = roles[side]->queued_reply();
        if (reply && !early_terminal(side, parse_reply(*reply)))
          throw std::runtime_error("invalid role response before the task was released");
      } catch (const std::runtime_error &) {
        // A queued partial line must not hide the other role's native error.
        if (!unreadable)
          unreadable = std::current_exception();
      }
    }
    if (std::any_of(report_.terminal.begin(), report_.terminal.end(), terminal_reply))
      return false;
    if (unreadable)
      std::rethrow_exception(unreadable);
    return true;
  }

  void await_terminal(RoleProcess::Pending pending, Clock::time_point until,
                      const auto &confirm_native_error) {
    const auto attempt_deadline = until;
    const auto next_reply = [&] {
      try {
        return RoleProcess::next_reply(pending, until);
      } catch (const RoleDeadlineExpired &) {
        if (until < attempt_deadline)
          throw PeerCleanupExpired{};
        throw;
      }
    };
    for (size_t n = 0; n < pending.size(); ++n) {
      const auto [side, word] = next_reply();
      const auto reply = parse_reply(word);
      if (!terminal_reply(reply))
        throw std::runtime_error("invalid completion reply");
      report_.terminal[side] = reply;
      if (native_error_reply(reply)) {
        report_.native[side] = confirm_native_error(side);
        // An unconfirmed word must not cut short the peer's attempt.
        if (report_.native[side]->failure)
          until = std::min(until, shutdown_deadline());
      }
    }
  }

public:
  const ExchangeReport &report() const noexcept { return report_; }

  void run(RoleProcess &client, RoleProcess &server, const std::string &id,
           Clock::time_point until, const auto &confirm_native_error) {
    const RoleProcess::Pending roles{&client, &server};
    server.send("RUN " + id, until);
    client.send("RUN " + id, until);
    if (!await_armed(roles, until) || !ready_to_release(roles))
      return;
    if (report_.setup_retry) {
      server.send("ABORT_SETUP", until);
      client.send("ABORT_SETUP", until);
      await_terminal(roles, until, confirm_native_error);
      return;
    }

    server.send("GO", until);
    // Only the client is still waiting for release. The server may already
    // have completed legitimately; a queued client reply violates the phase.
    if (!ready_to_release({&client, nullptr}))
      return;
    client.send("GO", until);
    report_.released = true;
    await_terminal(roles, until, confirm_native_error);
  }
};

} // namespace turtle::submission
