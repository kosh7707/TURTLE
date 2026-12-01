#pragma once

#include "controller/result.hpp"
#include "controller/role_process.hpp"

namespace turtle::submission {

class Exchange {
  ExchangeReport report_;

  static bool publication_failed(ControlReply reply) {
    return reply == ControlReply::task_evidence_error || reply == ControlReply::metrics_error;
  }
  bool early_terminal(size_t side, ControlReply reply) {
    if (reply != ControlReply::native_error && reply != ControlReply::done)
      return false;
    report_.terminal[side] = reply;
    return true;
  }

  bool await_armed(RoleProcess::Pending pending, Clock::time_point until) {
    const auto roles = pending;
    std::array<bool, 2> armed{};
    for (size_t n = 0; n < roles.size(); ++n) {
      const auto [side, word] = RoleProcess::next_reply(pending, until);
      const auto reply = parse_reply(word);
      if (early_terminal(side, reply))
        return false;
      if (reply != ControlReply::armed || armed[side])
        throw std::runtime_error("invalid preparation reply");
      armed[side] = true;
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
    if (report_.received(ControlReply::native_error) || report_.received(ControlReply::done))
      return false;
    if (unreadable)
      std::rethrow_exception(unreadable);
    return true;
  }

  void await_terminal(RoleProcess::Pending pending, Clock::time_point until,
                      const auto &confirm_native_error) {
    for (size_t n = 0; n < pending.size(); ++n) {
      const auto [side, word] = RoleProcess::next_reply(pending, until);
      const auto reply = parse_reply(word);
      if (reply != ControlReply::done && reply != ControlReply::native_error && !publication_failed(reply))
        throw std::runtime_error("invalid completion reply");
      report_.terminal[side] = reply;
      if (reply == ControlReply::native_error) {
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
