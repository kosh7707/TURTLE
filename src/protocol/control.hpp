#pragma once
#include <string_view>

namespace turtle::submission {

// The bridge retains ordinary stdin/stdout/stderr.
inline constexpr int role_control_fd = 3;

enum class ControlReply {
  absent, invalid, ready, armed, done, native_error, metrics_error, task_evidence_error
};

struct ReplyWord {
  ControlReply reply;
  std::string_view word;
};

inline constexpr ReplyWord reply_words[] = {
    {ControlReply::ready, "READY"}, {ControlReply::armed, "ARMED"},
    {ControlReply::done, "DONE"}, {ControlReply::native_error, "ERROR"},
    {ControlReply::metrics_error, "METRICS_ERROR"},
    {ControlReply::task_evidence_error, "EVIDENCE_ERROR"},
};

constexpr std::string_view name(ControlReply reply) noexcept {
  for (const auto &entry : reply_words)
    if (reply == entry.reply)
      return entry.word;
  return {};
}

constexpr ControlReply parse_reply(std::string_view word) noexcept {
  for (const auto &entry : reply_words)
    if (word == entry.word)
      return entry.reply;
  return ControlReply::invalid;
}

} // namespace turtle::submission
