#pragma once
#include <string_view>

namespace turtle::submission {

// The bridge retains ordinary stdin/stdout/stderr.
inline constexpr int role_control_fd = 3;

enum class ControlReply {
  absent, invalid, ready, armed, setup_retry, done, native_error, metrics_error,
  task_evidence_error, native_publication_error
};

struct ReplyWord {
  ControlReply reply;
  std::string_view word;
};

inline constexpr ReplyWord reply_words[] = {
    {ControlReply::ready, "READY"}, {ControlReply::armed, "ARMED"},
    {ControlReply::setup_retry, "SETUP_RETRY"},
    {ControlReply::done, "DONE"}, {ControlReply::native_error, "ERROR"},
    {ControlReply::metrics_error, "METRICS_ERROR"},
    {ControlReply::task_evidence_error, "EVIDENCE_ERROR"},
    {ControlReply::native_publication_error, "ERROR_EVIDENCE"},
};

constexpr bool native_error_reply(ControlReply reply) noexcept {
  return reply == ControlReply::native_error || reply == ControlReply::native_publication_error;
}

constexpr bool publication_error_reply(ControlReply reply) noexcept {
  return reply == ControlReply::metrics_error || reply == ControlReply::task_evidence_error ||
         reply == ControlReply::native_publication_error;
}

constexpr bool terminal_reply(ControlReply reply) noexcept {
  return reply == ControlReply::done || native_error_reply(reply) || publication_error_reply(reply);
}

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
