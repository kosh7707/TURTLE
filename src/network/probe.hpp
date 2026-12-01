#pragma once

#include <charconv>
#include <cmath>
#include <locale>
#include <sstream>
#include <string>
#include <string_view>

namespace turtle::submission::network_detail {

struct Probe {
  enum class Status { failed, no_replies, available };
  double rtt_avg_ms = 0;
  unsigned replies = 0;
  Status status = Status::failed;
};

inline Probe parse_probe(int code, const std::string &text) {
  if (code != 0 && code != 1)
    return {};
  constexpr std::string_view transmitted = " packets transmitted, ";
  Probe p;
  bool have_counts = false, have_rtt = false;
  std::istringstream output(text);
  for (std::string line; std::getline(output, line);) {
    if (const auto field = line.find(transmitted); field != std::string::npos) {
      int sent = 0, received = 0;
      std::string tokens;
      std::istringstream count(line);
      if (have_counts || !(count >> sent) || sent <= 0 ||
          !std::getline(count, tokens) || !tokens.starts_with(transmitted))
        return {};
      std::istringstream replies(line.substr(field + transmitted.size()));
      if (!(replies >> received >> tokens) || received < 0 || received > sent)
        return {};
      if (tokens == "packets" && !(replies >> tokens))
        return {};
      if (tokens != "received," || !std::getline(replies, tokens))
        return {};
      const auto loss_end = tokens.find("% packet loss");
      if (loss_end == std::string::npos || !loss_end)
        return {};
      const auto loss_start = tokens.find_last_of(" \t,", loss_end - 1) + 1;
      double loss = 0;
      const auto end = tokens.data() + loss_end;
      const auto [last, err] = std::from_chars(tokens.data() + loss_start, end, loss);
      if (err != std::errc{} || last != end || !std::isfinite(loss) || loss < 0 || loss > 100)
        return {};
      p.replies = static_cast<unsigned>(received);
      have_counts = true;
      continue;
    }
    const std::string_view row(line);
    const bool iputils = row.starts_with("rtt min/avg/max/mdev = ");
    const bool inetutils = row.starts_with("round-trip min/avg/max/stddev = ");
    if (!iputils && !inetutils && !row.starts_with("round-trip min/avg/max = "))
      continue;
    if (!have_counts || have_rtt)
      return {};
    std::istringstream timing(line.substr(line.find(" = ") + 3));
    timing.imbue(std::locale::classic());
    double min = 0, max = 0, deviation = 0;
    char slash1 = 0, slash2 = 0, slash3 = 0;
    if (!(timing >> min >> slash1 >> p.rtt_avg_ms >> slash2 >> max) ||
        slash1 != '/' || slash2 != '/' || !std::isfinite(min) || !std::isfinite(max) ||
        !std::isfinite(p.rtt_avg_ms) || min < 0 || min > p.rtt_avg_ms || p.rtt_avg_ms > max)
      return {};
    if ((iputils || inetutils) &&
        (!(timing >> slash3 >> deviation) || slash3 != '/' ||
         !std::isfinite(deviation) || deviation < 0))
      return {};
    std::string unit;
    if (!(timing >> unit))
      return {};
    if (iputils && unit == "ms,") {
      int pipe = 0;
      if (!(timing >> unit >> pipe) || unit != "pipe" || pipe <= 0)
        return {};
    } else if (unit != "ms") {
      return {};
    }
    if (timing >> unit)
      return {};
    have_rtt = true;
  }
  if (!have_counts)
    return {};
  if (p.replies == 0 && !have_rtt && code == 1)
    p.status = Probe::Status::no_replies;
  else if (p.replies > 0 && have_rtt)
    p.status = Probe::Status::available;
  return p;
}

} // namespace turtle::submission::network_detail
