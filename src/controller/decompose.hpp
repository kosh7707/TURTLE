#pragma once

#include "benchmark/task.hpp"
#include "controller/assessment.hpp"
#include "evidence/csv.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <locale>
#include <map>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>

namespace turtle::submission {

struct StageRow {
  std::string auth, task, role, cid;
  uint64_t attempt = 0;
  uint64_t f1_ns = 0, f2_ns = 0, f3_ns = 0, app_ns = 0, wall_ns = 0;
  uint64_t f1_bytes = 0, f2_bytes = 0, f3_bytes = 0;
};

inline StageRow decompose_connection(const fs::path &root, const Record &row) {
  const auto &auth = row.at("auth");
  const auto &task = row.at("task");
  const auto &role = row.at("measured_role");
  const auto &cid = row.at("connection_id");
  const auto attempt = number<uint64_t>(row.at("attempt"));
  const auto case_dir = root / row.at("case_dir");
  const auto t_start = number<uint64_t>(row.at("start_ns"));
  const auto t_end = number<uint64_t>(row.at("end_ns"));
  const auto wall = number<uint64_t>(row.at("wall_ns"));
  evidence(t_end >= t_start && t_end - t_start == wall, "wall_ns mismatch during stage decomposition");

  uint64_t t_hs = 0, t_greet = 0;
  bool have_hs = false, have_greet = false;
  {
    CsvInput app_in(case_dir / (cid + "." + role + ".app.csv"));
    Record ar;
    while (app_in.next(ar)) {
      const auto &ev = ar.at("event");
      const auto &msg = ar.at("message");
      const auto &ev_ns = ar.at("event_ns");
      if (ev == "handshake_complete") {
        evidence(!have_hs && !ev_ns.empty(), "missing or duplicate handshake_complete event_ns");
        t_hs = number<uint64_t>(ev_ns);
        have_hs = true;
      } else if (ev == "write_accepted" && msg == "SAD1" && !ev_ns.empty()) {
        t_greet = number<uint64_t>(ev_ns);
        have_greet = true;
      }
    }
  }
  evidence(have_hs, "missing handshake_complete row in application log");

  struct TrCall {
    bool sent;
    uint64_t start, end, bytes;
  };
  std::vector<TrCall> tr;
  {
    CsvInput tr_in(case_dir / (cid + "." + role + ".transport.csv"));
    Record tr_row;
    while (tr_in.next(tr_row)) {
      const auto res = number<int64_t>(tr_row.at("result"));
      if (res <= 0)
        continue;
      tr.push_back({tr_row.at("direction") == "send",
                    number<uint64_t>(tr_row.at("start_ns")),
                    number<uint64_t>(tr_row.at("end_ns")),
                    static_cast<uint64_t>(res)});
    }
  }

  uint64_t f1 = 0, f2 = 0, f3 = 0, app = 0;
  uint64_t f1_bytes = 0, f2_bytes = 0, f3_bytes = 0;

  if (role == "client") {
    size_t first_recv = 0;
    while (first_recv < tr.size() && tr[first_recv].sent)
      ++first_recv;
    evidence(first_recv > 0 && first_recv < tr.size(), "client missing CH send before F2 recv");
    const uint64_t f1_end = tr[first_recv - 1].end;
    for (size_t i = 0; i < first_recv; ++i)
      if (tr[i].sent)
        f1_bytes += tr[i].bytes;

    if (task != "S2") {
      evidence((task != "S0" || t_hs == t_end) && t_hs <= t_end, "client handshake_complete ordering violation");
      std::vector<TrCall> hs_tr;
      for (size_t i = first_recv; i < tr.size(); ++i)
        if (tr[i].end <= t_hs)
          hs_tr.push_back(tr[i]);
      size_t last_f2 = hs_tr.size();
      for (size_t i = 0; i < hs_tr.size(); ++i)
        if (!hs_tr[i].sent)
          last_f2 = i;
      evidence(last_f2 < hs_tr.size(), "client missing F2 recv");
      const uint64_t f2_end = hs_tr[last_f2].end;
      bool has_f3_send = false;
      for (size_t i = 0; i <= last_f2; ++i)
        if (!hs_tr[i].sent)
          f2_bytes += hs_tr[i].bytes;
      for (size_t i = last_f2 + 1; i < hs_tr.size(); ++i) {
        if (hs_tr[i].sent) {
          has_f3_send = true;
          f3_bytes += hs_tr[i].bytes;
        }
      }
      evidence(has_f3_send, "client missing F3 send before handshake_complete");
      evidence(f1_end >= t_start && f2_end >= f1_end && t_hs >= f2_end, "client stage monotonic violation");
      f1 = f1_end - t_start;
      f2 = f2_end - f1_end;
      f3 = t_hs - f2_end;
      app = (task == "S0") ? 0 : (t_end - t_hs);
    } else {
      std::vector<TrCall> timed_tr;
      for (size_t i = first_recv; i < tr.size(); ++i)
        if (tr[i].end <= t_end)
          timed_tr.push_back(tr[i]);
      size_t last_f3_send = timed_tr.size();
      for (size_t i = 0; i < timed_tr.size(); ++i)
        if (timed_tr[i].sent)
          last_f3_send = i;
      evidence(last_f3_send < timed_tr.size(), "client S2 missing F3 send");
      const uint64_t f3_end = timed_tr[last_f3_send].end;
      bool has_sad1_recv = false;
      for (size_t i = last_f3_send + 1; i < timed_tr.size(); ++i)
        if (!timed_tr[i].sent)
          has_sad1_recv = true;
      evidence(has_sad1_recv, "client S2 missing SAD1 recv after F3 send");
      size_t first_f3_send = last_f3_send;
      while (first_f3_send > 0 && timed_tr[first_f3_send - 1].sent)
        --first_f3_send;
      evidence(first_f3_send > 0 && !timed_tr[first_f3_send - 1].sent, "client S2 missing F2 recv before F3");
      const uint64_t f2_end = timed_tr[first_f3_send - 1].end;
      for (size_t i = 0; i < first_f3_send; ++i)
        if (!timed_tr[i].sent)
          f2_bytes += timed_tr[i].bytes;
      for (size_t i = first_f3_send; i <= last_f3_send; ++i)
        if (timed_tr[i].sent)
          f3_bytes += timed_tr[i].bytes;
      evidence(f1_end >= t_start && f2_end >= f1_end && f3_end >= f2_end && t_end >= f3_end,
               "client S2 stage monotonic violation");
      f1 = f1_end - t_start;
      f2 = f2_end - f1_end;
      f3 = f3_end - f2_end;
      app = t_end - f3_end;
    }
  } else {
    size_t first_send = 0;
    while (first_send < tr.size() && !tr[first_send].sent)
      ++first_send;
    evidence(first_send > 0 && first_send < tr.size(), "server missing CH recv before F2 send");
    const uint64_t f1_end = tr[first_send - 1].end;
    for (size_t i = 0; i < first_send; ++i)
      if (!tr[i].sent)
        f1_bytes += tr[i].bytes;

    if (task == "S0" || task == "S1" || task == "S3") {
      evidence((task != "S0" || t_hs == t_end) && t_hs <= t_end, "server handshake_complete ordering violation");
      size_t next_recv = first_send;
      while (next_recv < tr.size() && tr[next_recv].sent)
        ++next_recv;
      evidence(next_recv > first_send && next_recv < tr.size(), "server missing F2 send before F3 recv");
      const uint64_t f2_end = tr[next_recv - 1].end;
      for (size_t i = first_send; i < next_recv; ++i)
        f2_bytes += tr[i].bytes;
      for (size_t i = next_recv; i < tr.size(); ++i)
        if (!tr[i].sent && tr[i].end <= t_hs)
          f3_bytes += tr[i].bytes;
      evidence(f1_end >= t_start && f2_end >= f1_end && t_hs >= f2_end, "server stage monotonic violation");
      f1 = f1_end - t_start;
      f2 = f2_end - f1_end;
      f3 = t_hs - f2_end;
      app = (task == "S0") ? 0 : (t_end - t_hs);
    } else {
      constexpr uint64_t expected_sad1_record = sad1.size() + 22;
      evidence(have_greet, "server S2/S4 missing SAD1 write_accepted timestamp");
      std::vector<TrCall> pre_greet;
      for (size_t i = first_send; i < tr.size(); ++i)
        if (tr[i].sent && tr[i].end <= t_greet)
          pre_greet.push_back(tr[i]);
      evidence(pre_greet.size() >= 2, "server S2/S4 expected separate F2 and SAD1 sends");
      const auto &sad1_send = pre_greet.back();
      evidence(sad1_send.bytes == expected_sad1_record, "unexpected encrypted SAD1 record length");
      const uint64_t f2_end = pre_greet[pre_greet.size() - 2].end;
      const uint64_t sad1_end = sad1_send.end;
      for (size_t i = 0; i + 1 < pre_greet.size(); ++i)
        f2_bytes += pre_greet[i].bytes;
      evidence(f1_end >= t_start && f2_end >= f1_end && sad1_end >= f2_end,
               "server pre-greeting stage monotonic violation");
      f1 = f1_end - t_start;
      f2 = f2_end - f1_end;
      const uint64_t sad1_dur = sad1_end - f2_end;
      if (task == "S2") {
        evidence(t_end >= sad1_end, "server S2 cf_transport_receive preceded SAD1 send");
        for (size_t i = first_send; i < tr.size(); ++i)
          if (!tr[i].sent && tr[i].end <= t_end)
            f3_bytes += tr[i].bytes;
        f3 = t_end - sad1_end;
        app = sad1_dur;
      } else {
        evidence(t_hs >= sad1_end && t_hs <= t_end, "server S4 handshake_complete ordering violation");
        for (size_t i = first_send; i < tr.size(); ++i)
          if (!tr[i].sent && tr[i].end <= t_hs)
            f3_bytes += tr[i].bytes;
        f3 = t_hs - sad1_end;
        app = sad1_dur + (t_end - t_hs);
      }
    }
  }

  evidence(f1 + f2 + f3 + app == wall, "stage sum identity violation (F1 + F2 + F3 + App != wall_ns)");
  return {auth, task, role, cid, attempt, f1, f2, f3, app, wall, f1_bytes, f2_bytes, f3_bytes};
}

inline std::string format_fixed(double v, int digits) {
  std::ostringstream out;
  out.imbue(std::locale::classic());
  out << std::fixed << std::setprecision(digits) << v;
  return out.str();
}

inline double median_sorted(const std::vector<double> &s) {
  const size_t n = s.size();
  return (n % 2 == 1) ? s[n / 2] : 0.5 * (s[n / 2 - 1] + s[n / 2]);
}

inline void write_stage_decomposition(const fs::path &root) {
  const Fields stage_cols{
      "auth", "task", "measured_role", "attempt", "connection_id",
      "f1_ns", "f2_ns", "f3_ns", "app_ns", "wall_ns", "f1_bytes", "f2_bytes", "f3_bytes"};
  const Fields summary_cols{
      "auth", "task", "measured_role", "samples",
      "f1_median_ms", "f2_median_ms", "f3_median_ms", "app_median_ms", "total_median_ms",
      "f1_p5_ms", "f2_p5_ms", "f3_p5_ms", "app_p5_ms", "total_p5_ms",
      "f1_delayed_pct", "f2_delayed_pct", "f3_delayed_pct", "app_delayed_pct", "total_delayed_pct"};

  std::ofstream stages_out(root / "stages.csv");
  std::ofstream summary_out(root / "stage_summary.csv");
  write_row(stages_out, stage_cols);
  write_row(summary_out, summary_cols);

  if (!transport_hooks_enabled())
    return;

  using Key = std::tuple<std::string, std::string, std::string>;
  std::map<Key, std::vector<std::array<double, 5>>> grouped;

  CsvInput res_in(root / "results.csv");
  Record row;
  while (res_in.next(row)) {
    if (row.at("purpose") != "sample" || row.at("state") != "passed")
      continue;
    if (row.at("profile_status") == "not_checked")
      continue;
    const auto d = decompose_connection(root, row);
    write_row(stages_out, {
        d.auth, d.task, d.role, std::to_string(d.attempt), d.cid,
        std::to_string(d.f1_ns), std::to_string(d.f2_ns), std::to_string(d.f3_ns),
        std::to_string(d.app_ns), std::to_string(d.wall_ns),
        std::to_string(d.f1_bytes), std::to_string(d.f2_bytes), std::to_string(d.f3_bytes)});
    grouped[{d.auth, d.task, d.role}].push_back({
        d.f1_ns / 1e6, d.f2_ns / 1e6, d.f3_ns / 1e6, d.app_ns / 1e6, d.wall_ns / 1e6});
  }

  for (const auto &[key, samples] : grouped) {
    const auto &[auth, task, role] = key;
    const size_t n = samples.size();
    std::array<std::string, 5> meds, p5s, dels;
    for (size_t col = 0; col < 5; ++col) {
      std::vector<double> vals;
      vals.reserve(n);
      for (const auto &s : samples)
        vals.push_back(s[col]);
      std::sort(vals.begin(), vals.end());
      const double med = median_sorted(vals);
      const double p5 = vals[static_cast<size_t>(0.05 * static_cast<double>(n))];
      size_t delayed = 0;
      for (const double v : vals)
        if (v - p5 >= 5.0)
          ++delayed;
      meds[col] = format_fixed(med, 3);
      p5s[col] = format_fixed(p5, 3);
      dels[col] = format_fixed(100.0 * static_cast<double>(delayed) / static_cast<double>(n), 2);
    }
    write_row(summary_out, {
        auth, task, role, std::to_string(n),
        meds[0], meds[1], meds[2], meds[3], meds[4],
        p5s[0], p5s[1], p5s[2], p5s[3], p5s[4],
        dels[0], dels[1], dels[2], dels[3], dels[4]});
  }
  stages_out.close();
  summary_out.close();
  evidence(stages_out && summary_out, "could not finish stage decomposition CSV files");
}

} // namespace turtle::submission
