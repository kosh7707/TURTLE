#pragma once
#include "platform/fd.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <vector>

namespace turtle::submission {
using Fields = std::vector<std::string>;
using Record = std::map<std::string, std::string>;

inline constexpr char role_receipt_header[] =
    "status,reason,pid,tcp_nodelay,local_port,remote_port,wall_ns,wall_status,start_ns,"
    "end_ns,end_event,cycles,pmu_status,pmu_reason,pmu_enabled_ns,pmu_running_ns,"
    "tls13,resumed,early_data,peer_cert_present,peer_verified,server_first,transport_status,cf_record_end,"
    "peer_signature_scheme,client_key_shares,negotiated_group,negotiated_suite,hrr,selected_psk,offered_psk";

// Role records contain one physical line per row. Quotes/commas in a reason
// are escaped; line breaks are reserved for record boundaries.
inline void write_row(std::ostream &out, const Fields &fields) {
  for (size_t i = 0; i < fields.size(); ++i) {
    if (i) out.put(',');
    const auto &s = fields[i];
    const bool quote = s.find_first_of(",\"") != s.npos;
    if (quote) out.put('"');
    for (char ch : s) {
      if (ch == '"') out.put('"');
      out.put(ch == '\n' || ch == '\r' ? ' ' : ch);
    }
    if (quote) out.put('"');
  }
  out << '\n';
  if (!out) throw std::runtime_error("could not write CSV");
}
inline Fields split_row(const std::string &s) {
  Fields row;
  size_t i = 0;
  for (;;) {
    std::string value;
    if (i < s.size() && s[i] == '"') {
      ++i;
      for (;;) {
        if (i == s.size()) throw std::runtime_error("unterminated quoted CSV field");
        char ch = s[i++];
        if (ch != '"') { value += ch; continue; }
        if (i == s.size() || s[i] != '"') break;
        ++i; value += '"';
      }
    } else {
      while (i < s.size() && s[i] != ',') {
        if (s[i] == '"') throw std::runtime_error("unexpected quote in CSV");
        value += s[i++];
      }
    }
    row.push_back(std::move(value));
    if (i == s.size()) return row;
    if (s[i++] != ',') throw std::runtime_error("invalid CSV separator");
  }
}
inline Fields csv_header(std::istream &in, const std::string &label) {
  std::string line;
  if (!std::getline(in, line))
    throw std::runtime_error("missing CSV header: " + label);
  return split_row(line);
}

inline bool csv_record(std::istream &in, const std::string &label,
                       const Fields &header, Record &row) {
  std::string line;
  if (!std::getline(in, line)) {
    if (!in.eof() || in.bad()) throw std::runtime_error("CSV read failed: " + label);
    return false;
  }
  if (in.eof()) throw std::runtime_error("incomplete CSV row: " + label);
  auto values = split_row(line);
  if (values.size() != header.size()) throw std::runtime_error("wrong CSV column count: " + label);
  row.clear();
  for (size_t i = 0; i < values.size(); ++i)
    if (!row.emplace(header[i], std::move(values[i])).second)
      throw std::runtime_error("duplicate CSV column: " + label);
  return true;
}

class CsvInput {
  std::ifstream in_;
  std::string label_;
  Fields header_;

  static std::ifstream open_regular(const std::filesystem::path &path) {
    // Application/transport transcripts and the private spool are streamed
    // from the role/job's output directory; do not follow stable special files.
    std::error_code error;
    if (!std::filesystem::is_regular_file(path, error))
      throw std::runtime_error("CSV is not a regular file: " + path.filename().string());
    return std::ifstream(path);
  }

public:
  explicit CsvInput(const std::filesystem::path &path)
      : in_(open_regular(path)), label_(path.filename().string()), header_(csv_header(in_, label_)) {}
  bool next(Record &row) { return csv_record(in_, label_, header_, row); }
};

inline Record read_role(const std::filesystem::path &path) {
  // Role terminal receipts may be inspected while the peer's deadline is
  // running. Check the opened object and cap the read before decoding.
  Fd file(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW));
  const auto label = path.filename().string();
  if (file.get() < 0)
    throw std::runtime_error("could not open role receipt: " + label);
  struct stat info{};
  if (fstat(file.get(), &info) != 0 || !S_ISREG(info.st_mode))
    throw std::runtime_error("role receipt is not a regular file: " + label);

  std::array<char, 8192> bytes;
  size_t size = 0;
  while (size < bytes.size()) {
    const auto count = read(file.get(), bytes.data() + size, bytes.size() - size);
    if (count < 0 && errno == EINTR)
      continue;
    if (count < 0)
      throw std::runtime_error("could not read role receipt: " + label);
    if (count == 0)
      break;
    size += static_cast<size_t>(count);
  }
  if (size == bytes.size())
    throw std::runtime_error("role receipt exceeds bound: " + label);
  std::istringstream in(std::string(bytes.data(), size));
  const auto header = csv_header(in, label);
  Record row, extra;
  if (!csv_record(in, label, header, row) || csv_record(in, label, header, extra))
    throw std::runtime_error("expected one role row: " + label);

  // Order does not affect decoding. Every canonical name must appear once
  // (csv_record rejects duplicates); surplus/replacement columns are invalid.
  static const Fields expected = split_row(role_receipt_header);
  if (row.size() != expected.size() ||
      !std::all_of(expected.begin(), expected.end(), [&](const auto &key) { return row.contains(key); }))
    throw std::runtime_error("wrong role receipt columns: " + label);
  return row;
}

template<class T> inline T number(std::string_view s) {
  T value{};
  auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), value);
  if (s.empty() || err != std::errc{} || end != s.data() + s.size())
    throw std::runtime_error("invalid numeric value: " + std::string(s));
  return value;
}
} // namespace turtle::submission
