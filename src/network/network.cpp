#include "network/network.hpp"
#include "network/namespace.hpp"
#include "network/netem.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <locale>
#include <sstream>
#include <sys/stat.h>

namespace turtle::submission {
using namespace network_detail;

namespace {
std::string decimal(double number, int places = 10) {
  std::ostringstream out;
  out.imbue(std::locale::classic());
  out << std::fixed << std::setprecision(places) << number;
  return out.str();
}

std::string number(double value) {
  char buffer[40];
  const auto converted =
      std::to_chars(std::begin(buffer), std::end(buffer), value);
  require(converted.ec == std::errc{}, "number does not fit in CSV");
  return {buffer, converted.ptr};
}

enum class CounterStatus {
  not_started, incomplete, available, start_snapshot_failed, end_snapshot_failed, counter_reset_or_wrap
};

const char *name(CounterStatus status) {
  switch (status) {
  case CounterStatus::not_started: return "not_started";
  case CounterStatus::incomplete: return "incomplete";
  case CounterStatus::available: return "available";
  case CounterStatus::start_snapshot_failed: return "start_snapshot_failed";
  case CounterStatus::end_snapshot_failed: return "end_snapshot_failed";
  case CounterStatus::counter_reset_or_wrap: return "counter_reset_or_wrap";
  }
  return "";
}

struct Probe {
  enum class Status { failed, no_replies, available };
  double rtt_avg_ms = 0;
  unsigned replies = 0;
  Status status = Status::failed;
};

const char *name(Probe::Status status) {
  switch (status) {
  case Probe::Status::failed: return "probe_failed";
  case Probe::Status::no_replies: return "no_replies";
  case Probe::Status::available: return "available";
  }
  return "";
}

Probe probe(Stop stop, int ns, const char *remote, double rtt_ms, std::ostream &log) {
  const auto wait = static_cast<int>(std::ceil(rtt_ms / 1000)) + 1;
  const auto result = command(stop, ns, {"ping", "-n", "-q", "-c", "3", "-i", "0.2",
                                   "-W", std::to_string(wait), "-w",
                                   std::to_string(wait + 2), remote},
                              std::chrono::seconds(wait + 4));
  log << "ping " << remote << " (exit " << result.code << ")\n" << result.output;
  Probe p;
  const auto field = result.output.find(" packets transmitted, ");
  if (field == std::string::npos)
    return p;
  std::istringstream counts(result.output.substr(field + std::strlen(" packets transmitted, ")));
  std::string received;
  if (!(counts >> p.replies >> received) || received != "received,")
    return p;
  if (p.replies == 0 && result.code == 1) {
    p.status = Probe::Status::no_replies;
    return p;
  }
  const auto timing = result.output.find("min/avg/max/");
  if (p.replies == 0 || timing == std::string::npos || result.code > 1 || result.code < 0)
    return p;
  const auto assignment = result.output.find(" = ", timing);
  if (assignment == std::string::npos)
    return p;
  std::istringstream rtt(result.output.substr(assignment + 3));
  rtt.imbue(std::locale::classic());
  double min = 0;
  char slash = 0;
  if ((rtt >> min >> slash >> p.rtt_avg_ms) && slash == '/' &&
      std::isfinite(p.rtt_avg_ms) && p.rtt_avg_ms >= 0)
    p.status = Probe::Status::available;
  return p;
}

} // namespace

struct Network::State {
  std::filesystem::path dir;
  double requested_rtt_ms, requested_loss_pct;
  Stop stop;
  std::int64_t delay_ns;
  std::array<Fd, 2> ns;
  std::array<Qdisc, 2> applied{}, before{}, after{};
  std::array<Probe, 2> probes{};
  CounterStatus counter_status = CounterStatus::not_started;

  State(const std::filesystem::path &path, double rtt, double loss, Stop cancel)
      : dir(path), requested_rtt_ms(rtt), requested_loss_pct(loss), stop(cancel) {
    require(std::isfinite(rtt) && rtt >= 0 && rtt <= 10000,
            "additional RTT must be between 0 and 10000 ms");
    require(std::isfinite(loss) && loss >= 0 && loss <= 100,
            "packet loss must be between 0 and 100 percent");
    delay_ns = std::llround(rtt * 500000.0);
    ns[0] = new_namespace(stop);
    ns[1] = new_namespace(stop);
  }

  std::array<Qdisc, 2> readback() const {
    return {snapshot(stop, ns[0].get(), delay_ns, requested_loss_pct),
            snapshot(stop, ns[1].get(), delay_ns, requested_loss_pct)};
  }

  void log(const std::string &message) const {
    std::ofstream out(dir / "network.log", std::ios::app);
    out << message << '\n';
  }

  void save() const {
    const auto partial = dir / "network.csv.partial";
    std::ofstream out(partial);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.imbue(std::locale::classic());
    out << "direction,requested_rtt_ms,requested_loss_pct,applied_delay_ms,"
           "applied_loss_pct,observed_rtt_avg_ms,rtt_replies,sample_sent_packets,"
           "sample_dropped_packets,rtt_status,sample_counter_status\n";
    for (unsigned i = 0; i < ns.size(); ++i) {
      const auto &p = probes[i];
      const auto &q = applied[i];
      out << (i ? "server_to_client" : "client_to_server") << ','
          << number(requested_rtt_ms) << ',' << number(requested_loss_pct) << ','
          << number(q.delay_ns / 1000000.0) << ','
          << number(q.loss * 100.0 / max_probability) << ',';
      if (p.status == Probe::Status::available)
        out << number(p.rtt_avg_ms);
      out << ',';
      if (p.status != Probe::Status::failed)
        out << p.replies;
      out << ',';
      if (counter_status == CounterStatus::available)
        out << after[i].sent - before[i].sent << ',' << after[i].drops - before[i].drops;
      else
        out << ',';
      out << ',' << name(p.status) << ',' << name(counter_status) << '\n';
    }
    out.close();
    std::filesystem::rename(partial, dir / "network.csv");
  }

  // Don't charge packets still queued from warm-up to the measured interval.
  // A queue that never drains is missing counter evidence, not zero drops.
  std::array<Qdisc, 2> drain() const {
    // Delayed data and its ACK can still be draining across both directions.
    // This is an evidence guard outside the connection attempt, not its timeout.
    const auto deadline = Clock::now() + 2s + 8 * std::chrono::nanoseconds(delay_ns);
    do {
      auto current = readback();
      if (!current[0].backlog_packets && !current[1].backlog_packets)
        return current;
      std::this_thread::sleep_for(10ms);
    } while (Clock::now() < deadline);
    throw std::runtime_error("veth qdisc did not drain before counter snapshot");
  }
};

Network::Network(const std::filesystem::path &case_dir, double additional_rtt_ms,
                 double loss_pct, Stop stop)
    : state_(std::make_unique<State>(case_dir, additional_rtt_ms, loss_pct, stop)) {
  auto &s = *state_;
  const int client = s.ns[0].get(), server = s.ns[1].get();
  run(stop, client, {"ip", "link", "add", "dev", device, "type", "veth", "peer", "name",
               peer_device, "netns", "/proc/self/fd/" + std::to_string(server)}, server);
  run(stop, server, {"ip", "link", "set", "dev", peer_device, "name", device});
  const std::array addresses{client_ip, server_ip};
  const std::array macs{prepare_device(stop, client), prepare_device(stop, server)};
  for (unsigned i = 0; i < s.ns.size(); ++i) {
    const int fd = s.ns[i].get();
    run(stop, fd, {"ip", "-4", "addr", "add", std::string(addresses[i]) + "/30",
                   "dev", device});
    run(stop, fd, {"tc", "qdisc", "add", "dev", device, "root", "handle", "1:", "netem",
             "limit", std::to_string(queue_limit), "delay",
             std::to_string(s.delay_ns) + "ns", "loss", "random", decimal(loss_pct) + "%"});
    run(stop, fd, {"ip", "link", "set", "dev", device, "addrgenmode", "none", "up"});
    // A private static link has no neighbor discovery workload; in particular,
    // the first ping must not measure ARP retries as if they were path RTT.
    run(stop, fd, {"ip", "-4", "neigh", "replace", addresses[1 - i], "lladdr",
                   macs[1 - i], "nud", "permanent", "dev", device});
  }
  s.applied = s.readback();
  std::ofstream log(s.dir / "network.log");
  log.exceptions(std::ios::badbit | std::ios::failbit);
  for (unsigned i = 0; i < s.ns.size(); ++i) {
    struct stat ns_info{};
    const int fd = s.ns[i].get();
    check(fstat(fd, &ns_info) == 0, "identify private network namespace");
    log << (i == 0 ? "client" : "server") << " net:[" << ns_info.st_ino
        << "], TSO/GSO/GRO disabled\n"
        << run(stop, fd, {"ip", "-d", "link", "show", "dev", device})
        << run(stop, fd, {"ip", "-4", "-o", "addr", "show", "dev", device})
        << run(stop, fd, {"ip", "-4", "neigh", "show", "dev", device});
  }
  for (unsigned i = 0; i < s.ns.size(); ++i)
    try {
      s.probes[i] = probe(stop, s.ns[i].get(), i == 0 ? server_ip : client_ip,
                          additional_rtt_ms, log);
    } catch (const std::runtime_error &e) {
      check_stop(stop);
      log << "RTT probe unavailable: " << e.what() << '\n';
    }
  log.close();
  s.save();
}

Network::~Network() = default;

void Network::enter(bool server) const {
  enter_role_namespace(state_->ns[server].get());
}

WindowStart Network::begin_samples() {
  auto &s = *state_;
  require(s.counter_status == CounterStatus::not_started, "sample window already started");
  try {
    s.before = s.drain();
    s.counter_status = CounterStatus::incomplete;
  } catch (const std::runtime_error &e) {
    s.log(e.what());
    s.counter_status = CounterStatus::start_snapshot_failed;
  }
  s.save();
  return s.counter_status == CounterStatus::incomplete ? WindowStart::opened : WindowStart::not_opened;
}

WindowVerdict Network::finish_samples() {
  auto &s = *state_;
  if (s.counter_status == CounterStatus::incomplete) {
    try {
      s.after = s.drain();
      s.counter_status = CounterStatus::available;
      for (unsigned i = 0; i < s.ns.size(); ++i) {
        if (s.after[i].sent < s.before[i].sent || s.after[i].drops < s.before[i].drops) {
          s.counter_status = CounterStatus::counter_reset_or_wrap;
          s.log("netem packet counters moved backwards");
        }
      }
    } catch (const std::runtime_error &e) {
      s.log(e.what());
      s.counter_status = CounterStatus::end_snapshot_failed;
    }
    s.save();
  }
  const bool verified = s.counter_status == CounterStatus::available &&
                        std::all_of(s.probes.begin(), s.probes.end(), [](const Probe &p) {
                          return p.status != Probe::Status::failed;
                        });
  return verified ? WindowVerdict::verified : WindowVerdict::unverified;
}

} // namespace turtle::submission
