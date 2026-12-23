#include "network/network.hpp"
#include "network/namespace.hpp"
#include "network/netem.hpp"
#include "network/probe.hpp"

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
  return parse_probe(result.code, result.output);
}

unsigned requested_initcwnd() {
  const char *raw = std::getenv("TURTLE_INITCWND");
  if (!raw || !*raw)
    return 10;
  unsigned value = 0;
  const auto *end = raw + std::strlen(raw);
  const auto [ptr, err] = std::from_chars(raw, end, value);
  require(err == std::errc{} && ptr == end && value >= 1 && value <= 1000,
          "invalid TURTLE_INITCWND (expected integer 1..1000)");
  return value;
}

std::optional<unsigned> requested_pcap_snaplen() {
  const char *raw = std::getenv("TURTLE_PCAP_SNAPLEN");
  if (!raw || !*raw)
    return std::nullopt;
  unsigned value = 0;
  const auto *end = raw + std::strlen(raw);
  const auto [ptr, err] = std::from_chars(raw, end, value);
  require(err == std::errc{} && ptr == end && value <= 65535,
          "invalid TURTLE_PCAP_SNAPLEN (expected integer 0..65535)");
  return value;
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
  unsigned initcwnd = 10;
  std::optional<unsigned> pcap_snaplen;
  pid_t pcap_pid = -1;

  State(const std::filesystem::path &path, double rtt, double loss, Stop cancel)
      : dir(path), requested_rtt_ms(rtt), requested_loss_pct(loss), stop(cancel),
        initcwnd(requested_initcwnd()), pcap_snaplen(requested_pcap_snaplen()) {
    require(std::isfinite(rtt) && rtt >= 0 && rtt <= 10000,
            "additional RTT must be between 0 and 10000 ms");
    require(std::isfinite(loss) && loss >= 0 && loss <= 100,
            "packet loss must be between 0 and 100 percent");
    delay_ns = std::llround(rtt * 500000.0);
    ns[0] = new_namespace(stop);
    ns[1] = new_namespace(stop);
  }

  ~State() { stop_pcap(true); }

  void start_pcap() {
    if (!pcap_snaplen || pcap_pid > 0)
      return;
    const auto pcap_file = (dir / "turt0.pcap").string();
    const auto log_file = dir / "tcpdump.log";
    const auto snap = std::to_string(*pcap_snaplen);
    const auto owner = getpid();
    const int log_fd = open(log_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    check(log_fd >= 0, "open tcpdump log");
    Fd err_out(log_fd);
    const pid_t pid = fork();
    check(pid >= 0, "fork tcpdump helper");
    if (pid == 0) {
      if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != owner)
        _exit(125);
      signal(SIGTERM, SIG_DFL);
      signal(SIGINT, SIG_DFL);
      const int devnull = open("/dev/null", O_RDWR);
      if (devnull < 0 || dup2(devnull, STDIN_FILENO) < 0 || dup2(devnull, STDOUT_FILENO) < 0 ||
          dup2(err_out.get(), STDERR_FILENO) < 0)
        _exit(125);
      if (devnull > 2)
        close(devnull);
      try {
        enter_namespace(ns[0].get());
      } catch (...) {
        _exit(125);
      }
      setenv("LC_ALL", "C", 1);
      setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);
      execlp("tcpdump", "tcpdump", "-i", device, "--immediate-mode", "-nn", "-U",
             "-s", snap.c_str(), "-Z", "root", "-w", pcap_file.c_str(),
             static_cast<char *>(nullptr));
      _exit(125);
    }
    pcap_pid = pid;
    err_out.reset();
    const auto deadline = Clock::now() + 5s;
    for (;;) {
      int status = 0;
      const auto w = waitpid(pcap_pid, &status, WNOHANG);
      require(w == 0, "tcpdump exited before listening on turt0");
      std::ifstream in(log_file);
      std::ostringstream text;
      text << in.rdbuf();
      if (text.str().find("listening on") != std::string::npos)
        return;
      require(Clock::now() < deadline, "timed out waiting for tcpdump startup");
      std::this_thread::sleep_for(15ms);
    }
  }

  void stop_pcap(bool force = false) noexcept {
    if (pcap_pid <= 0)
      return;
    if (!force)
      std::this_thread::sleep_for(120ms);
    kill(pcap_pid, force ? SIGKILL : SIGINT);
    const auto deadline = Clock::now() + 3s;
    int status = 0;
    while (Clock::now() < deadline) {
      const auto w = waitpid(pcap_pid, &status, WNOHANG);
      if (w == pcap_pid || (w < 0 && errno == ECHILD)) {
        pcap_pid = -1;
        return;
      }
      std::this_thread::sleep_for(10ms);
    }
    kill(pcap_pid, SIGKILL);
    while (waitpid(pcap_pid, &status, 0) < 0 && errno == EINTR) {}
    pcap_pid = -1;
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
    run(stop, fd, {"sysctl", "-q", "-w", "net.ipv4.tcp_no_metrics_save=1"});
    run(stop, fd, {"ip", "-4", "addr", "add", std::string(addresses[i]) + "/30",
                   "dev", device});
    run(stop, fd, {"tc", "qdisc", "add", "dev", device, "root", "handle", "1:", "netem",
             "limit", std::to_string(queue_limit), "delay",
             std::to_string(s.delay_ns) + "ns", "loss", "random", decimal(loss_pct) + "%"});
    run(stop, fd, {"ip", "link", "set", "dev", device, "gso_max_segs", "1", "addrgenmode", "none", "up"});
    run(stop, fd, {"ip", "-4", "route", "change", "192.0.2.0/30", "dev", device,
                   "proto", "kernel", "scope", "link", "src", addresses[i],
                   "initcwnd", std::to_string(s.initcwnd)});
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
    const auto routes = run(stop, fd, {"ip", "-4", "route", "show", "dev", device});
    require(routes.find("initcwnd " + std::to_string(s.initcwnd)) != std::string::npos,
            "route initcwnd readback mismatch");
    log << (i == 0 ? "client" : "server") << " net:[" << ns_info.st_ino
        << "], TSO/GSO/GRO disabled, gso_max_segs=1, tcp_no_metrics_save=1, initcwnd="
        << s.initcwnd << "\n"
        << run(stop, fd, {"ip", "-d", "link", "show", "dev", device})
        << run(stop, fd, {"ip", "-4", "-o", "addr", "show", "dev", device})
        << routes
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

bool Network::probes_observed() const noexcept {
  return std::all_of(state_->probes.begin(), state_->probes.end(), [](const Probe &p) {
    return p.status != Probe::Status::failed;
  });
}

WindowStart Network::begin_samples() {
  auto &s = *state_;
  require(s.counter_status == CounterStatus::not_started, "sample window already started");
  try {
    s.before = s.drain();
    s.start_pcap();
    s.counter_status = CounterStatus::incomplete;
  } catch (const std::runtime_error &e) {
    s.stop_pcap(true);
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
      s.stop_pcap(false);
      s.counter_status = CounterStatus::available;
      for (unsigned i = 0; i < s.ns.size(); ++i) {
        if (s.after[i].sent < s.before[i].sent || s.after[i].drops < s.before[i].drops) {
          s.counter_status = CounterStatus::counter_reset_or_wrap;
          s.log("netem packet counters moved backwards");
        }
      }
    } catch (const std::runtime_error &e) {
      s.stop_pcap(true);
      s.log(e.what());
      s.counter_status = CounterStatus::end_snapshot_failed;
    }
    s.save();
  }
  const bool verified = s.counter_status == CounterStatus::available && probes_observed();
  return verified ? WindowVerdict::verified : WindowVerdict::unverified;
}

} // namespace turtle::submission
