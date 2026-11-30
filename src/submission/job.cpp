#include "submission/case_rows.hpp"
#include "submission/children.hpp"
#include <algorithm>
#include <array>
#include <cmath>
#include <iostream>
#include <limits>
#include <string_view>
#include <sys/stat.h>

namespace {
using namespace turtle::submission;
using std::string;

void issue_credentials(const fs::path &build, const fs::path &dir) {
  const pid_t parent = getpid();
  pid_t pid = fork();
  syscheck(pid >= 0, "start certificate issuer");
  if (!pid) {
    try {
      own_parent(parent);
      syscheck(setpgid(0,0) == 0, "isolate certificate issuer");
      syscheck(close_range(3, ~0U, 0) == 0, "close inherited descriptors");
      signal(SIGTERM, SIG_DFL); signal(SIGINT, SIG_DFL);
      exec_args({(build / "runtime/turtle-issue-test-leaves.sh").string(),dir.string()});
    } catch (const std::exception &e) { std::fprintf(stderr, "%s\n", e.what()); }
    _exit(126);
  }
  // The child also calls setpgid before exec, so both sides of the fork race
  // agree on ownership. A stop never targets our caller's process group.
  setpgid(pid,pid);
  int status = 0;
  auto until = startup_deadline();
  for (;;) {
    auto child = waitpid(pid, &status, WNOHANG);
    if (child == pid) break;
    if (child < 0 && errno != EINTR) syscheck(false, "wait for certificate issuer");
    if (interrupted || Clock::now() >= until) {
      kill(-pid, SIGKILL); kill(pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
      check_stop();
      throw std::runtime_error("certificate issuer timed out");
    }
    usleep(10000);
  }
  check_stop();
  evidence(WIFEXITED(status) && WEXITSTATUS(status) == 0, "test certificate generation failed");
}
Fields select(const string &arg, const string &all, const Fields &options) {
  if (arg == all) return options;
  evidence(std::find(options.begin(),options.end(),arg) != options.end(), "invalid selector: " + arg);
  return {arg};
}
string connection_id() {
  std::ifstream in("/proc/sys/kernel/random/uuid");
  string id;
  evidence(bool(in >> id) && id.size() == 36 && id.find_first_not_of("0123456789abcdef-") == id.npos,
           "could not allocate connection ID");
  return id;
}
std::vector<fs::path> libraries(const fs::path &build) {
  std::ifstream in(build / "expected-libs.txt");
  string prefix = fs::canonical(build / "prefix").string() + "/";
  std::vector<fs::path> paths;
  for (string s; std::getline(in,s);) {
    auto path = fs::canonical(s);
    evidence(path.string().starts_with(prefix), "link record points outside submitted prefix");
    paths.push_back(path);
  }
  evidence(in.eof() && !paths.empty(), "missing submitted library link records");
  return paths;
}

enum class Purpose { warmup, sample };

struct Attempt {
  bool task_complete, pair_reusable;
  bool warmup_succeeded() const { return task_complete && pair_reusable; }
};

// Only the controller's control-socket boundary deals with wire spellings.
enum class Reply { absent, invalid, armed, done, native_error, metrics_error, task_evidence_error };

Reply parse_reply(std::string_view word) {
  if (word == "ARMED") return Reply::armed;
  if (word == "DONE") return Reply::done;
  if (word == "ERROR") return Reply::native_error;
  if (word == "METRICS_ERROR") return Reply::metrics_error;
  if (word == "EVIDENCE_ERROR") return Reply::task_evidence_error;
  return Reply::invalid;
}

class Exchange {
  std::array<Reply, 2> terminal_{Reply::absent, Reply::absent};
  bool released_ = false;

  static bool publication_failed(Reply reply) {
    return reply == Reply::task_evidence_error || reply == Reply::metrics_error;
  }
  bool received(Reply reply) const {
    return terminal_[0] == reply || terminal_[1] == reply;
  }

  bool early_terminal(size_t side, Reply reply) {
    if (reply != Reply::native_error && reply != Reply::done)
      return false;
    terminal_[side] = reply;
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
      evidence(reply == Reply::armed && !armed[side], "invalid preparation reply");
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
        evidence(!reply || early_terminal(side, parse_reply(*reply)),
                 "invalid role response before the task was released");
      } catch (const std::runtime_error &) {
        // A queued partial line must not hide the other role's native error.
        if (!unreadable)
          unreadable = std::current_exception();
      }
    }
    if (native_error() || received(Reply::done))
      return false;
    if (unreadable)
      std::rethrow_exception(unreadable);
    return true;
  }

  void await_terminal(RoleProcess::Pending pending, Clock::time_point until) {
    for (size_t n = 0; n < pending.size(); ++n) {
      const auto [side, word] = RoleProcess::next_reply(pending, until);
      const auto reply = parse_reply(word);
      evidence(reply == Reply::done || reply == Reply::native_error || publication_failed(reply),
               "invalid completion reply");
      terminal_[side] = reply;
      // Only a native error starts cleanup grace; evidence failures do not.
      if (reply == Reply::native_error) until = std::min(until, shutdown_deadline());
    }
  }

public:
  enum class Outcome { native_error, premature_done, missing_task_evidence, assess_evidence };

  bool native_error() const { return received(Reply::native_error); }
  bool released() const { return released_; }
  bool synchronized() const { return released_ && !received(Reply::absent); }

  string publication_issue() const {
    const bool client = publication_failed(terminal_[0]), server = publication_failed(terminal_[1]);
    if (!client && !server) return {};
    return string("role evidence publication failed: ") +
           (client && server ? "client and server" : client ? "client" : "server");
  }

  Outcome run(RoleProcess &client, RoleProcess &server, const string &id, Clock::time_point until) {
    const RoleProcess::Pending roles{&client, &server};
    server.send("RUN " + id, until);
    client.send("RUN " + id, until);
    const auto prep_outcome = [&] {
      return native_error() ? Outcome::native_error : Outcome::premature_done;
    };
    if (!await_armed(roles, until) || !ready_to_release(roles))
      return prep_outcome();

    server.send("GO", until);
    // The server may now legitimately finish before we send GO to the client.
    // Only inspect the still-unreleased socket; this detects queued bytes, not
    // the send time of a reply racing the release itself.
    if (!ready_to_release({&client, nullptr}))
      return prep_outcome();
    client.send("GO", until);
    released_ = true;
    await_terminal(roles, until);
    if (native_error()) return Outcome::native_error;
    if (received(Reply::task_evidence_error)) return Outcome::missing_task_evidence;
    return Outcome::assess_evidence;
  }
  Result failure_result(const fs::path &dir, const string &id) const {
    bool confirmed = false;
    const auto record = [&](size_t i, const char *side) -> Record {
      const auto reply = terminal_[i];
      if (reply == Reply::absent) return {{"status","not_reported"},{"reason",""}};
      if (publication_failed(reply))
        return {{"status","unverified"},{"reason","evidence publication failed"}};
      try {
        auto r = read_role(dir / (id + "." + side + ".csv"));
        evidence((r.at("status") == "passed") == (reply == Reply::done), "role result contradicts control reply");
        (void)r.at("reason");
        if (reply == Reply::native_error) confirmed = true;
        return r;
      } catch (const std::exception &e) { return {{"status","unverified"},{"reason",e.what()}}; }
    };
    auto client = record(0,"client"), server = record(1,"server");
    auto result = failed_roles(client,server);
    if (!confirmed) result.state = "insufficient_evidence";
    return result;
  }
};

bool network_verified(const Network &link) {
  return link.sample_counter_status() == "available" && link.probes_valid();
}

struct Run {
  fs::path build, root, credentials;
  unsigned warmups, repetitions;
  std::chrono::milliseconds timeout;
  double rtt, loss;
  std::vector<fs::path> libs;
  std::ofstream cases, results;

  Run(fs::path b, fs::path r, fs::path cred, unsigned w, unsigned n,
      std::chrono::milliseconds budget, double delay, double drop)
      : build(std::move(b)), root(std::move(r)), credentials(std::move(cred)), warmups(w), repetitions(n),
        timeout(budget), rtt(delay), loss(drop), libs(libraries(build)), cases(root / "cases.csv"), results(root / "results.csv") {
    write_row(cases,{"auth","scenario","measured_role","state","requested_samples","attempted_samples","task_successes",
                     "verified_samples","wall_samples","cycle_samples","reason","case_dir","timeout_ms","timed_out_samples"});
    write_row(results,result_columns);
  }
  Fields args(bool server, const Case &c, const fs::path &dir) const {
    string name = server ? "server" : "client";
    return {(build / "bin" / name).string(),Network::server_ip,"4433",dir.string(),
            name == c.role ? "measured" : "peer",c.scenario,c.auth,credentials.string()};
  }
  Attempt attempt(const Case &c, const fs::path &path, CaseRows &rows, RoleProcess &client,
                  RoleProcess &server, Purpose purpose, unsigned i) const {
    check_stop();
    const auto id = connection_id();
    const auto client_pid = client.pid(), server_pid = server.pid();
    Exchange exchange;
    Result row;
    try {
      // One deadline, not a fresh allowance per role, socket operation or phase.
      switch (exchange.run(client, server, id, Clock::now() + timeout)) {
      case Exchange::Outcome::native_error:
        break; // Read any failure evidence after reaping an unsynchronized pair.
      case Exchange::Outcome::premature_done:
        row.task_success = "0";
        row.reason = "roles reported success before the task was released";
        break;
      case Exchange::Outcome::missing_task_evidence:
        row.reason = exchange.publication_issue();
        break;
      case Exchange::Outcome::assess_evidence:
        row = assess(c, root / path, id, build, libs, client_pid, server_pid,
                     exchange.publication_issue());
        break;
      }
    } catch (const RoleDeadlineExpired &) {
      if (exchange.native_error()) row.reason = "peer did not finish before cleanup cutoff";
      else {
        row.state = "timeout"; row.task_success = "0";
        row.reason = exchange.released() ? "attempt_deadline_exceeded:completion" : "attempt_deadline_exceeded:preparation";
      }
    } catch (const std::exception &e) {
      row.state = "failed"; row.reason = e.what();
    }
    const bool reusable = exchange.synchronized();
    if (!reusable) {
      // A timed-out or partially prepared pair may have a late connection in
      // its listener. Reap it before closing the counter window; never retry it.
      client.terminate(); server.terminate();
    }
    if (exchange.native_error()) {
      auto native = exchange.failure_result(root/path,id);
      if (!row.reason.empty()) native.reason += "; peer_cleanup:" + row.reason;
      row = std::move(native);
    }
    rows.append({c.auth,c.scenario,c.role,purpose == Purpose::warmup ? "warmup" : "sample",std::to_string(i),id,row.state,
                 row.task_success,row.wall,row.wall_status,row.cycles,row.pmu_status,row.pmu_reason,row.reason,
                 row.start,row.end,row.end_event,std::to_string(client_pid),std::to_string(server_pid),
                 path.string(),(path/"client.stderr").string(),(path/"server.stderr").string(),""});
    check_stop();
    return {row.task_success == "1", reusable};
  }

  void run_sample_window(Network &link, const Case &c, const fs::path &path, CaseRows &rows,
                         RoleProcess &client, RoleProcess &server, Attempt &last, bool &network_ok) const {
    link.begin_samples();
    if (link.sample_counter_status() != "incomplete") {
      network_ok = network_verified(link);
      return;
    }
    const auto finish_window = [&] {
      link.finish_samples();
      network_ok = network_verified(link);
    };
    try {
      // A task may fail without desynchronizing the roles. Only warmups
      // require task success as well as a reusable pair to continue.
      for (unsigned i = 1; i <= repetitions && last.pair_reusable; ++i)
        last = attempt(c, path, rows, client, server, Purpose::sample, i);
    } catch (...) {
      if (!interrupted) finish_window();
      throw;
    }
    finish_window();
  }

  bool run_case(const Case &c) {
    const auto path = fs::path("runs") / c.name(), dir = root / path;
    fs::create_directories(dir);
    Summary summary;
    CaseRows rows(dir);
    bool network_ok = false;
    try {
      Network link(dir,rtt,loss,&interrupted);
      RoleProcess server(link,true,args(true,c,dir),dir / "server.stderr");
      server.expect("READY",startup_deadline());
      RoleProcess client(link,false,args(false,c,dir),dir / "client.stderr");
      client.expect("READY",startup_deadline());
      Attempt last{true,true};
      for (unsigned i = 1; i <= warmups && last.warmup_succeeded(); ++i)
        last = attempt(c, path, rows, client, server, Purpose::warmup, i);
      if (last.warmup_succeeded()) {
        run_sample_window(link, c, path, rows, client, server, last, network_ok);
        if (!network_ok) summary.issue("insufficient_evidence","network observation incomplete; see network.csv and network.log");
      }
      if (last.pair_reusable) { client.finish(); server.finish(); }
    } catch (const std::exception &e) {
      summary.state = "failed"; summary.reason = e.what();
    }
    rows.publish(results,summary,network_ok);
    write_row(cases,{c.auth,c.scenario,c.role,summary.state,std::to_string(repetitions),std::to_string(summary.attempted),
                     std::to_string(summary.successes),std::to_string(summary.verified),std::to_string(summary.wall),
                     std::to_string(summary.cycles),summary.reason,path.string(),std::to_string(timeout.count()),
                     std::to_string(summary.timed_out)});
    cases.flush(); evidence(bool(cases), "could not flush case summary");
    std::cout << c.name() << ": " << summary.state;
    if (!summary.reason.empty()) std::cout << " (" << summary.reason << ')';
    std::cout << std::endl;
    check_stop();
    return summary.state == "passed";
  }
};
int run(int argc, char **argv) {
  if (argc != 11 && argc != 12) throw std::runtime_error("internal job: expected build, output, role, scenario, auth, warmups, attempts, credentials, RTT, loss and optional timeout in ms");
  const auto timeout_ms = argc == 12 ? number<unsigned>(argv[11]) : 65000u;
  evidence(timeout_ms >= 1 && timeout_ms <= std::numeric_limits<int>::max(), "invalid attempt timeout in ms");
  const auto build = fs::canonical(argv[1]), root = fs::canonical(argv[2]);
  auto roles = select(argv[3],"both",{"client","server"}), scenarios = select(argv[4],"all",{"S0","S1","S2","S3","S4"}),
       auths = select(argv[5],"both",{"server","mtls"});
  auto warm = number<unsigned>(argv[6]), samples = number<unsigned>(argv[7]);
  auto rtt = number<double>(argv[9]), loss = number<double>(argv[10]);
  evidence(warm >= 1 && samples >= 1 && warm <= 100000 && samples <= 100000 &&
           std::isfinite(rtt) && rtt >= 0 && rtt <= 10000 && std::isfinite(loss) && loss >= 0 && loss <= 100,
           "invalid run conditions");
  fs::path credentials = argv[8];
  if (credentials.empty()) { credentials = root / "credentials"; issue_credentials(build,credentials); }
  credentials = fs::canonical(credentials);
  for (auto name : {"ca.crt","server.crt","server.key"})
    evidence(fs::is_regular_file(credentials/name),string("missing credential: ") + name);
  if (auths.size() > 1 || auths.front() == "mtls")
    for (auto name : {"client.crt","client.key"})
      evidence(fs::is_regular_file(credentials/name),string("missing mutual TLS credential: ") + name);
  const char *receipt = std::getenv("TURTLE_BUILD_ID");
  string digest = receipt ? receipt : "";
  evidence(digest.empty() || (digest.size() == 64 && digest.find_first_not_of("0123456789abcdef") == digest.npos),
           "invalid build receipt identity");
  std::ofstream info(root / "build.csv");
  write_row(info,{"build_dir","receipt_sha256","link_evidence","client_map","server_map"});
  write_row(info,{build.string(),digest,(build/"link-evidence.txt").string(),
                  (build/"client.map").string(),(build/"server.map").string()});
  info.close(); evidence(bool(info), "could not write build association");
  Run job(build,root,credentials,warm,samples,std::chrono::milliseconds(timeout_ms),rtt,loss);
  bool ok = true;
  for (const auto &auth : auths) for (const auto &scenario : scenarios) for (const auto &role : roles)
    if (!job.run_case({auth,scenario,role})) ok = false;
  job.cases.close(); job.results.close();
  evidence(job.cases && job.results, "could not finish run CSV files");
  return ok ? 0 : 1;
}
}
int main(int argc, char **argv) {
  using namespace turtle::submission;
  umask(0077);
  struct sigaction act{}; act.sa_handler = stop; sigemptyset(&act.sa_mask);
  if (sigaction(SIGTERM,&act,nullptr) || sigaction(SIGINT,&act,nullptr) || signal(SIGPIPE,SIG_IGN) == SIG_ERR) return 1;
  try { return run(argc,argv); }
  catch (const std::exception &e) {
    std::cerr << "TURTLE: " << e.what() << '\n';
    return interrupted ? 128 + interrupted : 1;
  }
}
