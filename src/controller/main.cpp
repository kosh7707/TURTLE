#include "controller/assessment.hpp"
#include "controller/case_results.hpp"
#include "controller/exchange.hpp"
#include <algorithm>
#include <array>
#include <cmath>
#include <iostream>
#include <limits>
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

struct Attempt {
  bool task_complete, pair_reusable;
  bool warmup_succeeded() const { return task_complete && pair_reusable; }
};

struct Run {
  fs::path build, root, credentials;
  unsigned warmups, repetitions;
  std::chrono::milliseconds timeout;
  double rtt, loss;
  Profile profile;
  std::vector<fs::path> libs;
  std::ofstream cases, results;

  Run(fs::path b, fs::path r, fs::path cred, unsigned w, unsigned n,
      std::chrono::milliseconds budget, double delay, double drop, Profile requested)
      : build(std::move(b)), root(std::move(r)), credentials(std::move(cred)), warmups(w), repetitions(n),
        timeout(budget), rtt(delay), loss(drop), profile(requested), libs(libraries(build)),
        cases(root / "cases.csv"), results(root / "results.csv") {
    write_row(cases,append_fields({"auth","scenario","measured_role","state","requested_samples","attempted_samples","task_successes",
                     "verified_samples","wall_samples","cycle_samples","reason","case_dir","timeout_ms","timed_out_samples"},
                     requested_profile_columns));
    write_row(results,result_columns);
  }
  Fields args(bool server, const Case &c, const fs::path &dir) const {
    string name = server ? "server" : "client";
    return {(build / "bin" / name).string(),Network::server_ip,"4433",dir.string(),
            name == c.role ? "measured" : "peer",c.scenario,c.auth,credentials.string(),
            std::to_string(profile.group),std::to_string(profile.signature),std::to_string(profile.suite)};
  }
  Attempt attempt(const Case &c, const fs::path &path, CaseRows &rows, RoleProcess &client,
                  RoleProcess &server, Purpose purpose, unsigned i) const {
    check_stop();
    const auto id = connection_id();
    const auto client_pid = client.pid(), server_pid = server.pid();
    const auto dir = root / path;
    const std::array pids{client_pid, server_pid};
    const auto confirm_native_error = [&](size_t side) {
      return verify_native_error(dir, id, side, pids[side]);
    };
    Exchange exchange;
    Result row;
    const auto deadline = Clock::now() + timeout;
    try {
      // One deadline, not a fresh allowance per role, socket operation or phase.
      exchange.run(client, server, id, deadline, confirm_native_error);
    } catch (const RoleDeadlineExpired &) {
      row.state = AttemptState::timeout;
      row.task = TaskProof::rejected;
      row.reason = exchange.report().released ? "attempt_deadline_exceeded:completion"
                                              : "attempt_deadline_exceeded:preparation";
    } catch (const std::exception &e) {
      row.state = AttemptState::failed;
      row.reason = e.what();
    }

    const auto &report = exchange.report();
    const bool reusable = report.synchronized();
    if (!reusable) {
      // Reap an unsynchronized pair before reading failure evidence and
      // closing the sample window. Never make a cold retry.
      client.terminate();
      server.terminate();
    }
    if (row.reason.empty() || report.received(ControlReply::native_error)) {
      auto checked = assess(c, dir, id, build, libs, client_pid, server_pid, report, profile);
      if (!row.reason.empty() && checked.task == TaskProof::unproved) {
        // An unverified ERROR does not erase a controller cutoff or protocol fault.
        row.reason += "; unverified_role:" + checked.reason;
      } else {
        if (!row.reason.empty()) {
          checked.reason += "; peer_cleanup:";
          checked.reason += row.state == AttemptState::timeout
              ? "peer did not finish before cleanup cutoff" : row.reason;
        }
        row = std::move(checked);
      }
    }
    const bool complete = row.task == TaskProof::verified;
    rows.append({purpose, i, id, client_pid, server_pid, std::move(row)});
    check_stop();
    return {complete, reusable};
  }

  void run_sample_window(Network &link, const Case &c, const fs::path &path, CaseRows &rows,
                         RoleProcess &client, RoleProcess &server, Attempt &last,
                         WindowVerdict &network) const {
    if (link.begin_samples() != WindowStart::opened)
      return;
    try {
      // A task may fail without desynchronizing the roles. Only warmups
      // require task success as well as a reusable pair to continue.
      for (unsigned i = 1; i <= repetitions && last.pair_reusable; ++i)
        last = attempt(c, path, rows, client, server, Purpose::sample, i);
    } catch (...) {
      if (!interrupted) network = link.finish_samples();
      throw;
    }
    network = link.finish_samples();
  }

  bool run_case(const Case &c) {
    const auto path = fs::path("runs") / c.name(), dir = root / path;
    fs::create_directories(dir);
    Summary summary;
    CaseRows rows(dir, path, c, profile);
    auto network = WindowVerdict::unverified;
    try {
      Network link(dir,rtt,loss,&interrupted);
      RoleProcess server(link,true,args(true,c,dir),dir / "server.stderr");
      server.expect(ControlReply::ready,startup_deadline());
      RoleProcess client(link,false,args(false,c,dir),dir / "client.stderr");
      client.expect(ControlReply::ready,startup_deadline());
      Attempt last{true,true};
      for (unsigned i = 1; i <= warmups && last.warmup_succeeded(); ++i)
        last = attempt(c, path, rows, client, server, Purpose::warmup, i);
      if (last.warmup_succeeded()) {
        run_sample_window(link, c, path, rows, client, server, last, network);
        if (network == WindowVerdict::unverified)
          summary.issue(AttemptState::insufficient_evidence, "network observation incomplete; see network.csv and network.log");
      }
      if (last.pair_reusable) { client.finish(); server.finish(); }
    } catch (const std::exception &e) {
      summary.state = AttemptState::failed; summary.reason = e.what();
    }
    rows.publish(results,summary,network);
    write_row(cases,append_fields({c.auth,c.scenario,c.role,name(summary.state),std::to_string(repetitions),std::to_string(summary.attempted),
                     std::to_string(summary.successes),std::to_string(summary.verified),std::to_string(summary.wall),
                     std::to_string(summary.cycles),summary.reason,path.string(),std::to_string(timeout.count()),
                     std::to_string(summary.timed_out)}, requested_profile_values(profile)));
    cases.flush(); evidence(bool(cases), "could not flush case summary");
    std::cout << c.name() << ": " << name(summary.state);
    if (!summary.reason.empty()) std::cout << " (" << summary.reason << ')';
    std::cout << std::endl;
    check_stop();
    return summary.state == AttemptState::passed;
  }
};
int run(int argc, char **argv) {
  if (argc != 11 && argc != 12) throw std::runtime_error("internal job: expected build, output, role, scenario, auth, warmups, attempts, credentials, RTT, loss and optional timeout in ms");
  const auto timeout_ms = argc == 12 ? number<unsigned>(argv[11]) : 65000u;
  evidence(timeout_ms >= 1 && timeout_ms <= std::numeric_limits<int>::max(), "invalid attempt timeout in ms");
  const auto build = fs::canonical(argv[1]), root = fs::canonical(argv[2]);
  const auto profile = read_profile(build / "tls-profile");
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
  write_row(info,append_fields({"build_dir","receipt_sha256","link_evidence","client_map","server_map","credentials_dir"},
                               requested_profile_columns));
  write_row(info,append_fields({build.string(),digest,(build/"link-evidence.txt").string(),
                  (build/"client.map").string(),(build/"server.map").string(),credentials.string()},
                  requested_profile_values(profile)));
  info.close(); evidence(bool(info), "could not write build association");
  Run job(build,root,credentials,warm,samples,std::chrono::milliseconds(timeout_ms),rtt,loss,profile);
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
