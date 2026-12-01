#include "controller/case_run.hpp"
#include <algorithm>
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

int run(int argc, char **argv) {
  if (argc < 11 || argc > 13) throw std::runtime_error("internal job: expected build, output, role, scenario, auth, warmups, samples, credentials, RTT, loss and optional timeout in ms and consecutive timeout limit");
  const auto timeout_ms = argc >= 12 ? number<unsigned>(argv[11]) : 65000u;
  const auto max_timeouts = argc == 13 ? number<unsigned>(argv[12]) : 3u;
  evidence(timeout_ms >= 1 && timeout_ms <= std::numeric_limits<int>::max(), "invalid attempt timeout in ms");
  evidence(max_timeouts >= 1 && max_timeouts <= 100000, "invalid consecutive timeout limit");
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
  CaseOptions options{build, root, credentials, libraries(build), profile, warm, samples,
                      max_timeouts, std::chrono::milliseconds(timeout_ms), rtt, loss};
  std::ofstream cases(root / "cases.csv"), results(root / "results.csv");
  write_row(cases, case_columns);
  write_row(results, result_columns);
  const CaseRunner run_case(std::move(options), cases, results);
  bool ok = true;
  for (const auto &auth : auths) for (const auto &scenario : scenarios) for (const auto &role : roles)
    if (!run_case({auth, scenario, role})) ok = false;
  cases.close();
  results.close();
  evidence(cases && results, "could not finish run CSV files");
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
