#include "platform/fd.hpp"
#include "protocol/control.hpp"
#include "role/publication.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fcntl.h>
#include <linux/tcp.h>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

namespace {
namespace fs = std::filesystem;
using namespace turtle::submission;
constexpr bool server = TURTLE_SUBMISSION_SERVER == 1;
constexpr const char *role = server ? "server" : "client";

void require(bool ok, const char *what) {
  if (!ok)
    throw std::runtime_error(what);
}

Fd tcp_socket() {
  Fd fd(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
  if (fd.get() < 0)
    io_failure("tcp_socket");
  return fd;
}

sockaddr_in address(const char *host, string_view port) {
  sockaddr_in a{};
  unsigned number = 0;
  const auto end = port.data() + port.size();
  const auto parsed = std::from_chars(port.data(), end, number);
  require(parsed.ec == std::errc{} && parsed.ptr == end && number &&
              number <= 65535,
          "invalid port");
  a.sin_family = AF_INET;
  a.sin_port = htons(static_cast<unsigned short>(number));
  require(inet_pton(AF_INET, host, &a.sin_addr) == 1, "invalid IPv4 address");
  return a;
}

// The controller bounds the entire attempt, including blocked TCP or TLS calls.
// A second, per-syscall timer would cut off a longer selected budget early.
Fd listener(const sockaddr_in &a) {
  auto fd = tcp_socket();
  int enabled = 1;
  if (setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof enabled) != 0)
    io_failure("tcp_set_reuseaddr");
  if (bind(fd.get(), reinterpret_cast<const sockaddr *>(&a), sizeof a) != 0 ||
      listen(fd.get(), 1) != 0)
    io_failure("tcp_listen");
  return fd;
}

[[noreturn]] void connection_failure(const char *operation) {
  throw Outcome{errno == ETIMEDOUT ? AttemptStatus::timeout : AttemptStatus::failed, operation};
}

Fd connect_socket(const sockaddr_in &a, int listening_fd) {
  if constexpr (server) {
    int fd;
    do {
      fd = accept4(listening_fd, nullptr, nullptr, SOCK_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0)
      connection_failure("tcp_accept");
    return Fd(fd);
  } else {
    auto fd = tcp_socket();
    if (connect(fd.get(), reinterpret_cast<const sockaddr *>(&a), sizeof a) != 0)
      connection_failure("tcp_connect");
    return fd;
  }
}

int configure_tcp(int fd, int requested) {
  if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &requested,
                 sizeof requested) != 0)
    io_failure("tcp_set_nodelay");
  int effective = -1;
  socklen_t length = sizeof effective;
  if (getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &effective, &length) != 0 ||
      length != sizeof effective || effective != requested)
    throw Outcome{AttemptStatus::failed, "tcp_verify_nodelay"};
  return effective;
}

enum class TransportCleanliness { clean, setup_retransmitted };

// TCP preparation is outside the timer. A bridge must not use the connected
// descriptor to move TLS work into setup or hook installation, and connections
// whose TCP 3-way handshake suffered SYN/SYN-ACK retransmissions (collapsing
// initial snd_cwnd) must be excluded before t = 0.
TransportCleanliness check_unused_transport(int fd) {
  tcp_info info{};
  socklen_t size = sizeof info;
  int pending = -1;
  if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &size) != 0 ||
      size < offsetof(tcp_info, tcpi_total_retrans) + sizeof info.tcpi_total_retrans ||
      ioctl(fd, TIOCOUTQ, &pending) != 0)
    throw Outcome{AttemptStatus::unavailable, "cannot_verify_clean_transport"};
  // Linux can count the peer's FIN as one received byte without a data segment.
  // TCP_CLOSE_WAIT's TCP_INFO value is not named in <linux/tcp.h>.
  constexpr unsigned tcp_close_wait = 8;
  const bool fin_only = info.tcpi_state == tcp_close_wait &&
                        info.tcpi_bytes_received == 1 && !info.tcpi_data_segs_in;
  if (info.tcpi_data_segs_in || info.tcpi_data_segs_out ||
      (info.tcpi_bytes_received && !fin_only) || pending)
    throw Outcome{AttemptStatus::failed, "payload_before_first_tls_call"};
  if (info.tcpi_total_retrans != 0)
    return TransportCleanliness::setup_retransmitted;
  return TransportCleanliness::clean;
}

unsigned socket_port(int fd, bool local) {
  sockaddr_in a{};
  socklen_t length = sizeof a;
  auto query = local ? getsockname : getpeername;
  if (query(fd, reinterpret_cast<sockaddr *>(&a), &length) != 0 ||
      length != sizeof a || a.sin_family != AF_INET)
    throw Outcome{AttemptStatus::failed, "tcp_endpoint"};
  return ntohs(a.sin_port);
}

void response(ControlReply reply) {
  std::string line(name(reply));
  line += '\n';
  std::string_view pending(line);
  while (!pending.empty()) {
    const auto n = send(role_control_fd, pending.data(), pending.size(), MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR)
      continue;
    require(n > 0, "controller output closed");
    pending.remove_prefix(static_cast<size_t>(n));
  }
}

std::string command() {
  std::string line;
  for (;;) {
    char c;
    const auto n = read(role_control_fd, &c, 1);
    if (n < 0 && errno == EINTR) continue;
    if (n == 0 && line.empty()) return "QUIT";
    require(n == 1 && line.size() < 80, "invalid controller command");
    if (c == '\n') return line;
    line += c;
  }
}

// The supplied table and callback context outlive both this guard and TLS.
class TransportBinding {
  turtle_tls *tls_;
  TransportTrace *trace_ = nullptr;

public:
  explicit TransportBinding(turtle_tls *tls) noexcept : tls_(tls) {}
  TransportBinding(const TransportBinding &) = delete;
  ~TransportBinding() { detach(); }

  void attach(TransportTrace *trace, const turtle_transport_hooks &hooks) {
    // Some adapters can retain a valid table before returning an error.
    trace_ = trace;
    if (trace_) {
      const auto status = turtle_tls_set_hooks(tls_, &hooks);
      if (status != TURTLE_TLS_OK)
        throw Outcome{status == TURTLE_TLS_UNSUPPORTED ? AttemptStatus::unsupported
                                                       : AttemptStatus::failed,
                      "transport_hook_install"};
      trace_->attached();
    }
  }

  void detach() noexcept {
    if (auto *trace = std::exchange(trace_, nullptr)) {
      trace->detaching();
      trace->detached(turtle_tls_set_hooks(tls_, nullptr) == TURTLE_TLS_OK);
    }
  }
};

struct NativeAttempt {
  SocketEvidence socket;
  Outcome outcome;
  bool keep_running = true, maps_expected = false;
};

ControlReply terminal_reply(const NativeAttempt &attempt, const EvidenceWriter::Report &report) {
  using enum ControlReply;
  const bool metrics_available = report.final == Publication::complete &&
                                 (!attempt.maps_expected || report.maps_written);
  if (!attempt.outcome.passed())
    return metrics_available ? native_error : native_publication_error;
  if (report.final == Publication::task_unavailable)
    return task_evidence_error;
  return metrics_available ? done : metrics_error;
}

struct Role {
  sockaddr_in target;
  fs::path output;
  bool measured;
  char task;
  bool mutual;
  std::string ca, cert, key;
  std::uint16_t group, signature, suite;
  int nodelay;
  bool hooks_enabled;
  std::optional<Fd> listening;

  NativeAttempt execute_tls(Trial<server> &trial, TransportTrace *trace,
                            bool collect_receipt, bool unsupported_without_hooks,
                            const EvidenceFiles &files,
                            EvidenceWriter &writer) const {
    const turtle_tls_config cfg{server ? TURTLE_SERVER : TURTLE_CLIENT,
                                mutual ? TURTLE_MUTUAL_AUTH : TURTLE_SERVER_AUTH,
                                ca.c_str(), cert.empty() ? nullptr : cert.c_str(),
                                key.empty() ? nullptr : key.c_str(),
                                server ? (mutual ? "client.turtle.test" : nullptr)
                                       : "localhost",
                                &trial, Trial<server>::report_session,
                                server ? Trial<server>::greeting_written : nullptr,
                                group, signature, suite};
    NativeAttempt result;
    try {
      auto fd = connect_socket(target, listening ? listening->get() : -1);
      result.socket.tcp_nodelay = configure_tcp(fd.get(), nodelay);
      result.socket.local_port = socket_port(fd.get(), true);
      result.socket.remote_port = socket_port(fd.get(), false);
      if (unsupported_without_hooks)
        throw Outcome{AttemptStatus::unsupported, "transport_hooks_disabled"};
      const auto hooks = trace ? trace->hooks() : turtle_transport_hooks{};
      errno = 0;
      std::unique_ptr<turtle_tls, decltype(&turtle_tls_free)> tls(
          turtle_tls_setup(&cfg, fd.get()), turtle_tls_free);
      if (!tls && errno == ENOTSUP)
        throw Outcome{AttemptStatus::unsupported, "tls_profile_unsupported"};
      if (!tls)
        io_failure("tls_setup");

      TransportBinding binding(tls.get());
      binding.attach(trace, hooks);
      const auto cleanliness = check_unused_transport(fd.get());
      response(cleanliness == TransportCleanliness::clean ? ControlReply::armed
                                                          : ControlReply::setup_retry);
      const auto go = command();
      try {
        if (go == "GO") {
          if (cleanliness != TransportCleanliness::clean)
            throw Outcome{AttemptStatus::unavailable, "tcp_setup_retransmitted"};
          trial.run(tls.get(), collect_receipt ? trace : nullptr);
        } else if (go == "ABORT_SETUP") {
          result.outcome = {AttemptStatus::unavailable, "tcp_setup_retransmitted"};
        } else if (go == "ABORT" || go == "QUIT") {
          result.keep_running = go != "QUIT";
          result.outcome = {AttemptStatus::aborted, "controller_abort"};
        } else
          throw Outcome{AttemptStatus::failed, "controller_command"};
      } catch (const Outcome &e) {
        result.outcome = e;
      }
      binding.detach();
      // Close the data path before evidence; the writer can finish maps while
      // a native handle is being freed.
      shutdown(fd.get(), SHUT_RDWR);
      result.maps_expected = true;
      try {
        writer.submit_maps(files, capture_maps());
      } catch (const std::exception &e) {
        files.report(".maps", e.what());
      }
    } catch (const Outcome &e) {
      result.outcome = e;
    }
    return result;
  }

  bool attempt(const std::string &id, EvidenceWriter &writer,
               TransportTrace::Storage &next_trace) const {
    const EvidenceFiles files{(output / (id + "." + role)).string(), id, role};
    const auto boundary = endpoint(task, server);
    Interval interval(measured, boundary);
    Trial<server> trial(task, mutual, interval);
    const bool use_hooks = measured && hooks_enabled;
    const bool unsupported_without_hooks =
        measured && !hooks_enabled && boundary == Endpoint::cf_transport_receive;
    const bool collect_receipt = use_hooks && boundary == Endpoint::cf_transport_receive;
    std::optional<TransportTrace> trace;
    if (use_hooks)
      trace.emplace(collect_receipt ? &interval : nullptr, std::move(next_trace), server);
    auto native = execute_tls(trial, trace ? &*trace : nullptr, collect_receipt,
                              unsupported_without_hooks, files, writer);
    native.outcome = trial.final_outcome(native.outcome);
    if (collect_receipt && native.outcome.passed() && trial.receipt_session_proved())
      trace->prove_client_finished();
    try {
      writer.submit_final(files, {
          trial.evidence(), interval.evidence(),
          trace ? std::optional(std::move(*trace).take_evidence()) : std::nullopt,
          native.outcome, native.socket});
    } catch (const std::exception &e) {
      files.report("final batch", e.what());
    }
    auto report = writer.finish();
    next_trace = std::move(report.trace);
    response(terminal_reply(native, report));
    return native.keep_running;
  }
};

int run(int argc, char **argv) {
  require(fcntl(role_control_fd, F_SETFD, FD_CLOEXEC) == 0, "missing controller channel");
  require(argc == 11, "expected HOST PORT CASE_DIR measured|peer TASK AUTH CREDENTIAL_DIR GROUP SIGNATURE SUITE");
  const auto *setting = std::getenv("TURTLE_TCP_NODELAY");
  const string_view policy = setting ? setting : "on";
  require(policy == "on" || policy == "off", "invalid TCP_NODELAY setting");
  const auto *hooks_setting = std::getenv("TURTLE_TRANSPORT_HOOKS");
  const string_view hooks_policy = hooks_setting ? hooks_setting : "on";
  require(hooks_policy == "on" || hooks_policy == "off", "invalid TURTLE_TRANSPORT_HOOKS setting");
  const string_view mode = argv[4], selected_task = argv[5], auth = argv[6];
  require(mode == "measured" || mode == "peer", "invalid measurement mode");
  const char task = task_id(selected_task);
  require(task != '\0', "invalid task");
  require(auth == "server" || auth == "mtls", "invalid authentication mode");
  require(std::signal(SIGPIPE, SIG_IGN) != SIG_ERR, "signal setup");
  const fs::path credentials(argv[7]);
  const auto leaf = [&](const char *suffix) {
    return (credentials / (std::string(role) + suffix)).string();
  };
  const bool mutual = auth == "mtls";
  const auto group = number<std::uint16_t>(argv[8]);
  const auto signature = number<std::uint16_t>(argv[9]);
  const auto suite = number<std::uint16_t>(argv[10]);
  require(group && signature, "invalid TLS profile");
  Role runner{address(argv[1], argv[2]), argv[3], mode == "measured", task,
              mutual, (credentials / "ca.crt").string(),
              server || mutual ? leaf(".crt") : "", server || mutual ? leaf(".key") : "",
              group, signature, suite, policy == "on", hooks_policy == "on", std::nullopt};
  require(fs::is_directory(runner.output), "invalid evidence directory");
  if constexpr (server)
    runner.listening.emplace(listener(runner.target));
  TransportTrace::Storage next_trace;
  EvidenceWriter writer; // Joins before destroying the returned-storage slot.
  response(ControlReply::ready);
  for (auto line = command(); line != "QUIT"; line = command()) {
    const auto id = string_view(line).substr(std::min<size_t>(4, line.size()));
    require(line.starts_with("RUN ") && !id.empty() && id.size() <= 64 &&
                id.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-") ==
                    string_view::npos,
            "invalid RUN command");
    if (!runner.attempt(std::string(id), writer, next_trace))
      break;
  }
  return 0;
}
} // namespace

int main(int argc, char **argv) {
  try {
    return run(argc, argv);
  } catch (const Outcome &e) {
    std::fprintf(stderr, "%s: %s (%s)\n", role, turtle::submission::name(e.status), e.reason);
  } catch (const std::exception &e) {
    std::fprintf(stderr, "%s: %s\n", role, e.what());
  }
  return 1;
}
