#pragma once
#include "submission/network.hpp"
#include "submission/control_fd.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <filesystem>
#include <optional>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace turtle::submission {
inline volatile std::sig_atomic_t interrupted = 0;
inline void stop(int sig) { interrupted = sig; }
inline void check_stop() { if (interrupted) throw std::runtime_error("run interrupted"); }
inline void syscheck(bool ok, const char *what) {
  if (!ok) throw std::runtime_error(std::string(what) + ": " + std::strerror(errno));
}
class Fd {
  int n_;
public:
  explicit Fd(int n = -1) : n_(n) {}
  ~Fd() { if (n_ >= 0) close(n_); }
  Fd(Fd &&other) noexcept : n_(std::exchange(other.n_, -1)) {}
  Fd &operator=(Fd &&other) noexcept {
    if (n_ >= 0) close(n_);
    n_ = std::exchange(other.n_, -1); return *this;
  }
  int get() const { return n_; }
};
inline std::array<Fd,2> control_socket() {
  int fds[2];
  syscheck(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0, "control socketpair");
  return {Fd(fds[0]),Fd(fds[1])};
}
using Clock = std::chrono::steady_clock;
inline auto startup_deadline() { return Clock::now() + std::chrono::seconds(65); }
inline auto shutdown_deadline() { return Clock::now() + std::chrono::seconds(3); }
class RoleDeadlineExpired final : public std::runtime_error {
public:
  RoleDeadlineExpired() : std::runtime_error("role_deadline_exceeded") {}
};
inline void exec_args(const std::vector<std::string> &args) {
  std::vector<char*> argv;
  for (const auto &s : args) argv.push_back(const_cast<char*>(s.c_str()));
  argv.push_back(nullptr);
  execv(argv[0], argv.data());
  syscheck(false, "exec");
}
inline void own_parent(pid_t parent) {
  if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(125);
}
class RoleProcess {
  pid_t pid_ = -1;
  Fd channel_;
  std::string partial_;
  static void wait_for(pollfd *channels, nfds_t count, Clock::time_point until) {
    using namespace std::chrono;
    for (;;) {
      check_stop();
      const auto left = until - Clock::now();
      if (left <= Clock::duration::zero()) throw RoleDeadlineExpired{};
      // Check cancellation periodically without rounding a short deadline up to 200 ms.
      const int wait_ms = static_cast<int>(std::min(ceil<milliseconds>(left), milliseconds(200)).count());
      const int n = poll(channels, count, wait_ms);
      if (n == 0 || (n < 0 && errno == EINTR)) continue;
      syscheck(n > 0, "poll role");
      if (Clock::now() >= until) throw RoleDeadlineExpired{};
      return;
    }
  }
  std::optional<std::string> take_line() {
    for (;;) {
      char ch;
      const auto n = recv(channel_.get(), &ch, 1, MSG_DONTWAIT);
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return std::nullopt;
      if (n != 1) throw std::runtime_error("role exited before reporting its result");
      if (ch == '\n') return std::exchange(partial_, {});
      if (partial_.size() >= 32) throw std::runtime_error("invalid role response");
      partial_ += ch;
    }
  }
public:
  RoleProcess(const Network &net, bool server, const std::vector<std::string> &args,
              const std::filesystem::path &errors) {
    auto ends = control_socket();
    auto stdout_path = errors; stdout_path.replace_extension(".stdout");
    Fd output(open(stdout_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    Fd input(open("/dev/null", O_RDONLY | O_CLOEXEC));
    syscheck(output.get() >= 0 && input.get() >= 0, "role stdio");
    Fd log(open(errors.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    syscheck(log.get() >= 0, "role stderr");
    auto parent = getpid();
    pid_ = fork();
    syscheck(pid_ >= 0, "fork role");
    if (pid_ == 0) {
      try {
        own_parent(parent);
        syscheck(dup2(log.get(), STDERR_FILENO) >= 0 && dup2(input.get(), STDIN_FILENO) >= 0 &&
                 dup2(output.get(), STDOUT_FILENO) >= 0, "role log channels");
        net.enter(server);
        own_parent(parent);
        syscheck(dup2(ends[1].get(),role_control_fd) >= 0 &&
                 fcntl(role_control_fd,F_SETFD,0) == 0, "prepare role control socket");
        syscheck(close_range(role_control_fd + 1, ~0U, 0) == 0, "close inherited descriptors");
        signal(SIGTERM, SIG_DFL); signal(SIGINT, SIG_DFL);
        exec_args(args);
      } catch (const std::exception &e) { std::fprintf(stderr, "%s\n", e.what()); }
      _exit(126);
    }
    channel_ = std::move(ends[0]);
  }
  RoleProcess(const RoleProcess &) = delete;
  ~RoleProcess() { terminate(); }
  void terminate() noexcept {
    if (pid_ > 0) {
      kill(pid_, SIGKILL);
      int status;
      while (waitpid(pid_, &status, 0) < 0 && errno == EINTR) {}
      pid_ = -1;
    }
  }
  pid_t pid() const { return pid_; }
  void send(std::string line, Clock::time_point until) {
    line += '\n';
    for (size_t sent = 0; sent < line.size();) {
      pollfd p{channel_.get(), POLLOUT, 0};
      wait_for(&p, 1, until);
      const auto n = ::send(channel_.get(), line.data() + sent, line.size() - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
      if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
      syscheck(n > 0, "send role command");
      sent += static_cast<size_t>(n);
    }
  }
  using Pending = std::array<RoleProcess *,2>;
  // Between preparation and this role's GO, even a queued prefix is out of
  // phase. Never wait here for a reply that a prepared role must not send.
  std::optional<std::string> queued_reply() {
    auto reply = take_line();
    if (!reply && !partial_.empty())
      throw std::runtime_error("partial role response before the task was released");
    return reply;
  }

  // Consume one reply per role in any order. A partial line on one socket
  // must not hide a terminal error on the other.
  static std::pair<size_t,std::string> next_reply(Pending &pending, Clock::time_point until) {
    std::array<pollfd,2> fds{};
    for (size_t i=0; i<pending.size(); ++i)
      fds[i] = {pending[i] ? pending[i]->channel_.get() : -1, POLLIN, 0};
    for (;;) {
      wait_for(fds.data(), fds.size(), until);
      std::exception_ptr unreadable;
      for (size_t i=0; i<pending.size(); ++i) {
        if (!fds[i].revents) continue;
        std::optional<std::string> word;
        // If both are ready, prefer a complete report over a broken channel.
        try { word = pending[i]->take_line(); }
        catch (const std::runtime_error &) { unreadable = std::current_exception(); continue; }
        if (!word) continue;
        if (Clock::now() >= until) throw RoleDeadlineExpired{};
        pending[i] = nullptr;
        return {i,std::move(*word)};
      }
      if (unreadable) std::rethrow_exception(unreadable);
    }
  }
  void expect(const std::string &word, Clock::time_point until) {
    Pending self{this,nullptr};
    if (next_reply(self,until).second != word) throw std::runtime_error("expected role response: " + word);
  }
  void finish() {
    auto until = shutdown_deadline();
    send("QUIT", until);
    int status = 0;
    for (;;) {
      check_stop();
      auto n = waitpid(pid_, &status, WNOHANG);
      if (n == pid_) { pid_ = -1; break; }
      if (n < 0 && errno != EINTR) syscheck(false, "wait for role");
      if (Clock::now() >= until) throw std::runtime_error("role did not stop");
      usleep(2000);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status)) throw std::runtime_error("role did not exit cleanly");
  }
};
} // namespace turtle::submission
