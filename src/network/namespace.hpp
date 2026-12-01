#pragma once
#include "platform/fd.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/ethtool.h>
#include <linux/securebits.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <poll.h>
#include <sched.h>
#include <stdexcept>
#include <string>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <utility>
#include <vector>

namespace turtle::submission::network_detail {
using namespace std::chrono_literals;
using Args = std::vector<std::string>;
using Clock = std::chrono::steady_clock;
using Stop = const volatile std::sig_atomic_t *;
inline constexpr const char *device = "turt0";
inline constexpr const char *peer_device = "turt1";

inline void check(bool success, const char *operation) {
  if (!success)
    throw std::runtime_error(std::string(operation) + ": " + std::strerror(errno));
}

inline void require(bool success, const char *message) {
  if (!success)
    throw std::runtime_error(message);
}

inline void check_stop(Stop stop) {
  require(!stop || !*stop, "network setup interrupted");
}

inline void enter_namespace(int fd) {
  check(setns(fd, CLONE_NEWNET) == 0, "enter private network namespace");
}

struct HelperResult {
  int code = -1;
  std::string output;
};

// No command receives a shell string. Enforce a deadline even if a helper
// stops responding, and kill it on abnormal parent exit.
template <typename Action>
HelperResult helper(Stop stop, const Action &action, int fd,
              std::chrono::seconds timeout = 5s) {
  check_stop(stop);
  int fds[2];
  check(pipe2(fds, O_CLOEXEC) == 0, "open network helper pipe");
  Fd input(fds[0]), output(fds[1]);
  const auto owner = getpid();
  const auto pid = fork();
  check(pid >= 0, "fork network helper");
  if (pid == 0) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != owner)
      _exit(125);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    if (dup2(output.get(), STDOUT_FILENO) < 0 ||
        dup2(output.get(), STDERR_FILENO) < 0)
      _exit(125);
    try {
      if (fd >= 0)
        enter_namespace(fd);
      _exit(action());
    } catch (const std::exception &e) {
      dprintf(STDERR_FILENO, "%s\n", e.what());
      _exit(125);
    }
  }
  output.reset();
  try {
    HelperResult result;
    const auto deadline = Clock::now() + timeout;
    int status = 0;
    bool eof = false;
    for (;;) {
      check_stop(stop);
      const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
          deadline - Clock::now()).count();
      require(left > 0, "network helper timed out");
      pollfd event{input.get(), POLLIN, 0};
      if (!eof) {
        const auto ready = poll(&event, 1, static_cast<int>(std::min<long long>(left, 100)));
        if (ready < 0 && errno == EINTR)
          continue;
        check(ready >= 0, "poll network helper");
        if (ready == 0)
          continue;
        std::array<char, 4096> bytes;
        const auto n = read(input.get(), bytes.data(), bytes.size());
        if (n < 0 && errno == EINTR)
          continue;
        check(n >= 0, "read network helper");
        if (n > 0) {
          result.output.append(bytes.data(), static_cast<std::size_t>(n));
          require(result.output.size() <= 65536, "network helper output exceeds limit");
          continue;
        }
        eof = true;
      }
      const auto waited = waitpid(pid, &status, WNOHANG);
      if (waited == pid) {
        result.code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        return result;
      }
      if (waited < 0 && errno != EINTR)
        check(false, "wait for network helper");
      std::this_thread::sleep_for(1ms);
    }
  } catch (...) {
    kill(pid, SIGKILL);
    while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
    throw;
  }
}

inline Fd new_namespace(Stop stop) {
  int pair[2];
  check(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0,
        "open namespace transfer socket");
  Fd parent(pair[0]), child(pair[1]);
  const auto result = helper(stop, [&] {
    if (unshare(CLONE_NEWNET) != 0)
      check(false, "create private network namespace");
    Fd ns(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC));
    check(ns.get() >= 0, "open private network namespace");
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
    char byte = 'N';
    iovec io{&byte, 1};
    msghdr message{};
    message.msg_iov = &io;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof control;
    auto *c = CMSG_FIRSTHDR(&message);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    const int fd = ns.get();
    std::memcpy(CMSG_DATA(c), &fd, sizeof fd);
    check(sendmsg(child.get(), &message, MSG_NOSIGNAL) == 1,
          "transfer private network namespace");
    return 0;
  }, -1);
  if (result.code != 0)
    throw std::runtime_error(result.output.empty() ? "namespace helper failed" : result.output);
  alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
  char byte = 0;
  iovec io{&byte, 1};
  msghdr message{};
  message.msg_iov = &io;
  message.msg_iovlen = 1;
  message.msg_control = control;
  message.msg_controllen = sizeof control;
  check(recvmsg(parent.get(), &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT) == 1,
        "receive private network namespace");
  auto *c = CMSG_FIRSTHDR(&message);
  require(byte == 'N' && !(message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) &&
              c && c->cmsg_len == CMSG_LEN(sizeof(int)) &&
              c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS,
          "invalid namespace transfer");
  int fd;
  std::memcpy(&fd, CMSG_DATA(c), sizeof fd);
  return Fd(fd);
}

inline HelperResult command(Stop stop, int ns, Args args, std::chrono::seconds timeout = 5s,
               int inherit = -1) {
  return helper(stop, [&] {
    if (inherit >= 0)
      check(fcntl(inherit, F_SETFD, 0) == 0, "pass peer namespace to ip");
    check(setenv("LC_ALL", "C", 1) == 0 &&
              setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1) == 0,
          "set network helper environment");
    std::vector<char *> argv;
    for (auto &arg : args)
      argv.push_back(arg.data());
    argv.push_back(nullptr);
    execvp(argv[0], argv.data());
    check(false, argv[0]);
    return 125;
  }, ns, timeout);
}

inline std::string run(Stop stop, int ns, Args args, int inherit = -1) {
  const auto result = command(stop, ns, args, 5s, inherit);
  if (result.code == 0)
    return result.output;
  std::string invocation;
  for (const auto &arg : args)
    invocation += " " + arg;
  throw std::runtime_error("network command failed:" + invocation + ": " + result.output);
}

inline std::string prepare_device(Stop stop, int ns) {
  const auto result = helper(stop, [] {
    Fd fd(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    check(fd.get() >= 0, "open offload control socket");
    ifreq request{};
    std::strncpy(request.ifr_name, device, sizeof request.ifr_name - 1);
    for (const auto &[set, get] : {std::pair{ETHTOOL_STSO, ETHTOOL_GTSO},
                                  std::pair{ETHTOOL_SGSO, ETHTOOL_GGSO},
                                  std::pair{ETHTOOL_SGRO, ETHTOOL_GGRO}}) {
      ethtool_value setting{static_cast<__u32>(set), 0};
      request.ifr_data = reinterpret_cast<char *>(&setting);
      check(ioctl(fd.get(), SIOCETHTOOL, &request) == 0, "disable veth offload");
      setting = {static_cast<__u32>(get), 1};
      check(ioctl(fd.get(), SIOCETHTOOL, &request) == 0, "read veth offload");
      require(setting.data == 0, "veth offload still enabled");
    }
    check(ioctl(fd.get(), SIOCGIFHWADDR, &request) == 0, "read veth MAC address");
    require(request.ifr_hwaddr.sa_family == ARPHRD_ETHER, "veth device is not Ethernet");
    const auto *mac =
        reinterpret_cast<const unsigned char *>(request.ifr_hwaddr.sa_data);
    dprintf(STDOUT_FILENO, "%02x:%02x:%02x:%02x:%02x:%02x",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return 0;
  }, ns);
  if (result.code != 0 || result.output.size() != 17)
    throw std::runtime_error("veth device configuration: " + result.output);
  return result.output;
}

inline void enter_role_namespace(int fd) {
  enter_namespace(fd);
  check(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "set no-new-privileges for role");
  check(prctl(PR_SET_SECUREBITS, SECBIT_NOROOT | SECBIT_NOROOT_LOCKED) == 0,
        "disable root capability grants for role");
  for (unsigned cap = 0;; ++cap) {
    const int present = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
    if (present < 0 && errno == EINVAL)
      break;
    check(present >= 0, "read role capability bounding set");
    if (present)
      check(prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) == 0,
            "drop role capability from bounding set");
  }
  __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
  __user_cap_data_struct capabilities[2]{};
  check(syscall(SYS_capset, &header, capabilities) == 0, "drop role capabilities");
}

} // namespace turtle::submission::network_detail
