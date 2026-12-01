#pragma once
#include "network/namespace.hpp"

#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <linux/gen_stats.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <sstream>

namespace turtle::submission::network_detail {
inline constexpr unsigned handle = 1 << 16;
inline constexpr std::uint32_t queue_limit = 10000;
inline constexpr std::uint32_t max_probability = std::numeric_limits<std::uint32_t>::max();

struct Qdisc {
  std::int64_t delay_ns = 0;
  std::uint32_t loss = 0;
  std::uint64_t sent = 0;
  std::uint32_t drops = 0, backlog_packets = 0;
};

template <std::size_t Count> class QdiscAttributes {
  std::array<const rtattr *, Count> fields_{};

public:
  QdiscAttributes(const void *start, std::size_t length) {
    const auto *p = static_cast<const char *>(start);
    while (length) {
      constexpr const char *invalid = "malformed qdisc attributes";
      require(length >= sizeof(rtattr), invalid);
      const auto *a = reinterpret_cast<const rtattr *>(p);
      const auto step = static_cast<std::size_t>(RTA_ALIGN(a->rta_len));
      require(a->rta_len >= sizeof(rtattr) && step <= length, invalid);
      const auto type = static_cast<unsigned>(a->rta_type & NLA_TYPE_MASK);
      if (type < Count && !fields_[type])
        fields_[type] = a;
      p += step;
      length -= step;
    }
  }
  const rtattr *operator[](unsigned type) const { return fields_[type]; }
};

template <typename T> T read_value(const rtattr *a) {
  require(a && RTA_PAYLOAD(a) >= sizeof(T), "missing or short qdisc attribute");
  T v{};
  std::memcpy(&v, RTA_DATA(a), sizeof v);
  return v;
}

inline bool matches_loss(std::uint32_t applied, double requested_pct) {
  if (requested_pct == 0) return applied == 0;
  if (requested_pct == 100) return applied == max_probability;
  const double target = requested_pct * max_probability / 100.0;
  return applied != 0 && std::abs(applied - target) <= 1.0;
}

inline Qdisc verified_netem_settings(const rtattr *options, std::int64_t expected_delay,
                              double expected_loss) {
  const auto base = read_value<tc_netem_qopt>(options);
  constexpr auto base_size = RTA_ALIGN(sizeof(base));
  require(RTA_PAYLOAD(options) >= base_size, "malformed qdisc attributes");
  const QdiscAttributes<TCA_NETEM_MAX + 1> extra(
      static_cast<const char *>(RTA_DATA(options)) + base_size, RTA_PAYLOAD(options) - base_size);
  const auto *latency = extra[TCA_NETEM_LATENCY64];
  Qdisc q;
  if (latency)
    q.delay_ns = read_value<std::int64_t>(latency);
  else
    require(expected_delay == 0 && base.latency == 0, "kernel does not expose exact applied delay");
  const auto *correlation = extra[TCA_NETEM_CORR];
  if (correlation)
    require(read_value<tc_netem_corr>(correlation).loss_corr == 0, "netem loss is correlated");
  require(!extra[TCA_NETEM_LOSS], "netem loss is not random");
  const auto *jitter = extra[TCA_NETEM_JITTER64];
  const auto *ecn = extra[TCA_NETEM_ECN];
  const auto *rate = extra[TCA_NETEM_RATE];
  const auto *reorder = extra[TCA_NETEM_REORDER];
  const auto *corrupt = extra[TCA_NETEM_CORRUPT];
  require(base.gap == 0 && base.duplicate == 0 && base.jitter == 0 &&
              (!jitter || read_value<std::int64_t>(jitter) == 0) &&
              (!ecn || read_value<std::uint32_t>(ecn) == 0) &&
              (!rate || read_value<tc_netem_rate>(rate).rate == 0) &&
              !extra[TCA_NETEM_RATE64] &&
              (!reorder || read_value<tc_netem_reorder>(reorder).probability == 0) &&
              (!corrupt || read_value<tc_netem_corrupt>(corrupt).probability == 0) &&
              !extra[TCA_NETEM_SLOT],
          "veth qdisc has unexpected impairments");
  q.loss = base.loss;
  require(q.delay_ns == expected_delay && base.limit == queue_limit &&
              matches_loss(q.loss, expected_loss),
          "kernel netem settings do not match the request");
  return q;
}

inline void read_packet_counters(const rtattr *stats, Qdisc &q) {
  require(stats, "kernel did not report qdisc statistics");
  const QdiscAttributes<TCA_STATS_MAX + 1> fields(RTA_DATA(stats), RTA_PAYLOAD(stats));
  const auto *long_packets = fields[TCA_STATS_PKT64];
  const auto *basic = fields[TCA_STATS_BASIC];
  if (long_packets) {
    q.sent = read_value<std::uint64_t>(long_packets);
  } else {
    // The wire payload need not contain trailing padding of gnet_stats_basic.
    require(basic && RTA_PAYLOAD(basic) >= 12, "kernel did not report sent packet count");
    std::uint32_t short_packets;
    std::memcpy(&short_packets, static_cast<const char *>(RTA_DATA(basic)) + 8,
                sizeof short_packets);
    q.sent = short_packets;
  }
  const auto queue = read_value<gnet_stats_queue>(fields[TCA_STATS_QUEUE]);
  q.drops = queue.drops;
  q.backlog_packets = queue.qlen;
}

inline Qdisc parse_netem(const nlmsghdr *message, std::int64_t expected_delay,
                  double expected_loss) {
  const auto *info = static_cast<const tcmsg *>(NLMSG_DATA(message));
  require(info->tcm_handle == handle, "unexpected veth qdisc handle");
  const QdiscAttributes<TCA_MAX + 1> attrs(TCA_RTA(info), TCA_PAYLOAD(message));
  const auto *kind = attrs[TCA_KIND];
  require(kind && RTA_PAYLOAD(kind) == sizeof("netem") &&
              std::memcmp(RTA_DATA(kind), "netem", sizeof("netem")) == 0,
          "veth root qdisc is not netem");

  auto q = verified_netem_settings(attrs[TCA_OPTIONS], expected_delay, expected_loss);
  read_packet_counters(attrs[TCA_STATS2], q);
  return q;
}

inline Qdisc inspect_netem(std::int64_t expected_delay, double expected_loss) {
  const auto ifindex = if_nametoindex(device);
  check(ifindex != 0, "find veth device");
  Fd fd(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
  check(fd.get() >= 0, "open qdisc readback socket");
  const timeval timeout{2, 0};
  check(setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) == 0,
        "set qdisc readback timeout");
  struct { nlmsghdr header; tcmsg info; } request{};
  request.header.nlmsg_len = NLMSG_LENGTH(sizeof(tcmsg));
  request.header.nlmsg_type = RTM_GETQDISC;
  request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  request.header.nlmsg_seq = 1;
  request.info.tcm_family = AF_UNSPEC;
  request.info.tcm_ifindex = static_cast<int>(ifindex);
  sockaddr_nl kernel{};
  kernel.nl_family = AF_NETLINK;
  check(sendto(fd.get(), &request, request.header.nlmsg_len, 0,
               reinterpret_cast<sockaddr *>(&kernel), sizeof kernel) ==
            request.header.nlmsg_len,
        "request qdisc readback");
  Qdisc q;
  bool found = false;
  for (int receive_count = 0; receive_count < 32; ++receive_count) {
    alignas(nlmsghdr) std::array<char, 32768> buffer;
    sockaddr_nl sender{};
    iovec data{buffer.data(), buffer.size()};
    msghdr input{};
    input.msg_name = &sender;
    input.msg_namelen = sizeof sender;
    input.msg_iov = &data;
    input.msg_iovlen = 1;
    auto length = recvmsg(fd.get(), &input, 0);
    if (length < 0 && errno == EINTR)
      continue;
    check(length >= 0, "receive qdisc readback");
    require(length != 0 && !(input.msg_flags & MSG_TRUNC) && sender.nl_pid == 0,
            "invalid qdisc readback");
    for (auto *m = reinterpret_cast<nlmsghdr *>(buffer.data()); NLMSG_OK(m, length);
         m = NLMSG_NEXT(m, length)) {
      require(m->nlmsg_seq == 1 && !(m->nlmsg_flags & NLM_F_DUMP_INTR),
              "inconsistent qdisc dump");
      if (m->nlmsg_type == NLMSG_DONE) {
        if (m->nlmsg_len >= NLMSG_LENGTH(sizeof(int))) {
          int error;
          std::memcpy(&error, NLMSG_DATA(m), sizeof error);
          require(error == 0, "qdisc dump failed");
        }
        require(found, "veth root qdisc missing");
        return q;
      }
      require(m->nlmsg_type == RTM_NEWQDISC && m->nlmsg_len >= NLMSG_LENGTH(sizeof(tcmsg)),
              "unexpected qdisc dump reply");
      const auto *info = static_cast<const tcmsg *>(NLMSG_DATA(m));
      if (info->tcm_ifindex != static_cast<int>(ifindex) || info->tcm_parent != TC_H_ROOT)
        continue;
      require(!found, "multiple veth root qdiscs");
      q = parse_netem(m, expected_delay, expected_loss);
      found = true;
    }
  }
  throw std::runtime_error("qdisc dump did not terminate");
}

inline Qdisc snapshot(Stop stop, int ns, std::int64_t expected_delay, double expected_loss) {
  Qdisc q;
  const auto result = helper(stop, [&] {
    const auto readback = inspect_netem(expected_delay, expected_loss);
    dprintf(STDOUT_FILENO, "%lld %u %llu %u %u\n",
            static_cast<long long>(readback.delay_ns), readback.loss,
            static_cast<unsigned long long>(readback.sent), readback.drops,
            readback.backlog_packets);
    return 0;
  }, ns);
  if (result.code != 0)
    throw std::runtime_error("qdisc readback: " + result.output);
  std::istringstream row(result.output);
  require(bool(row >> q.delay_ns >> q.loss >> q.sent >> q.drops >> q.backlog_packets),
          "missing qdisc helper output");
  return q;
}

} // namespace turtle::submission::network_detail
