#pragma once

#include <algorithm>
#include <array>
#include <bitset>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>

namespace turtle::submission {
struct HelloEvidence {
  struct KeyShares {
    std::array<std::uint16_t, 64> ids{};
    std::size_t count = 0;
  };
  struct Selection {
    std::uint16_t group = 0, suite = 0;
    bool psk = false;
  };
  std::optional<KeyShares> client_shares;
  std::optional<Selection> selection;
  std::optional<bool> hrr, offered_psk;
};

class HelloCapture {
  using Bytes = std::span<const unsigned char>;

  // Capture only TLSPlaintext records preceding protected traffic. No space is
  // allocated and no extensions are decoded from the transport callback.
  struct Flight {
    static constexpr std::size_t limit = 64 * 1024;
    // Initialize before the interval so every attempt uses the same bounded
    // storage without first-touch costs in a TLS callback.
    std::array<unsigned char, limit> records{};
    std::array<unsigned char, 5> header{};
    std::size_t used = 0, header_used = 0, remaining = 0;
    bool stopped = false, bad = false;

    void reset() noexcept {
      std::fill_n(records.data(), used, 0);
      used = header_used = remaining = 0;
      stopped = bad = false;
    }

    void observe(Bytes bytes) noexcept {
      while (!stopped && !bytes.empty()) {
        if (!remaining) {
          const auto count = std::min(header.size() - header_used, bytes.size());
          std::memcpy(header.data() + header_used, bytes.data(), count);
          header_used += count;
          bytes = bytes.subspan(count);
          if (header_used != header.size())
            return;
          header_used = 0;
          remaining = word(header.data() + 3);
          const auto type = header[0];
          if (type == 23) {
            stopped = true;
            bad = word(header.data() + 1) != 0x0303 ||
                  remaining < 9 || remaining > (1 << 14) + 256;
            remaining = 0;
            return;
          }
          if ((type != 22 && type != 20) || !remaining || remaining > (1 << 14) ||
              header.size() + remaining > records.size() - used) {
            bad = stopped = true;
            return;
          }
          std::memcpy(records.data() + used, header.data(), header.size());
          used += header.size();
        }
        const auto count = std::min(bytes.size(), remaining);
        std::memcpy(records.data() + used, bytes.data(), count);
        used += count;
        remaining -= count;
        bytes = bytes.subspan(count);
      }
    }

    Bytes complete() const noexcept {
      return bad || header_used || remaining ? Bytes{} : Bytes(records).first(used);
    }
  };

  struct Reader {
    Bytes bytes;
    bool ok = true;

    Bytes take(std::size_t n) noexcept {
      if (n > bytes.size()) {
        ok = false;
        return {};
      }
      const auto part = bytes.first(n);
      bytes = bytes.subspan(n);
      return part;
    }
    unsigned octet() noexcept {
      const auto b = take(1);
      return b.empty() ? 0 : b[0];
    }
    std::uint16_t id() noexcept {
      const auto b = take(2);
      return b.empty() ? 0 : word(b.data());
    }
    Bytes extension() noexcept { return take(id()); }
    bool finished() const noexcept { return ok && bytes.empty(); }
  };

  static std::uint16_t word(const unsigned char *p) noexcept {
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
  }

  static std::size_t message_size(const unsigned char *p) noexcept {
    return 4 + (static_cast<std::size_t>(p[1]) << 16) + word(p + 2);
  }

  // Check record boundaries before publishing any facts. Handshake messages
  // can span records, but cannot straddle a dummy CCS or protection boundary.
  static Bytes handshake_bytes(Bytes records, std::span<unsigned char> decoded,
                               bool client) noexcept {
    std::size_t used = 0, parsed = 0;
    bool had_ccs = false;
    while (!records.empty()) {
      const auto type = records[0];
      const auto version = word(records.data() + 1);
      const auto n = word(records.data() + 3);
      const auto body = records.subspan(5, n); // Flight only retains full records.
      records = records.subspan(5 + n);
      if (version != 0x0303 && !(client && !parsed && type == 22 && version == 0x0301))
        return {};
      if (type == 20) {
        if (had_ccs || !parsed || parsed != used || n != 1 || body[0] != 1)
          return {};
        had_ccs = true;
      } else {
        std::memcpy(decoded.data() + used, body.data(), n);
        used += n;
        while (used - parsed >= 4) {
          const auto size = message_size(decoded.data() + parsed);
          if (size > used - parsed)
            break;
          parsed += size;
        }
      }
    }
    return parsed == used ? Bytes(decoded.first(used)) : Bytes{};
  }

  static Bytes message(Reader &r, unsigned type) noexcept {
    if (r.bytes.size() < 4 || r.bytes[0] != type) {
      r.ok = false;
      return {};
    }
    const auto size = message_size(r.bytes.data());
    const auto full = r.take(size);
    return full.empty() ? full : full.subspan(4);
  }

  template <class Inspect> static bool extensions(Reader &hello, Inspect inspect) noexcept {
    Reader list{hello.extension()};
    if (!hello.finished() || list.bytes.empty())
      return false;
    std::bitset<65536> seen;
    while (!list.bytes.empty()) {
      const auto id = list.id();
      const auto data = list.extension();
      if (!list.ok || seen[id] || !inspect(id, data))
        return false;
      seen[id] = true;
    }
    return true;
  }

  struct ClientHello {
    std::optional<HelloEvidence::KeyShares> shares;
    bool psk = false;
  };

  static std::optional<ClientHello> client_hello(Bytes body) noexcept {
    Reader r{body};
    if (r.id() != 0x0303 || r.take(32).size() != 32)
      return {};
    const auto session = r.octet();
    if (session > 32 || r.take(session).size() != session)
      return {};
    const auto suites = r.extension();
    if (suites.size() < 2 || suites.size() % 2 || r.octet() != 1 || r.octet() != 0)
      return {};

    ClientHello hello;
    bool tls13 = false, early_data = false;
    if (!extensions(r, [&](auto id, Bytes bytes) {
          Reader e{bytes};
          if (id == 43) {
            Reader versions{e.take(e.octet())};
            if (!e.finished() || versions.bytes.size() % 2)
              return false;
            while (!versions.bytes.empty()) {
              if (versions.id() == 0x0304)
                tls13 = true;
            }
          } else if (id == 51) {
            Reader offered{e.extension()};
            if (!e.finished())
              return false;
            auto &shares = hello.shares.emplace();
            while (!offered.bytes.empty()) {
              const auto group = offered.id();
              if (!group || offered.extension().empty() || shares.count == shares.ids.size())
                return false;
              const auto used = std::span(shares.ids).first(shares.count);
              if (std::find(used.begin(), used.end(), group) != used.end())
                return false;
              shares.ids[shares.count++] = group;
            }
          } else if (id == 41) {
            // The presence of pre_shared_key is out of scope even if the
            // peer did not select an identity. Do not parse or publish binders.
            hello.psk = true;
          } else if (id == 42) {
            early_data = true;
            return bytes.empty();
          } else if (id == 0xfe0d) {
            // ECH (including GREASE): outer fields cannot prove the inner hello.
            return false;
          }
          return true;
        }) || !tls13 || (early_data && !hello.psk))
      return {};
    return hello;
  }

  static constexpr std::array<unsigned char, 32> retry_random{
      0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02,
      0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
      0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};

  struct ServerHello {
    HelloEvidence::Selection value;
    bool retry = false;
  };

  static std::optional<ServerHello> server_hello(Bytes body) noexcept {
    Reader r{body};
    if (r.id() != 0x0303)
      return {};
    const auto random = r.take(32);
    if (random.empty())
      return {};
    ServerHello hello;
    hello.retry = std::equal(random.begin(), random.end(), retry_random.begin());
    const auto session = r.octet();
    if (session > 32 || r.take(session).size() != session)
      return {};
    hello.value.suite = r.id();
    if (!hello.value.suite || r.octet() != 0)
      return {};

    bool tls13 = false, cookie = false;
    if (!extensions(r, [&](auto id, Bytes bytes) {
          Reader e{bytes};
          switch (id) {
          case 43:
            tls13 = e.id() == 0x0304;
            return tls13 && e.finished();
          case 51:
            hello.value.group = e.id();
            return hello.value.group &&
                   (hello.retry || !e.extension().empty()) && e.finished();
          case 41:
            hello.value.psk = true;
            e.id(); // SelectedIdentity can be zero.
            return !hello.retry && e.finished();
          case 44:
            cookie = !e.extension().empty();
            return hello.retry && cookie && e.finished();
          default:
            return true;
          }
        }) || !tls13 || !(hello.value.group || (hello.retry ? cookie : hello.value.psk)))
      return {};
    return hello;
  }

  Flight client_, server_;

public:
  void reset() noexcept {
    client_.reset();
    server_.reset();
  }

  // A receive at the server, or a send at the client, carries ClientHello.
  void observe(bool local_server, bool sent, Bytes bytes) noexcept {
    (local_server != sent ? client_ : server_).observe(bytes);
  }

  HelloEvidence evidence() const noexcept {
    std::array<unsigned char, Flight::limit> decoded;
    HelloEvidence result;
    Reader client{handshake_bytes(client_.complete(), decoded, true)};
    const auto initial_client = client_hello(message(client, 1));
    const bool second_client = !client.bytes.empty();
    const bool client_retry_valid = !second_client || client_hello(message(client, 1)).has_value();
    if (initial_client && client_retry_valid && client.finished()) {
      result.client_shares = initial_client->shares;
      result.offered_psk = initial_client->psk;
    }

    Reader server{handshake_bytes(server_.complete(), decoded, false)};
    const auto first = server_hello(message(server, 2));
    if (!first)
      return result;
    if (first->retry && server.finished()) {
      result.hrr = true;
      return result;
    }
    const auto final = first->retry ? server_hello(message(server, 2)) : first;
    if (!server.finished() || !final || final->retry ||
        (first->retry && (final->value.suite != first->value.suite ||
                         (first->value.group && final->value.group != first->value.group))))
      return result;
    if (!first->retry && second_client) {
      result.client_shares.reset();
      result.offered_psk.reset();
    }
    result.hrr = first->retry;
    result.selection = final->value;
    return result;
  }
};
} // namespace turtle::submission
