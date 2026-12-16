#pragma once

#include "evidence/csv.hpp"

#include <array>
#include <cstdint>
#include <optional>

namespace turtle::submission {
struct Profile {
  std::uint16_t group, signature, suite;
};

enum class ProfileStatus { not_checked, matched, mismatch, unobserved };

constexpr const char *name(ProfileStatus status) noexcept {
  switch (status) {
  case ProfileStatus::not_checked: return "not_checked";
  case ProfileStatus::matched: return "matched";
  case ProfileStatus::mismatch: return "mismatch";
  case ProfileStatus::unobserved: return "unobserved";
  }
  return "";
}

struct ProfileObservation {
  ProfileStatus status = ProfileStatus::not_checked;
  std::string client_key_shares;
  std::uint16_t group{}, suite{}, server_signature{}, client_signature{};
  std::optional<bool> hrr, selected_psk, offered_psk;
};

inline std::optional<std::uint16_t> profile_id(std::string_view text) noexcept {
  if (text.empty() || text.size() > 5 || (text.size() > 1 && text.front() == '0'))
    return std::nullopt;
  std::uint16_t value{};
  const auto [end, err] = std::from_chars(text.data(), text.data() + text.size(), value);
  if (err != std::errc{} || end != text.data() + text.size())
    return std::nullopt;
  return value;
}

inline Profile read_profile(const std::filesystem::path &path) {
  const auto malformed = [&] {
    return std::runtime_error("missing or invalid sealed TLS profile: " + path.string());
  };
  constexpr auto max_bytes = 3 * (5 + 1);
  if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path)) ||
      std::filesystem::file_size(path) > max_bytes)
    throw malformed();
  std::ifstream in(path);
  std::array<std::uint16_t, 3> ids{};
  for (auto &id : ids) {
    std::string line;
    if (!std::getline(in, line) || in.eof())
      throw malformed();
    const auto parsed = profile_id(line);
    if (!parsed)
      throw malformed();
    id = *parsed;
  }
  if (in.get() != std::char_traits<char>::eof() || !in.eof() || in.bad() || !ids[0] || !ids[1])
    throw malformed();
  return {ids[0], ids[1], ids[2]};
}

inline std::optional<bool> profile_flag(std::string_view text) noexcept {
  if (text == "0") return false;
  if (text == "1") return true;
  return std::nullopt;
}

inline bool valid_client_key_shares(std::string_view text) noexcept {
  if (text == "none") return true;
  while (!text.empty()) {
    const auto end = text.find(':');
    if (!profile_id(text.substr(0, end)).value_or(0)) return false;
    if (end == text.npos) return true;
    text.remove_prefix(end + 1);
  }
  return false;
}

inline constexpr const char *profile_wire_fields[] = {
    "client_key_shares", "negotiated_group", "negotiated_suite", "hrr", "selected_psk", "offered_psk"};

inline const char *check_profile(const Profile &wanted, const Record *client, const Record *server,
                                 bool measure_server, bool mtls, ProfileObservation &found,
                                 bool wire_observed = true) {
  const auto *measured = measure_server ? server : client;
  const auto *peer = measure_server ? client : server;
  if (measured && wire_observed) {
    const auto &shares = measured->at("client_key_shares");
    if (valid_client_key_shares(shares))
      found.client_key_shares = shares;
    found.group = profile_id(measured->at("negotiated_group")).value_or(0);
    found.suite = profile_id(measured->at("negotiated_suite")).value_or(0);
    found.hrr = profile_flag(measured->at("hrr"));
    found.selected_psk = profile_flag(measured->at("selected_psk"));
    found.offered_psk = profile_flag(measured->at("offered_psk"));
  }
  if (client)
    found.server_signature = profile_id(client->at("peer_signature_scheme")).value_or(0);
  const std::string_view client_scheme = server ? server->at("peer_signature_scheme") : std::string_view{};
  const std::string_view client_cert = server ? server->at("peer_cert_present") : std::string_view{};
  found.client_signature = profile_id(client_scheme).value_or(0);

  // A definite contradiction matters even when a different field is unavailable.
  found.status = ProfileStatus::mismatch;
  if (found.hrr.value_or(false)) return "tls_profile_hrr";
  if (found.selected_psk.value_or(false)) return "tls_profile_psk";
  if (found.offered_psk.value_or(false)) return "tls_profile_psk_offered";
  if (found.group && found.group != wanted.group) return "tls_profile_group_mismatch";
  if (!found.client_key_shares.empty() && found.client_key_shares != std::to_string(wanted.group))
    return "tls_profile_key_shares_mismatch";
  if (wanted.suite && found.suite && found.suite != wanted.suite) return "tls_profile_suite_mismatch";
  if (found.server_signature && found.server_signature != wanted.signature)
    return "tls_profile_server_signature_mismatch";
  if (mtls && found.client_signature && found.client_signature != wanted.signature)
    return "tls_profile_client_signature_mismatch";
  if (!mtls && (found.client_signature || client_cert == "1" ||
                (server && server->at("peer_verified") == "1")))
    return "tls_profile_unexpected_client_auth";

  const auto has_wire_fields = [](const Record *record) {
    return record && std::any_of(std::begin(profile_wire_fields), std::end(profile_wire_fields),
                                 [&](auto field) { return !record->at(field).empty(); });
  };
  if ((measured && (wire_observed
                        ? (found.client_key_shares.empty() || !found.group || !found.suite ||
                           !found.hrr.has_value() || !found.selected_psk.has_value() ||
                           !found.offered_psk.has_value())
                        : has_wire_fields(measured))) ||
      (client && !found.server_signature) ||
      (server && (mtls ? !found.client_signature : client_cert != "0" || !client_scheme.empty())) ||
      has_wire_fields(peer)) {
    found.status = ProfileStatus::unobserved;
    return "tls_profile_unobserved";
  }
  found.status = client && server ? ProfileStatus::matched : ProfileStatus::unobserved;
  return "";
}
} // namespace turtle::submission
