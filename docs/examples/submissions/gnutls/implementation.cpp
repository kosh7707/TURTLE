#include <turtle/implementation.hpp>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <cstring>
#include <new>
#include <sys/socket.h>
#include <sys/uio.h>

static_assert(sizeof(giovec_t) == sizeof(iovec) &&
                  offsetof(giovec_t, iov_base) == offsetof(iovec, iov_base) &&
                  offsetof(giovec_t, iov_len) == offsetof(iovec, iov_len),
              "giovec_t must match POSIX struct iovec");

struct turtle_tls {
    gnutls_certificate_credentials_t credentials = nullptr;
    gnutls_session_t session = nullptr;
    gnutls_session_t early = nullptr;
    turtle_transport_hooks hooks{};
    gnutls_typed_vdata_st verification[2]{};
    char *peer = nullptr;
    int fd;
    bool client = false;
    bool client_complete = false;
    void *context = nullptr;
    uint64_t received = 0, record_end = 0, finished_end = 0;
    size_t hdr_have = 0, body_left = 0;
    unsigned char hdr[5]{};
    bool protected_record = false, framing_ok = true;
    unsigned char tx_scratch[65536]{};
    decltype(turtle_tls_config::report_session) report_session = nullptr;
    decltype(turtle_tls_config::greeting_written) greeting_written = nullptr;
};

static void observe_inbound(turtle_tls *tls, const unsigned char *p, size_t n) {
    if (!tls->framing_ok || tls->finished_end || n > UINT64_MAX - tls->received) {
        tls->framing_ok = false;
        return;
    }
    while (n) {
        if (!tls->body_left) {
            while (n && tls->hdr_have < 5) {
                tls->hdr[tls->hdr_have++] = *p++;
                --n;
                ++tls->received;
            }
            if (tls->hdr_have < 5)
                return;
            tls->hdr_have = 0;
            const size_t len = (static_cast<size_t>(tls->hdr[3]) << 8) | tls->hdr[4];
            const bool protected_rec = tls->hdr[0] == 23;
            const bool valid = tls->hdr[1] == 3 &&
                (protected_rec
                     ? tls->hdr[2] == 3 && len >= 9 && len <= (1u << 14) + 256
                     : tls->hdr[0] >= 20 && tls->hdr[0] <= 22 &&
                       tls->hdr[2] >= 1 && tls->hdr[2] <= 3 && len && len <= (1u << 14));
            if (!valid) {
                tls->framing_ok = false;
                return;
            }
            tls->protected_record = protected_rec;
            tls->body_left = len;
        }
        const size_t step = n < tls->body_left ? n : tls->body_left;
        p += step;
        n -= step;
        tls->received += step;
        tls->body_left -= step;
        if (!tls->body_left && tls->protected_record)
            tls->record_end = tls->received;
    }
}

static int on_handshake_msg(gnutls_session_t session, unsigned int htype,
                            unsigned when, unsigned int incoming,
                            const gnutls_datum_t *) {
    auto *tls = static_cast<turtle_tls *>(gnutls_transport_get_ptr(session));
    if (!tls || !incoming || when != GNUTLS_HOOK_PRE || htype != GNUTLS_HANDSHAKE_FINISHED)
        return 0;
    if (!tls->framing_ok || tls->finished_end || tls->body_left || tls->hdr_have ||
        !tls->record_end || tls->record_end != tls->received)
        tls->framing_ok = false;
    else
        tls->finished_end = tls->record_end;
    return 0;
}

static ssize_t receive(gnutls_transport_ptr_t context, void *bytes, size_t len) {
    auto *tls = static_cast<turtle_tls *>(context);
    const auto &h = tls->hooks;
    ssize_t n;
    do {
        h.transfer_begin(h.context, 0, len);
        n = recv(tls->fd, bytes, len, 0);
        const int saved_errno = errno;
        h.transfer_end(h.context, 0, len, n, static_cast<unsigned char *>(bytes));
        if (n > 0 && h.client_finished_record)
            observe_inbound(tls, static_cast<const unsigned char *>(bytes), static_cast<size_t>(n));
        errno = saved_errno;
    } while (n < 0 && errno == EINTR);
    return n;
}

static ssize_t transmit_vec(gnutls_transport_ptr_t context, const giovec_t *iov, int iovcnt) {
    auto *tls = static_cast<turtle_tls *>(context);
    const auto &h = tls->hooks;
    if (iovcnt < 0) {
        errno = EINVAL;
        return -1;
    }
    size_t requested = 0;
    for (int i = 0; i < iovcnt; ++i) {
        if (iov[i].iov_len > SIZE_MAX - requested) {
            h.coverage(h.context, -1);
            errno = EOVERFLOW;
            return -1;
        }
        requested += iov[i].iov_len;
    }
    msghdr msg{};
    msg.msg_iov = reinterpret_cast<iovec *>(const_cast<giovec_t *>(iov));
    msg.msg_iovlen = static_cast<size_t>(iovcnt);
    ssize_t n;
    do {
        h.transfer_begin(h.context, 1, requested);
        n = sendmsg(tls->fd, &msg, MSG_NOSIGNAL);
        const int saved_errno = errno;
        if (n > 0) {
            const auto sent = static_cast<size_t>(n);
            if (sent > sizeof(tls->tx_scratch)) {
                h.coverage(h.context, -1);
                errno = saved_errno;
                return n;
            }
            size_t left = sent, copied = 0;
            for (int i = 0; i < iovcnt && left > 0; ++i) {
                const size_t chunk = iov[i].iov_len < left ? iov[i].iov_len : left;
                if (chunk) {
                    std::memcpy(tls->tx_scratch + copied, iov[i].iov_base, chunk);
                    copied += chunk;
                    left -= chunk;
                }
            }
        }
        h.transfer_end(h.context, 1, requested, n, n > 0 ? tls->tx_scratch : nullptr);
        errno = saved_errno;
    } while (n < 0 && errno == EINTR);
    return n;
}

static int wait_readable(gnutls_transport_ptr_t context, unsigned timeout_ms) {
    const auto fd = static_cast<std::intptr_t>(static_cast<turtle_tls *>(context)->fd);
    return gnutls_system_recv_timeout(reinterpret_cast<gnutls_transport_ptr_t>(fd), timeout_ms);
}

static ssize_t plain_receive(gnutls_transport_ptr_t context, void *bytes, size_t len) {
    return recv(static_cast<turtle_tls *>(context)->fd, bytes, len, 0);
}

static ssize_t plain_transmit_vec(gnutls_transport_ptr_t context, const giovec_t *iov, int iovcnt) {
    if (iovcnt < 0) {
        errno = EINVAL;
        return -1;
    }
    msghdr msg{};
    msg.msg_iov = reinterpret_cast<iovec *>(const_cast<giovec_t *>(iov));
    msg.msg_iovlen = static_cast<size_t>(iovcnt);
    return sendmsg(static_cast<turtle_tls *>(context)->fd, &msg, MSG_NOSIGNAL);
}

struct Library {
    const int status = gnutls_global_init();
    ~Library() {
        if (status >= 0)
            gnutls_global_deinit();
    }
};

void turtle_tls_free(turtle_tls *tls) {
    if (!tls)
        return;
    if (tls->early)
        gnutls_deinit(tls->early);
    if (tls->session)
        gnutls_deinit(tls->session);
    if (tls->credentials)
        gnutls_certificate_free_credentials(tls->credentials);
    std::free(tls->peer);
    delete tls;
}

static const char *group_name(uint16_t id) {
    switch (id) {
    case 23: return "SECP256R1";
    case 24: return "SECP384R1";
    case 25: return "SECP521R1";
    case 29: return "X25519";
    case 30: return "X448";
    case 4587: return "SECP256R1-MLKEM768";
    case 4588: return "X25519-MLKEM768";
    case 4589: return "SECP384R1-MLKEM1024";
    default: return nullptr;
    }
}

static constexpr struct {
    uint16_t code;
    const char *name;
} signatures[] = {
    {0x0403, "ECDSA-SECP256R1-SHA256"}, {0x0503, "ECDSA-SECP384R1-SHA384"},
    {0x0603, "ECDSA-SECP521R1-SHA512"}, {0x0804, "RSA-PSS-RSAE-SHA256"},
    {0x0805, "RSA-PSS-RSAE-SHA384"},   {0x0806, "RSA-PSS-RSAE-SHA512"},
    {0x0807, "EdDSA-Ed25519"},         {0x0808, "EdDSA-Ed448"},
    {0x0809, "RSA-PSS-SHA256"},        {0x080a, "RSA-PSS-SHA384"},
    {0x080b, "RSA-PSS-SHA512"},        {0x0904, "ML-DSA-44"},
    {0x0905, "ML-DSA-65"},             {0x0906, "ML-DSA-87"},
};

static const char *signature_name(uint16_t id) {
    for (auto scheme : signatures)
        if (scheme.code == id)
            return scheme.name;
    return nullptr;
}

static const char *cipher_name(uint16_t id) {
    switch (id) {
    case 0x1301: return "AES-128-GCM";
    case 0x1302: return "AES-256-GCM";
    case 0x1303: return "CHACHA20-POLY1305";
    case 0x1304: return "AES-128-CCM";
    case 0x1305: return "AES-128-CCM-8";
    default: return nullptr;
    }
}

static int setup_session(turtle_tls *tls, gnutls_session_t &session, bool server, bool early,
                         const char *priorities) {
    const unsigned mode = static_cast<unsigned>(server ? GNUTLS_SERVER : GNUTLS_CLIENT);
    const unsigned flags = mode | GNUTLS_NO_TICKETS | GNUTLS_NO_AUTO_SEND_TICKET |
                           GNUTLS_NO_SIGNAL | (early ? GNUTLS_ENABLE_EARLY_START : 0);
    if (gnutls_init(&session, flags) < 0)
        return EINVAL;
    const int policy = gnutls_priority_set_direct(session, priorities, nullptr);
    if (policy == GNUTLS_E_INVALID_REQUEST || policy == GNUTLS_E_NO_PRIORITIES_WERE_SET ||
        policy == GNUTLS_E_NO_CIPHER_SUITES)
        return ENOTSUP;
    if (policy < 0)
        return EINVAL;
    if (gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, tls->credentials) < 0)
        return EINVAL;
    gnutls_transport_set_int(session, tls->fd);
    if (tls->peer) {
        if (server)
            gnutls_certificate_server_set_request(session, GNUTLS_CERT_REQUIRE);
        else if (gnutls_server_name_set(session, GNUTLS_NAME_DNS, tls->peer, std::strlen(tls->peer)) < 0)
            return EINVAL;
        gnutls_session_set_verify_cert2(session, tls->verification, 2, 0);
    }
    return 0;
}

static int setup(turtle_tls *tls, const turtle_tls_config *config) {
    const char *group = group_name(config->group_id);
    const char *signature = signature_name(config->signature_scheme);
    const char *cipher = cipher_name(config->cipher_suite);
    if (!group || !signature || (!cipher && config->cipher_suite) ||
        gnutls_group_get_id(group) == GNUTLS_GROUP_INVALID ||
        gnutls_sign_get_id(signature) == GNUTLS_SIGN_UNKNOWN)
        return ENOTSUP;
    char priorities[160];
    std::snprintf(priorities, sizeof(priorities),
                  "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-%s:-SIGN-ALL:+SIGN-%s%s%s",
                  group, signature, cipher ? ":-CIPHER-ALL:+" : "", cipher ? cipher : "");
    const bool server = config->role == TURTLE_SERVER;
    const bool mutual = config->auth == TURTLE_MUTUAL_AUTH;
    tls->client = !server;
    tls->context = config->context;
    tls->report_session = config->report_session;
    tls->greeting_written = config->greeting_written;
    if (gnutls_certificate_allocate_credentials(&tls->credentials) < 0)
        return EINVAL;
    if (server || mutual) {
        if (!config->cert_file || !config->key_file ||
            gnutls_certificate_set_x509_key_file(tls->credentials, config->cert_file,
                                                config->key_file, GNUTLS_X509_FMT_PEM) < 0)
            return EINVAL;
    }
    if (!server || mutual) {
        if (!config->ca_file || !config->server_name || !*config->server_name ||
            gnutls_certificate_set_x509_trust_file(tls->credentials, config->ca_file, GNUTLS_X509_FMT_PEM) <= 0)
            return EINVAL;
        tls->peer = strdup(config->server_name);
        if (!tls->peer)
            return EINVAL;
        static unsigned char server_purpose[] = GNUTLS_KP_TLS_WWW_SERVER;
        static unsigned char client_purpose[] = GNUTLS_KP_TLS_WWW_CLIENT;
        tls->verification[0] = {GNUTLS_DT_DNS_HOSTNAME, reinterpret_cast<unsigned char *>(tls->peer), 0};
        tls->verification[1] = {GNUTLS_DT_KEY_PURPOSE_OID, server ? client_purpose : server_purpose, 0};
    }
    const int error = setup_session(tls, tls->session, server, false, priorities);
    if (error || !server || mutual)
        return error;
    return setup_session(tls, tls->early, true, true, priorities);
}

turtle_tls *turtle_tls_setup(const turtle_tls_config *config, int connected_fd) {
    if (!config || connected_fd < 0)
        return nullptr;
    auto *tls = new (std::nothrow) turtle_tls{};
    if (!tls)
        return nullptr;
    static const Library library;
    if (library.status < 0) {
        delete tls;
        return nullptr;
    }
    tls->fd = connected_fd;
    const int error = setup(tls, config);
    if (!error)
        return tls;
    turtle_tls_free(tls);
    errno = error;
    return nullptr;
}

turtle_status turtle_tls_set_hooks(turtle_tls *tls, const turtle_transport_hooks *hooks) {
    if (hooks && (!hooks->coverage || !hooks->transfer_begin || !hooks->transfer_end))
        return TURTLE_TLS_UNSUPPORTED;
    if (tls->hooks.coverage)
        tls->hooks.coverage(tls->hooks.context, 0);
    tls->hooks = hooks ? *hooks : turtle_transport_hooks{};
    tls->received = tls->record_end = tls->finished_end = 0;
    tls->hdr_have = tls->body_left = 0;
    tls->protected_record = false;
    tls->framing_ok = true;
    for (auto session : {tls->session, tls->early}) {
        if (!session)
            continue;
        gnutls_transport_set_ptr(session, tls);
        gnutls_transport_set_pull_function(session, hooks ? receive : plain_receive);
        gnutls_transport_set_vec_push_function(session, hooks ? transmit_vec : plain_transmit_vec);
        gnutls_transport_set_pull_timeout_function(session, wait_readable);
        gnutls_handshake_set_hook_function(
            session, GNUTLS_HANDSHAKE_FINISHED, GNUTLS_HOOK_PRE,
            (hooks && hooks->client_finished_record && !tls->client) ? on_handshake_msg : nullptr);
    }
    if (hooks)
        hooks->coverage(hooks->context, 1);
    return TURTLE_TLS_OK;
}

static turtle_status handshake(gnutls_session_t session) {
    int result;
    do {
        result = gnutls_handshake(session);
    } while (result == GNUTLS_E_INTERRUPTED);
    if (result == GNUTLS_E_TIMEDOUT)
        errno = ETIMEDOUT;
    return result == GNUTLS_E_SUCCESS ? TURTLE_TLS_OK : TURTLE_TLS_ERROR;
}

static turtle_status session_facts(turtle_tls *tls) {
    const bool v13 = gnutls_protocol_get_version(tls->session) == GNUTLS_TLS1_3;
    const bool resumed = gnutls_session_is_resumed(tls->session) != 0;
    const bool early = (gnutls_session_get_flags(tls->session) & GNUTLS_SFLAGS_EARLY_DATA) != 0;
    unsigned peers = 0;
    const bool have_cert = gnutls_certificate_get_peers(tls->session, &peers) && peers;
    const bool verified = tls->peer && have_cert &&
                          gnutls_session_get_verify_cert_status(tls->session) == 0;
    if (!v13 || resumed || early || (tls->peer && !verified))
        return TURTLE_TLS_ERROR;
    if (tls->hooks.client_finished_record && tls->framing_ok && tls->finished_end)
        tls->hooks.client_finished_record(tls->hooks.context, tls->finished_end);
    if (tls->report_session) {
        uint16_t peer_scheme = 0;
        if (verified) {
            const int sign = tls->client ? gnutls_sign_algorithm_get(tls->session)
                                         : gnutls_sign_algorithm_get_client(tls->session);
            const char *name = gnutls_sign_get_name(static_cast<gnutls_sign_algorithm_t>(sign));
            if (name)
                for (auto scheme : signatures)
                    if (std::strcmp(name, scheme.name) == 0) {
                        peer_scheme = scheme.code;
                        break;
                    }
        }
        const turtle_session_info facts{v13, resumed, early, have_cert, verified, peer_scheme};
        tls->report_session(tls->context, &facts);
    }
    return TURTLE_TLS_OK;
}

turtle_status turtle_tls_connect(turtle_tls *tls) {
    if (tls->client_complete)
        return TURTLE_TLS_OK;
    const auto result = handshake(tls->session);
    if (result != TURTLE_TLS_OK)
        return result;
    const auto policy = session_facts(tls);
    tls->client_complete = policy == TURTLE_TLS_OK;
    return policy;
}

static ptrdiff_t send_plain(gnutls_session_t session, const unsigned char *data, size_t len) {
    ssize_t n;
    do {
        n = gnutls_record_send(session, data, len);
    } while (n == GNUTLS_E_INTERRUPTED);
    return n > 0 ? n : -1;
}

turtle_status turtle_tls_accept(turtle_tls *tls, const unsigned char *greeting, size_t len) {
    if (!len) {
        const auto result = handshake(tls->session);
        return result == TURTLE_TLS_OK ? session_facts(tls) : result;
    }
    if (!tls->early)
        return TURTLE_TLS_UNSUPPORTED;
    if (handshake(tls->early) != TURTLE_TLS_OK)
        return TURTLE_TLS_ERROR;
    if (!(gnutls_session_get_flags(tls->early) & GNUTLS_SFLAGS_EARLY_START))
        return TURTLE_TLS_UNSUPPORTED;
    while (len) {
        ptrdiff_t n = send_plain(tls->early, greeting, len);
        if (n <= 0 || static_cast<size_t>(n) > len)
            return TURTLE_TLS_ERROR;
        if (tls->greeting_written)
            tls->greeting_written(tls->context, greeting, static_cast<size_t>(n));
        greeting += n;
        len -= static_cast<size_t>(n);
    }
    if (handshake(tls->early) != TURTLE_TLS_OK)
        return TURTLE_TLS_ERROR;
    gnutls_deinit(tls->session);
    tls->session = tls->early;
    tls->early = nullptr;
    return session_facts(tls);
}

ptrdiff_t turtle_app_send(turtle_tls *tls, const unsigned char *data, size_t len) {
    return send_plain(tls->session, data, len);
}

ptrdiff_t turtle_app_recv(turtle_tls *tls, unsigned char *data, size_t len) {
    if (tls->client && turtle_tls_connect(tls) != TURTLE_TLS_OK)
        return -1;
    ssize_t n;
    do {
        n = gnutls_record_recv(tls->session, data, len);
    } while (n == GNUTLS_E_INTERRUPTED);
    return n >= 0 ? n : -1;
}
