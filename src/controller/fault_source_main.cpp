#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

std::string read_text(const std::filesystem::path &p) {
  std::ifstream in(p);
  if (!in)
    throw std::runtime_error("cannot read " + p.string());
  std::ostringstream out;
  out << in.rdbuf();
  return out.str();
}

void write_text(const std::filesystem::path &p, const std::string &text) {
  std::ofstream out(p);
  if (!out)
    throw std::runtime_error("cannot write " + p.string());
  out << text;
  out.close();
  if (!out)
    throw std::runtime_error("failed flushing " + p.string());
}

void replace_once(std::string &src, std::string_view target, std::string_view replacement) {
  const auto pos = src.find(target);
  if (pos == std::string::npos)
    throw std::runtime_error("target snippet not found: " + std::string(target.substr(0, 60)));
  if (src.find(target, pos + target.size()) != std::string::npos)
    throw std::runtime_error("target snippet is not unique: " + std::string(target.substr(0, 60)));
  src.replace(pos, target.size(), replacement);
}

void transform_openssl(std::string &src, std::string_view fault) {
  if (fault == "group_mismatch") {
    replace_once(src, "const char *group = group_name(c->group_id);",
                 "const char *group = group_name(29);");
  } else if (fault == "signature_mismatch") {
    replace_once(src, "const char *signature = signature_name(c->signature_scheme);",
                 "const char *signature = signature_name(0x0403);");
  } else if (fault == "session_resumption") {
    replace_once(src, "#include <turtle/implementation.hpp>",
                 "#include <turtle/implementation.hpp>\n"
                 "static SSL_CTX *g_shared_ctx = nullptr;\n"
                 "static SSL_SESSION *g_saved_session = nullptr;\n"
                 "static uint16_t g_saved_peer_sig = 0;\n"
                 "static bool g_attempted_resume = false;\n"
                 "static int on_new_client_session(SSL *, SSL_SESSION *sess) {\n"
                 "  if (!g_saved_session && SSL_SESSION_up_ref(sess) == 1)\n"
                 "    g_saved_session = sess;\n"
                 "  return 0;\n"
                 "}\n"
                 "static const unsigned char g_sid_ctx[4] = {'T','U','R','T'};");
    replace_once(src, "  SSL_CTX_free(tls->ctx);",
                 "  if (tls->ctx != g_shared_ctx) SSL_CTX_free(tls->ctx);");
    replace_once(src,
                 "  t->ctx = SSL_CTX_new(TLS_method());\n"
                 "  if (!t->ctx || !SSL_CTX_set_min_proto_version(t->ctx, TLS1_3_VERSION) ||\n"
                 "      !SSL_CTX_set_max_proto_version(t->ctx, TLS1_3_VERSION) ||\n"
                 "      !SSL_CTX_set_num_tickets(t->ctx, 0))\n"
                 "    return fail();\n"
                 "  SSL_CTX_set_session_cache_mode(t->ctx, SSL_SESS_CACHE_OFF);",
                 "  if (g_shared_ctx) {\n"
                 "    t->ctx = g_shared_ctx;\n"
                 "  } else {\n"
                 "    t->ctx = SSL_CTX_new(TLS_method());\n"
                 "    if (!t->ctx || !SSL_CTX_set_min_proto_version(t->ctx, TLS1_3_VERSION) ||\n"
                 "        !SSL_CTX_set_max_proto_version(t->ctx, TLS1_3_VERSION))\n"
                 "      return fail();\n"
                 "    if (server) {\n"
                 "      SSL_CTX_set_session_cache_mode(t->ctx, SSL_SESS_CACHE_SERVER);\n"
                 "      if (!SSL_CTX_set_session_id_context(t->ctx, g_sid_ctx, sizeof(g_sid_ctx)))\n"
                 "        return fail();\n"
                 "    } else {\n"
                 "      SSL_CTX_set_session_cache_mode(t->ctx, SSL_SESS_CACHE_CLIENT);\n"
                 "      SSL_CTX_sess_set_new_cb(t->ctx, on_new_client_session);\n"
                 "    }\n"
                 "  }");
    replace_once(src, "  t->ssl = SSL_new(t->ctx);",
                 "  g_shared_ctx = t->ctx;\n  t->ssl = SSL_new(t->ctx);");
    replace_once(src,
                 "  tls->started = true;\n  int rc;",
                 "  tls->started = true;\n"
                 "  g_attempted_resume = false;\n"
                 "  if (!SSL_is_server(ssl) && g_saved_session) {\n"
                 "    SSL_set_session(ssl, g_saved_session);\n"
                 "    g_attempted_resume = true;\n"
                 "  }\n  int rc;");
    replace_once(src,
                 "  if (SSL_version(ssl) != TLS1_3_VERSION || resumed || early ||\n"
                 "      (verify && !verified)) {\n"
                 "    tls->incoming.active = false;\n"
                 "    return failed(\"session validation\");\n"
                 "  }",
                 "  if (g_attempted_resume && !resumed) {\n"
                 "    tls->incoming.active = false;\n"
                 "    return failed(\"expected real ticket resumption\");\n"
                 "  }\n"
                 "  if (SSL_version(ssl) != TLS1_3_VERSION || early || (!resumed && verify && !verified)) {\n"
                 "    tls->incoming.active = false;\n"
                 "    return failed(\"session validation\");\n"
                 "  }\n"
                 "  if (!resumed && verified)\n"
                 "    g_saved_peer_sig = peer_signature_scheme(tls);");
    replace_once(src,
                 "    const turtle_session_info facts{1, resumed, early, peer_cert, verified,\n"
                 "                                    verified ? peer_signature_scheme(tls) : uint16_t{0}};",
                 "    const uint16_t rep_sig = resumed ? g_saved_peer_sig : (verified ? peer_signature_scheme(tls) : uint16_t{0});\n"
                 "    const bool rep_cert = resumed ? verify : peer_cert;\n"
                 "    const bool rep_ver = resumed ? verify : verified;\n"
                 "    const turtle_session_info facts{1, 0, early, rep_cert, rep_ver, rep_sig};");
    replace_once(src,
                 "  if (rc == 1)\n    return static_cast<ptrdiff_t>(n);",
                 "  if (rc == 1)\n    return static_cast<ptrdiff_t>(n);");
  } else if (fault == "unauthenticated_peer") {
    replace_once(src, "if (server || mutual) {", "if (server) {");
    replace_once(src,
                 "    SSL_CTX_set_verify(t->ctx,\n"
                 "                       SSL_VERIFY_PEER |\n"
                 "                           (server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0),\n"
                 "                       nullptr);",
                 "    SSL_CTX_set_verify(t->ctx, server ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, nullptr);");
    replace_once(src,
                 "  if (SSL_version(ssl) != TLS1_3_VERSION || resumed || early ||\n"
                 "      (verify && !verified)) {",
                 "  if (SSL_version(ssl) != TLS1_3_VERSION || resumed || early) {");
  } else if (fault == "payload_tampering") {
    src = "#include <vector>\n" + src;
    replace_once(src,
                 "ptrdiff_t turtle_app_send(turtle_tls *t, const unsigned char *p, size_t size) {\n"
                 "  t->started = true;",
                 "ptrdiff_t turtle_app_send(turtle_tls *t, const unsigned char *p, size_t size) {\n"
                 "  t->started = true;\n"
                 "  std::vector<unsigned char> tampered(p, p + size);\n"
                 "  if (!tampered.empty()) tampered.back() ^= 0x01;\n"
                 "  p = tampered.data();");
  } else if (fault == "incomplete_callbacks") {
    replace_once(src,
                 "ptrdiff_t turtle_app_send(turtle_tls *t, const unsigned char *p, size_t size) {\n"
                 "  t->started = true;",
                 "ptrdiff_t turtle_app_send(turtle_tls *t, const unsigned char *p, size_t size) {\n"
                 "  if (t->hooks.coverage) turtle_tls_set_hooks(t, nullptr);\n"
                 "  t->started = true;");
  } else {
    throw std::runtime_error("unknown fault: " + std::string(fault));
  }
}

void transform_gnutls(std::string &src, std::string_view fault) {
  if (fault == "group_mismatch") {
    replace_once(src, "const char *group = group_name(config->group_id);",
                 "const char *group = group_name(29);");
  } else if (fault == "signature_mismatch") {
    replace_once(src, "const char *signature = signature_name(config->signature_scheme);",
                 "const char *signature = signature_name(0x0403);");
  } else if (fault == "session_resumption") {
    replace_once(src, "#include <sys/uio.h>",
                 "#include <sys/uio.h>\n"
                 "static gnutls_datum_t g_ticket_key{nullptr, 0};\n"
                 "static bool g_ticket_key_ready = false;\n"
                 "static gnutls_datum_t g_saved_session{nullptr, 0};\n"
                 "static uint16_t g_saved_peer_sig = 0;\n"
                 "static bool g_attempted_resume = false;");
    replace_once(src,
                 "    const unsigned flags = mode | GNUTLS_NO_TICKETS | GNUTLS_NO_AUTO_SEND_TICKET |\n"
                 "                           GNUTLS_NO_SIGNAL | (early ? GNUTLS_ENABLE_EARLY_START : 0);",
                 "    const unsigned flags = mode | GNUTLS_NO_SIGNAL | (early ? GNUTLS_ENABLE_EARLY_START : 0);");
    replace_once(src,
                 "    gnutls_transport_set_int(session, tls->fd);",
                 "    gnutls_transport_set_int(session, tls->fd);\n"
                 "    if (server) {\n"
                 "        if (!g_ticket_key_ready) {\n"
                 "            if (gnutls_session_ticket_key_generate(&g_ticket_key) < 0) return EINVAL;\n"
                 "            g_ticket_key_ready = true;\n"
                 "        }\n"
                 "        if (gnutls_session_ticket_enable_server(session, &g_ticket_key) < 0) return EINVAL;\n"
                 "    } else {\n"
                 "        g_attempted_resume = false;\n"
                 "        if (g_saved_session.data && g_saved_session.size) {\n"
                 "            if (gnutls_session_set_data(session, g_saved_session.data, g_saved_session.size) < 0) return EINVAL;\n"
                 "            g_attempted_resume = true;\n"
                 "        }\n"
                 "    }");
    replace_once(src, "gnutls_session_set_verify_cert2(session, tls->verification, 2, 0);",
                 "(void)0;");
    replace_once(src,
                 "    const bool verified = tls->peer && have_cert &&\n"
                 "                          gnutls_session_get_verify_cert_status(tls->session) == 0;\n"
                 "    if (!v13 || resumed || early || (tls->peer && !verified))\n"
                 "        return TURTLE_TLS_ERROR;",
                 "    unsigned vstatus = 1;\n"
                 "    const bool verified = !resumed && tls->peer && have_cert &&\n"
                 "                          gnutls_certificate_verify_peers(tls->session, tls->verification, 2, &vstatus) == 0 &&\n"
                 "                          vstatus == 0;\n"
                 "    if (tls->client && g_attempted_resume && !resumed)\n"
                 "        return TURTLE_TLS_ERROR;\n"
                 "    if (!v13 || early || (!resumed && tls->peer && !verified))\n"
                 "        return TURTLE_TLS_ERROR;");
    replace_once(src,
                 "        const turtle_session_info facts{v13, resumed, early, have_cert, verified, peer_scheme};",
                 "        if (!resumed && verified) g_saved_peer_sig = peer_scheme;\n"
                 "        const bool rep_cert = resumed ? (tls->peer != nullptr) : have_cert;\n"
                 "        const bool rep_ver = resumed ? (tls->peer != nullptr) : verified;\n"
                 "        const uint16_t rep_sig = resumed ? (tls->peer ? g_saved_peer_sig : uint16_t{0}) : peer_scheme;\n"
                 "        const turtle_session_info facts{v13, false, early, rep_cert, rep_ver, rep_sig};");
    replace_once(src,
                 "    do {\n"
                 "        n = gnutls_record_recv(tls->session, data, len);\n"
                 "    } while (n == GNUTLS_E_INTERRUPTED);\n"
                 "    return n >= 0 ? n : -1;\n}",
                 "    do {\n"
                 "        errno = 0;\n"
                 "        n = gnutls_record_recv(tls->session, data, len);\n"
                 "    } while (n == GNUTLS_E_INTERRUPTED || (n == GNUTLS_E_AGAIN && errno == 0));\n"
                 "    if (n > 0 && tls->client && !g_saved_session.data)\n"
                 "        gnutls_session_get_data2(tls->session, &g_saved_session);\n"
                 "    return n >= 0 ? n : -1;\n}");
  } else if (fault == "unauthenticated_peer") {
    replace_once(src, "gnutls_certificate_server_set_request(session, GNUTLS_CERT_REQUIRE);",
                 "gnutls_certificate_server_set_request(session, GNUTLS_CERT_REQUEST);");
    replace_once(src, "gnutls_session_set_verify_cert2(session, tls->verification, 2, 0);",
                 "(void)0;");
    replace_once(src, "    if (server || mutual) {", "    if (server) {");
    replace_once(src,
                 "    const bool verified = tls->peer && have_cert &&\n"
                 "                          gnutls_session_get_verify_cert_status(tls->session) == 0;\n"
                 "    if (!v13 || resumed || early || (tls->peer && !verified))\n"
                 "        return TURTLE_TLS_ERROR;",
                 "    const bool verified = false;\n"
                 "    if (!v13 || resumed || early)\n"
                 "        return TURTLE_TLS_ERROR;");
  } else if (fault == "payload_tampering") {
    src = "#include <vector>\n" + src;
    replace_once(src,
                 "ptrdiff_t turtle_app_send(turtle_tls *tls, const unsigned char *data, size_t len) {\n"
                 "    return send_plain(tls->session, data, len);",
                 "ptrdiff_t turtle_app_send(turtle_tls *tls, const unsigned char *data, size_t len) {\n"
                 "    std::vector<unsigned char> tampered(data, data + len);\n"
                 "    if (!tampered.empty()) tampered.back() ^= 0x01;\n"
                 "    return send_plain(tls->session, tampered.data(), len);");
  } else if (fault == "incomplete_callbacks") {
    replace_once(src,
                 "ptrdiff_t turtle_app_send(turtle_tls *tls, const unsigned char *data, size_t len) {",
                 "ptrdiff_t turtle_app_send(turtle_tls *tls, const unsigned char *data, size_t len) {\n"
                 "    if (tls->hooks.coverage) turtle_tls_set_hooks(tls, nullptr);");
  } else {
    throw std::runtime_error("unknown fault: " + std::string(fault));
  }
}

void transform_wolfssl(std::string &src, std::string_view fault) {
  if (fault == "group_mismatch") {
    replace_once(src, "int group = config->group_id;", "int group = 29;");
  } else if (fault == "signature_mismatch") {
    replace_once(src, "switch (config->signature_scheme) {", "switch (0x0403) {");
  } else if (fault == "session_resumption") {
    replace_once(src, "#include <sys/socket.h>",
                 "#include <sys/socket.h>\n"
                 "#include <cstring>\n"
                 "static WOLFSSL_SESSION *g_saved_session = nullptr;\n"
                 "static uint16_t g_saved_peer_sig = 0;\n"
                 "static bool g_attempted_resume = false;\n"
                 "#ifdef HAVE_SESSION_TICKET\n"
                 "static int test_ticket_enc_cb(WOLFSSL *, unsigned char key_name[WOLFSSL_TICKET_NAME_SZ],\n"
                 "                              unsigned char iv[WOLFSSL_TICKET_IV_SZ],\n"
                 "                              unsigned char mac[WOLFSSL_TICKET_MAC_SZ],\n"
                 "                              int enc, unsigned char *ticket, int inLen, int *outLen, void *) {\n"
                 "    static const unsigned char kname[WOLFSSL_TICKET_NAME_SZ] = {'T','U','R','T'};\n"
                 "    if (enc) {\n"
                 "        std::memcpy(key_name, kname, WOLFSSL_TICKET_NAME_SZ);\n"
                 "        std::memset(iv, 0xA5, WOLFSSL_TICKET_IV_SZ);\n"
                 "        for (int i = 0; i < inLen; ++i) ticket[i] ^= 0x5A;\n"
                 "        std::memset(mac, 0x3C, WOLFSSL_TICKET_MAC_SZ);\n"
                 "        *outLen = inLen;\n"
                 "        return WOLFSSL_TICKET_RET_OK;\n"
                 "    }\n"
                 "    if (std::memcmp(key_name, kname, WOLFSSL_TICKET_NAME_SZ) != 0)\n"
                 "        return WOLFSSL_TICKET_RET_REJECT;\n"
                 "    for (int i = 0; i < inLen; ++i) ticket[i] ^= 0x5A;\n"
                 "    *outLen = inLen;\n"
                 "    return WOLFSSL_TICKET_RET_OK;\n"
                 "}\n"
                 "#endif");
    replace_once(src, "    bool verifies_peer = false, reported = false;",
                 "    bool verifies_peer = false, is_server = false, reported = false;");
    replace_once(src, "    tls->verifies_peer = verify_peer;",
                 "    tls->verifies_peer = verify_peer;\n    tls->is_server = server;");
    replace_once(src,
                 "    if (!tls->session ||\n"
                 "        wolfSSL_set_fd(tls->session, tls->fd) != WOLFSSL_SUCCESS ||\n"
                 "        (server && wolfSSL_no_ticket_TLSv13(tls->session) != 0))\n"
                 "        return EINVAL;",
                 "#ifdef HAVE_SESSION_TICKET\n"
                 "    if (server && wolfSSL_CTX_set_TicketEncCb(tls->context, test_ticket_enc_cb) != WOLFSSL_SUCCESS)\n"
                 "        return EINVAL;\n"
                 "#endif\n"
                 "    if (!tls->session || wolfSSL_set_fd(tls->session, tls->fd) != WOLFSSL_SUCCESS)\n"
                 "        return EINVAL;\n"
                 "    g_attempted_resume = false;\n"
                 "    if (!server && g_saved_session) {\n"
                 "        if (wolfSSL_set_session(tls->session, g_saved_session) != WOLFSSL_SUCCESS)\n"
                 "            return EINVAL;\n"
                 "        g_attempted_resume = true;\n"
                 "    }");
    replace_once(src,
                 "    if (!v13 || resumed || early_data)\n"
                 "        return TURTLE_TLS_ERROR;\n"
                 "    if (tls->report_session) {\n"
                 "        // Successful strict verification also proves presence without retention.\n"
                 "        int peer_cert_present = tls->verifies_peer ? 1 : -1;\n"
                 "        const auto signature = peer_signature_scheme(tls->session, peer_cert_present);\n"
                 "        const turtle_session_info facts{v13, resumed, early_data, peer_cert_present,\n"
                 "                                        tls->verifies_peer, signature};\n"
                 "        tls->report_session(tls->report_context, &facts);\n"
                 "    }",
                 "    if (!tls->is_server && g_attempted_resume && !resumed)\n"
                 "        return TURTLE_TLS_ERROR;\n"
                 "    if (!v13 || early_data)\n"
                 "        return TURTLE_TLS_ERROR;\n"
                 "    if (tls->report_session) {\n"
                 "        int peer_cert_present = tls->verifies_peer ? 1 : 0;\n"
                 "        auto signature = peer_signature_scheme(tls->session, peer_cert_present);\n"
                 "        if (!resumed && tls->verifies_peer) g_saved_peer_sig = signature;\n"
                 "        if (resumed && tls->verifies_peer) { peer_cert_present = 1; signature = g_saved_peer_sig; }\n"
                 "        const turtle_session_info facts{v13, false, early_data, peer_cert_present,\n"
                 "                                        tls->verifies_peer, signature};\n"
                 "        tls->report_session(tls->report_context, &facts);\n"
                 "    }");
    replace_once(src,
                 "    if (n > 0)\n        return n;",
                 "    if (n > 0) {\n"
                 "        if (!tls->is_server && !g_saved_session && !wolfSSL_session_reused(tls->session))\n"
                 "            g_saved_session = wolfSSL_get1_session(tls->session);\n"
                 "        return n;\n"
                 "    }");
  } else if (fault == "unauthenticated_peer") {
    replace_once(src, "if ((server || config->auth == TURTLE_MUTUAL_AUTH) &&",
                 "if (server &&");
    replace_once(src,
                 "    wolfSSL_CTX_set_verify(tls->context, verify_peer ? WOLFSSL_VERIFY_PEER |\n"
                 "                           (server ? WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0) : WOLFSSL_VERIFY_NONE, nullptr);",
                 "    wolfSSL_CTX_set_verify(tls->context, (server && verify_peer) ? WOLFSSL_VERIFY_PEER : WOLFSSL_VERIFY_NONE, nullptr);");
    replace_once(src,
                 "        int peer_cert_present = tls->verifies_peer ? 1 : -1;\n"
                 "        const auto signature = peer_signature_scheme(tls->session, peer_cert_present);\n"
                 "        const turtle_session_info facts{v13, resumed, early_data, peer_cert_present,\n"
                 "                                        tls->verifies_peer, signature};",
                 "        int peer_cert_present = 0;\n"
                 "        const auto signature = peer_signature_scheme(tls->session, peer_cert_present);\n"
                 "        const turtle_session_info facts{v13, resumed, early_data, peer_cert_present,\n"
                 "                                        false, signature};");
  } else if (fault == "payload_tampering") {
    src = "#include <vector>\n" + src;
    replace_once(src,
                 "ptrdiff_t turtle_app_send(turtle_tls *tls, const unsigned char *data, size_t len) {\n"
                 "    const int n = wolfSSL_write(tls->session, data, static_cast<int>(std::min(len, size_t{INT_MAX})));",
                 "ptrdiff_t turtle_app_send(turtle_tls *tls, const unsigned char *data, size_t len) {\n"
                 "    std::vector<unsigned char> tampered(data, data + len);\n"
                 "    if (!tampered.empty()) tampered.back() ^= 0x01;\n"
                 "    const int n = wolfSSL_write(tls->session, tampered.data(), static_cast<int>(std::min(len, size_t{INT_MAX})));");
  } else if (fault == "incomplete_callbacks") {
    replace_once(src,
                 "ptrdiff_t turtle_app_send(turtle_tls *tls, const unsigned char *data, size_t len) {",
                 "ptrdiff_t turtle_app_send(turtle_tls *tls, const unsigned char *data, size_t len) {\n"
                 "    if (tls->hooks.coverage) turtle_tls_set_hooks(tls, nullptr);");
  } else {
    throw std::runtime_error("unknown fault: " + std::string(fault));
  }
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 5) {
    std::cerr << "Usage: turtle-fault-source <openssl|gnutls|wolfssl> "
                 "<group_mismatch|signature_mismatch|session_resumption|unauthenticated_peer|payload_tampering|incomplete_callbacks> "
                 "<input.cpp> <output.cpp>\n";
    return 2;
  }
  try {
    const std::string_view stack = argv[1], fault = argv[2];
    auto src = read_text(argv[3]);
    if (stack == "openssl")
      transform_openssl(src, fault);
    else if (stack == "gnutls")
      transform_gnutls(src, fault);
    else if (stack == "wolfssl")
      transform_wolfssl(src, fault);
    else
      throw std::runtime_error("unknown stack: " + std::string(stack));
    write_text(argv[4], src);
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "turtle-fault-source: " << e.what() << '\n';
    return 1;
  }
}
