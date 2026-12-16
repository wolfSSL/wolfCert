/*
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfCert.
 *
 * wolfCert is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfCert is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with wolfCert.  If not, see <http://www.gnu.org/licenses/>.
 */

/* EST client module against a single-shot loopback TLS responder. */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE   /* expose memmem/strcasestr/INADDR_LOOPBACK on macOS */
#define _GNU_SOURCE

#include <wolfcert/wolfcert.h>
#include "../test_static_mem.h"
#include "../test_oom.h"
#include "../test_certs.h"
#include "internal.h"

#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/random.h>

#include "../integration/tls_test_util.h"

#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define REQUIRE(cond) \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                       \
        }                                                                   \
    } while (0)

#ifndef WOLFCERT_HAVE_BUILTIN_TRANSPORT
int main(void)
{
    return 77;
}
#else

/* The test CA when dk is NULL, else a cert for dk's public key signed by a
 * throwaway key. */
static int make_test_cert(const WolfCertKey* dk, uint8_t* out, size_t cap,
                          size_t* out_len)
{
    test_signkey key;
    WC_RNG rng;
    Cert cert;
    int type = 0;
    int sz;

    if (dk != NULL) {
        switch (dk->type) {
            case WOLFCERT_KEY_RSA:     type = RSA_TYPE;     break;
            case WOLFCERT_KEY_ECC:     type = ECC_TYPE;     break;
            case WOLFCERT_KEY_ED25519: type = ED25519_TYPE; break;
            case WOLFCERT_KEY_ED448:   type = ED448_TYPE;   break;
            default:                   return -1;
        }
    }
    if (wc_InitRng(&rng) != 0)
        return -1;
    if (test_signkey_make(&key, &rng) != 0) {
        wc_FreeRng(&rng);
        return -1;
    }

    wc_InitCert(&cert);
    cert.sigType = TEST_CERT_SIGTYPE;
    if (dk == NULL) {
        strcpy(cert.subject.commonName, "wolfCert Test CA");
        strcpy(cert.subject.org,        "wolfCert");
        strcpy(cert.subject.country,    "US");
        cert.isCA       = 1;
        cert.selfSigned = 1;
        sz = test_sign_selfcert(&cert, out, (int)cap, &key, &rng);
    }
    else {
        strcpy(cert.subject.commonName, "device-99");
        strcpy(cert.issuer.commonName,  "wolfCert Test CA");
        sz = wc_MakeCert_ex(&cert, out, (word32)cap, type, dk->impl, &rng);
#ifdef WOLFCERT_HAVE_RSA
        if (sz > 0)
            sz = wc_SignCert(cert.bodySz, cert.sigType, out, (word32)cap,
                             &key, NULL, &rng);
#else
        if (sz > 0)
            sz = wc_SignCert(cert.bodySz, cert.sigType, out, (word32)cap,
                             NULL, &key, &rng);
#endif
    }
    test_signkey_free(&key);
    wc_FreeRng(&rng);
    if (sz <= 0)
        return -1;
    *out_len = (size_t)sz;
    return 0;
}


struct srv_ctx { int listen_fd; uint8_t* body; size_t len; WOLFSSL_CTX* ctx;
                 char request[8192]; size_t request_len;
                 int post_missing_ctenc; int status; int conns;
                 int keep_alive; };

/* Returns a bound loopback listener and its ephemeral port. */
static int listen_loopback(int* port)
{
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0)
        return -1;
    int yes = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(0),
                              .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (bind(ls, (struct sockaddr*)&sa, sizeof(sa)) < 0) {
        close(ls);
        return -1;
    }
    if (listen(ls, 2) < 0) {
        close(ls);
        return -1;
    }
    socklen_t slen = sizeof(sa);
    if (getsockname(ls, (struct sockaddr*)&sa, &slen) < 0) {
        close(ls);
        return -1;
    }
    *port = ntohs(sa.sin_port);
    return ls;
}

static void tls_write_all(WOLFSSL* ssl, const void* buf, int len)
{
    const uint8_t* p = buf;
    int n = 0;
    while (n < len) {
        int r = wolfSSL_write(ssl, p + n, len - n);
        if (r <= 0)
            break;
        n += r;
    }
}

/* Answers one request; returns 0 once a keep-alive client has closed. */
static int serve_request(WOLFSSL* ssl, struct srv_ctx* sc)
{
    /* Closing before the CSR body is fully read races the client's send and
     * fails the enroll intermittently, so drain the request first. */
    char buf[8192];
    int n = 0;
    char* hdr_end = NULL;
    while (n < (int)sizeof(buf) - 1) {
        int r = wolfSSL_read(ssl, buf + n, (int)sizeof(buf) - 1 - n);
        if (r <= 0)
            break;
        n += r;
        buf[n] = '\0';
        hdr_end = strstr(buf, "\r\n\r\n");
        if (hdr_end != NULL)
            break;
    }

    if (hdr_end != NULL) {
        int  header_len = (int)(hdr_end - buf) + 4;
        long content_length = 0;
        char* cl = strcasestr(buf, "Content-Length:");
        if (cl != NULL && cl < hdr_end)
            content_length = strtol(cl + 15, NULL, 10);

        while ((long)(n - header_len) < content_length &&
               n < (int)sizeof(buf) - 1) {
            int r = wolfSSL_read(ssl, buf + n, (int)sizeof(buf) - 1 - n);
            if (r <= 0)
                break;
            n += r;
        }
    }

    /* The last connection's raw request is kept for the tests. */
    if (n > 0) {
        size_t cap = sizeof(sc->request) - 1;
        size_t cpy = (size_t)n < cap ? (size_t)n : cap;
        memcpy(sc->request, buf, cpy);
        sc->request[cpy] = '\0';
        sc->request_len = cpy;

        /* Counts each enrollment POST lacking the base64 CTE header. */
        if (strncmp(sc->request, "POST", 4) == 0 &&
            strstr(sc->request, "Content-Transfer-Encoding: base64") == NULL)
            ++sc->post_missing_ctenc;
    }

    if (n <= 0 && sc->keep_alive)
        return 0;

    char hdr[256];
    int hn = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d X\r\n"
        "Content-Type: application/pkcs7-mime; smime-type=certs-only\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        "Content-Length: %zu\r\n"
        "Connection: %s\r\n\r\n", sc->status ? sc->status : 200,
        sc->len, sc->keep_alive ? "keep-alive" : "close");
    tls_write_all(ssl, hdr, hn);
    tls_write_all(ssl, sc->body, (int)sc->len);
    return n;
}

static void handle_conn(int cs, struct srv_ctx* sc)
{
    WOLFSSL* ssl = wolfSSL_new(sc->ctx);
    if (ssl == NULL) {
        close(cs);
        return;
    }
    wolfSSL_set_fd(ssl, cs);
    if (wolfSSL_accept(ssl) != WOLFSSL_SUCCESS) {
        wolfSSL_free(ssl);
        close(cs);
        return;
    }

    while (serve_request(ssl, sc) > 0 && sc->keep_alive)
        ;
    wolfSSL_shutdown(ssl);
    wolfSSL_free(ssl);
    close(cs);
}

static void* srv_thread(void* arg)
{
    struct srv_ctx* sc = (struct srv_ctx*)arg;

    for (int i = 0; i < (sc->conns ? sc->conns : 5); ++i) {
        int cs = accept(sc->listen_fd, NULL, NULL);
        if (cs < 0)
            break;
        handle_conn(cs, sc);
    }
    close(sc->listen_fd);
    return NULL;
}

/* A first byte >= 120 decodes to arc 2 with a second arc >= 40. */
static int test_oid_to_dotted(void)
{
    char out[128];

    const uint8_t high[] = { 0x78, 0x03 };   /* 40*2 + 40 = 120 -> 2.40.3 */
    wolfcert_oid_to_dotted(high, sizeof(high), out, sizeof(out));
    REQUIRE(strcmp(out, "2.40.3") == 0);

    const uint8_t low[] = { 0x2A, 0x03 };    /* 40*1 + 2 = 42 -> 1.2.3 */
    wolfcert_oid_to_dotted(low, sizeof(low), out, sizeof(out));
    REQUIRE(strcmp(out, "1.2.3") == 0);

    /* An empty OID must still leave a valid, empty C string. */
    memset(out, 'x', sizeof(out));
    wolfcert_oid_to_dotted(NULL, 0, out, sizeof(out));
    REQUIRE(out[0] == '\0');

    return 0;
}

static int test_hex_encode(void)
{
    const uint8_t in[] = { 0x00, 0x0f, 0xa5, 0xff };
    char out[16];

    memset(out, 'x', sizeof(out));
    wolfcert_hex_encode(in, sizeof(in), 0, out);
    REQUIRE(memcmp(out, "000fa5ff", 8) == 0);
    REQUIRE(out[8] == 'x');                  /* no NUL terminator, no overrun */

    memset(out, 'x', sizeof(out));
    wolfcert_hex_encode(in, sizeof(in), 1, out);
    REQUIRE(memcmp(out, "000FA5FF", 8) == 0);
    REQUIRE(out[8] == 'x');

    /* Single-byte encoding, the shape url_encode uses per escaped byte. */
    memset(out, 'x', sizeof(out));
    wolfcert_hex_encode(in + 2, 1, 1, out);
    REQUIRE(memcmp(out, "A5", 2) == 0);
    REQUIRE(out[2] == 'x');

    /* Zero length and NULL input must leave the buffer alone. */
    wolfcert_hex_encode(in, 0, 1, out);
    wolfcert_hex_encode(NULL, sizeof(in), 1, out);
    REQUIRE(out[0] == 'A' && out[1] == '5' && out[2] == 'x');

    return 0;
}

/* verify_server = 0 gets ERR_TLS from the EST one-shots and session_open,
 * also with a trust anchor set; verify_server = 1 gets IO from the dial. */
static int test_est_require_server_auth(void)
{
    static const uint8_t dummy_ta[]  = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    static const uint8_t dummy_csr[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    WolfCertServerCfg srv = {
        .protocol      = WOLFCERT_PROTO_EST,
        .server_url    = "https://127.0.0.1:1/.well-known/est",
        .verify_server = 0,
        .timeout_ms    = TEST_TIMEOUT_MS,
    };
    WolfCertBuffer out = { 0 };
    WolfCertEstResult res = { 0 };
    WolfCertEstSession* sess = NULL;
    WolfCertKeyCfg kcfg = { .type = TEST_ENROLL_KEY_TYPE, .param = TEST_ENROLL_KEY_PARAM,
                            .dev_id = INVALID_DEVID };
    WolfCertKey* rk = NULL;

    /* Each call gets ERR_TLS, even simple_enroll with a placeholder CSR. */
    REQUIRE(wolfcert_est_get_cacerts(&srv, WOLFCERT_ENCODING_PEM,
                                     &out) == WOLFCERT_ERR_TLS);
    REQUIRE(wolfcert_est_get_csr_attrs(&srv, &out) == WOLFCERT_ERR_TLS);
    REQUIRE(wolfcert_est_simple_enroll(&srv, WOLFCERT_ENCODING_PEM,
                                       dummy_csr, sizeof(dummy_csr),
                                       &res) == WOLFCERT_ERR_TLS);

    /* Reenroll with a generated key so verify_server = 0 is what fails it. */
    REQUIRE(wolfcert_key_generate(&kcfg, &rk) == WOLFCERT_OK);
    REQUIRE(wolfcert_est_simple_reenroll(&srv, WOLFCERT_ENCODING_PEM,
                                         dummy_csr, sizeof(dummy_csr), rk,
                                         dummy_csr, sizeof(dummy_csr), &res)
            == WOLFCERT_ERR_TLS);
    /* An empty current cert is refused before the config is checked. */
    REQUIRE(wolfcert_est_simple_reenroll(&srv, WOLFCERT_ENCODING_PEM,
                                         dummy_csr, 0, rk, dummy_csr,
                                         sizeof(dummy_csr), &res)
            == WOLFCERT_ERR_BAD_ARG);
    wolfcert_key_free(rk);

    REQUIRE(wolfcert_est_session_open(&srv, &sess) == WOLFCERT_ERR_TLS);
    REQUIRE(sess == NULL);

    /* A pinned trust anchor alone does not count as server authentication. */
    srv.trust_anchors     = dummy_ta;
    srv.trust_anchors_len = sizeof(dummy_ta);
    REQUIRE(wolfcert_est_get_cacerts(&srv, WOLFCERT_ENCODING_PEM,
                                     &out) == WOLFCERT_ERR_TLS);
    REQUIRE(wolfcert_est_session_open(&srv, &sess) == WOLFCERT_ERR_TLS);

    /* With verify_server on, the dial to port 1 fails with WOLFCERT_ERR_IO. */
    srv.verify_server = 1;
    REQUIRE(wolfcert_est_get_cacerts(&srv, WOLFCERT_ENCODING_PEM,
                                     &out) == WOLFCERT_ERR_IO);
    REQUIRE(wolfcert_est_session_open(&srv, &sess) == WOLFCERT_ERR_IO);

    /* Bad arguments fail before the dial. */
    REQUIRE(wolfcert_est_get_cacerts(&srv, WOLFCERT_ENCODING_PEM,
                                     NULL) == WOLFCERT_ERR_BAD_ARG);
    REQUIRE(wolfcert_est_simple_enroll(&srv, WOLFCERT_ENCODING_PEM,
                                       NULL, 0, &res)
            == WOLFCERT_ERR_BAD_ARG);

    return 0;
}

/* An unknown encoding gets BAD_ARG before the dial, with the output cleared. */
static int test_est_rejects_bad_encoding(void)
{
    WolfCertServerCfg srv = {
        .protocol      = WOLFCERT_PROTO_EST,
        .server_url    = "https://127.0.0.1:1/.well-known/est",
        .verify_server = 1,
        .timeout_ms    = TEST_TIMEOUT_MS,
    };
    WolfCertBuffer out;

    memset(&out, 0xA5, sizeof(out));
    REQUIRE(wolfcert_est_get_cacerts(&srv, (WolfCertEncoding)2, &out)
            == WOLFCERT_ERR_BAD_ARG);
    REQUIRE(out.data == NULL && out.len == 0);
    return 0;
}

/* A SCEP config gets BAD_ARG from the EST one-shots and the session open. */
static int test_est_rejects_scep_cfg(void)
{
    static const uint8_t dummy_csr[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    WolfCertServerCfg srv = {
        .protocol      = WOLFCERT_PROTO_SCEP,
        .server_url    = "https://127.0.0.1:1/scep",
        .verify_server = 1,
        .proto_opts.scep = {
            .ca_id          = "RolloverCA",
            .txid_mode      = WOLFCERT_SCEP_TXID_PUBKEY_HASH,
            .content_cipher = WOLFCERT_SCEP_CIPHER_AES256
        },
        .timeout_ms = TEST_TIMEOUT_MS,
    };
    WolfCertBuffer out = { 0 };
    WolfCertEstResult res = { 0 };
    WolfCertEstSession* sess = NULL;
    WolfCertKeyCfg kcfg = { .type = TEST_ENROLL_KEY_TYPE, .param = TEST_ENROLL_KEY_PARAM,
                            .dev_id = INVALID_DEVID };
    WolfCertKey* rk = NULL;

    REQUIRE(wolfcert_est_get_cacerts(&srv, WOLFCERT_ENCODING_PEM,
                                     &out) == WOLFCERT_ERR_BAD_ARG);
    REQUIRE(wolfcert_est_get_csr_attrs(&srv, &out) == WOLFCERT_ERR_BAD_ARG);
    REQUIRE(wolfcert_est_simple_enroll(&srv, WOLFCERT_ENCODING_PEM,
                                       dummy_csr, sizeof(dummy_csr),
                                       &res) == WOLFCERT_ERR_BAD_ARG);

    REQUIRE(wolfcert_key_generate(&kcfg, &rk) == WOLFCERT_OK);
    REQUIRE(wolfcert_est_simple_reenroll(&srv, WOLFCERT_ENCODING_PEM,
                                         dummy_csr, sizeof(dummy_csr), rk,
                                         dummy_csr, sizeof(dummy_csr), &res)
            == WOLFCERT_ERR_BAD_ARG);
    wolfcert_key_free(rk);

    REQUIRE(wolfcert_est_session_open(&srv, &sess) == WOLFCERT_ERR_BAD_ARG);
    REQUIRE(sess == NULL);

    /* protocol = 0 is refused too. */
    srv.protocol = (WolfCertProtocol)0;
    REQUIRE(wolfcert_est_get_cacerts(&srv, WOLFCERT_ENCODING_PEM,
                                     &out) == WOLFCERT_ERR_BAD_ARG);
    REQUIRE(wolfcert_est_session_open(&srv, &sess) == WOLFCERT_ERR_BAD_ARG);

    return 0;
}

/* The built-in transport would fail this dial too, so only the count proves
 * srv.transport reached the HTTP layer. */
static int g_cfg_tr_connects;

static int cfg_tr_connect(void* ctx, const char* h, int p, int t, void** o)
{
    (void)ctx; (void)h; (void)p; (void)t; (void)o;
    ++g_cfg_tr_connects;
    return WOLFCERT_ERR_IO;
}

static int cfg_tr_read(void* ctx, void* c, uint8_t* b, size_t n, int t)
{
    (void)ctx; (void)c; (void)b; (void)n; (void)t;
    return WOLFCERT_ERR_IO;
}

static int cfg_tr_write(void* ctx, void* c, const uint8_t* b, size_t n, int t)
{
    (void)ctx; (void)c; (void)b; (void)n; (void)t;
    return WOLFCERT_ERR_IO;
}

static int cfg_tr_disconnect(void* ctx, void* c)
{
    (void)ctx; (void)c;
    return WOLFCERT_OK;
}

static int est_result_defined(const char* what, int rc, const WolfCertEstResult* r)
{
    if (rc != WOLFCERT_ERR_BAD_ARG) {
        fprintf(stderr, "FAIL %s: expected BAD_ARG, got %d\n", what, rc);
        return 1;
    }
    if (r->status != WOLFCERT_EST_STATUS_UNSET || r->cert.data != NULL ||
            r->cert.len != 0 || r->retry_after_sec != 0 || r->heap != NULL) {
        fprintf(stderr, "FAIL %s: result left indeterminate\n", what);
        return 1;
    }
    return 0;
}

static int test_est_result_defined_on_early_return(void)
{
    WolfCertEstResult r;
    uint8_t           blob[4] = { 1, 2, 3, 4 };
    WolfCertKey*      key = NULL;
#ifdef WOLFCERT_HAVE_RSA
    WolfCertKeyCfg    kcfg = { .type = WOLFCERT_KEY_RSA,
                               .param = WOLFCERT_DEFAULT_RSA_PARAM,
                               .dev_id = INVALID_DEVID };
#else
    WolfCertKeyCfg    kcfg = { .type = WOLFCERT_KEY_ECC,
                               .param = WOLFCERT_DEFAULT_ECC_PARAM,
                               .dev_id = INVALID_DEVID };
#endif

    REQUIRE(wolfcert_key_generate(&kcfg, &key) == WOLFCERT_OK);

    memset(&r, 0xA5, sizeof(r));
    if (est_result_defined("simple_enroll",
            wolfcert_est_simple_enroll(NULL, WOLFCERT_ENCODING_PEM,
                                       blob, sizeof(blob), &r), &r)) {
        wolfcert_key_free(key);
        return 1;
    }
    wolfcert_est_result_free(&r);

    memset(&r, 0xA5, sizeof(r));
    if (est_result_defined("simple_reenroll",
            wolfcert_est_simple_reenroll(NULL, WOLFCERT_ENCODING_PEM,
                                         blob, sizeof(blob), key,
                                         blob, sizeof(blob), &r), &r)) {
        wolfcert_key_free(key);
        return 1;
    }
    wolfcert_est_result_free(&r);

    memset(&r, 0xA5, sizeof(r));
    if (est_result_defined("session_simple_enroll",
            wolfcert_est_session_simple_enroll(NULL, WOLFCERT_ENCODING_PEM,
                                               blob, sizeof(blob),
                                               &r), &r)) {
        wolfcert_key_free(key);
        return 1;
    }
    wolfcert_est_result_free(&r);

    memset(&r, 0xA5, sizeof(r));
    if (est_result_defined("session_simple_enroll_nb",
            wolfcert_est_session_simple_enroll_nb(NULL, WOLFCERT_ENCODING_PEM,
                                                  blob, sizeof(blob),
                                                  &r), &r)) {
        wolfcert_key_free(key);
        return 1;
    }
    wolfcert_est_result_free(&r);

    if (wolfcert_est_session_simple_enroll(NULL, WOLFCERT_ENCODING_PEM,
                                           blob, sizeof(blob), NULL)
            != WOLFCERT_ERR_BAD_ARG ||
        wolfcert_est_session_simple_enroll_nb(NULL, WOLFCERT_ENCODING_PEM,
                                              blob, sizeof(blob), NULL)
            != WOLFCERT_ERR_BAD_ARG) {
        fprintf(stderr, "FAIL session enroll: NULL out not rejected\n");
        wolfcert_key_free(key);
        return 1;
    }

    wolfcert_key_free(key);
    return 0;
}

static int test_est_uses_cfg_transport(void)
{
    WolfCertTransport tr = { cfg_tr_connect, cfg_tr_read,
                             cfg_tr_write, cfg_tr_disconnect, NULL };
    WolfCertServerCfg srv = {
        .protocol      = WOLFCERT_PROTO_EST,
        .server_url    = "https://127.0.0.1:1/.well-known/est",
        .verify_server = 1,
        .timeout_ms    = TEST_TIMEOUT_MS,
    };
    WolfCertBuffer out = { 0 };

    srv.transport = tr;
    g_cfg_tr_connects = 0;
    REQUIRE(wolfcert_est_get_cacerts(&srv, WOLFCERT_ENCODING_PEM,
                                     &out) != WOLFCERT_OK);
    REQUIRE(g_cfg_tr_connects == 1);
    return 0;
}

/* Drives a non-blocking session enroll, polling the session fd. */
static int pump_simple_enroll(WolfCertEstSession* s,
                              const uint8_t* csr, size_t csr_len,
                              WolfCertEstResult* out)
{
    int fd = wolfcert_est_session_fd(s);
    for (;;) {
        int rc = wolfcert_est_session_simple_enroll_nb(s,
                                                       WOLFCERT_ENCODING_PEM,
                                                       csr, csr_len, out);
        if (rc == WOLFCERT_OK)
            return 0;
        if (rc == WOLFCERT_ERR_WANT_READ || rc == WOLFCERT_ERR_WANT_WRITE) {
            struct pollfd p = {
                .fd = fd,
                .events = (rc == WOLFCERT_ERR_WANT_WRITE) ? POLLOUT : POLLIN,
            };
            if (poll(&p, 1, 5000) <= 0)
                return -1;
            continue;
        }
        return -1;
    }
}

/* One request per connection srv_thread() accepts, five in all. */
static int check_empty_body(WOLFSSL_CTX* ctx, const WolfCertServerCfg* tmpl,
                            const uint8_t* csr, size_t csr_len,
                            const uint8_t* cur, size_t cur_len,
                            const WolfCertKey* dk)
{
    struct srv_ctx sc = { .body = NULL, .len = 0, .ctx = ctx };
    WolfCertServerCfg srv = *tmpl;
    WolfCertEstSession* sess = NULL;
    WolfCertBuffer out = { 0 };
    WolfCertEstResult res = { 0 };
    pthread_t tid;
    char url[128];
    int port = 0;

    sc.listen_fd = listen_loopback(&port);
    REQUIRE(sc.listen_fd >= 0);
    REQUIRE(pthread_create(&tid, NULL, srv_thread, &sc) == 0);
    snprintf(url, sizeof(url), "https://127.0.0.1:%d/.well-known/est", port);
    srv.server_url = url;

    REQUIRE(wolfcert_est_get_cacerts(&srv, WOLFCERT_ENCODING_PEM,
                                     &out) == WOLFCERT_ERR_HTTP);
    REQUIRE(out.data == NULL);
    /* A one-shot closes after its request; a session keeps the connection. */
    REQUIRE(strstr(sc.request, "Connection: close\r\n") != NULL);
    REQUIRE(wolfcert_est_simple_enroll(&srv, WOLFCERT_ENCODING_PEM,
                                       csr, csr_len, &res)
            == WOLFCERT_ERR_HTTP);
    REQUIRE(res.cert.data == NULL);
    REQUIRE(wolfcert_est_simple_reenroll(&srv, WOLFCERT_ENCODING_PEM,
                                         cur, cur_len, dk, csr, csr_len,
                                         &res) == WOLFCERT_ERR_HTTP);
    REQUIRE(res.cert.data == NULL);

    REQUIRE(wolfcert_est_session_open(&srv, &sess) == WOLFCERT_OK);
    REQUIRE(wolfcert_est_session_get_cacerts(sess, WOLFCERT_ENCODING_PEM,
                                             &out) == WOLFCERT_ERR_HTTP);
    wolfcert_est_session_close(sess);
    REQUIRE(out.data == NULL);
    REQUIRE(strstr(sc.request, "Connection: keep-alive\r\n") != NULL);

    sess = NULL;
    REQUIRE(wolfcert_est_session_open(&srv, &sess) == WOLFCERT_OK);
    REQUIRE(wolfcert_est_session_simple_enroll(sess, WOLFCERT_ENCODING_PEM,
                                               csr, csr_len, &res)
            == WOLFCERT_ERR_HTTP);
    wolfcert_est_session_close(sess);
    REQUIRE(res.cert.data == NULL);

    pthread_join(tid, NULL);
    return 0;
}

/* An empty /csrattrs reply: a 401 is WOLFCERT_ERR_AUTH, a 500 is not "no CSR
 * attributes", and a 200, 405 or 501 is. Every outcome leaves the output
 * empty. */
static int check_error_status(WOLFSSL_CTX* ctx, const WolfCertServerCfg* tmpl)
{
    static const struct { int status; int rc; } cases[] = {
        { 401, WOLFCERT_ERR_AUTH }, { 500, WOLFCERT_ERR_HTTP },
        { 200, WOLFCERT_OK },       { 405, WOLFCERT_OK },
        { 501, WOLFCERT_OK },
    };
    WolfCertServerCfg srv = *tmpl;
    WolfCertBuffer out;
    struct srv_ctx sc;
    pthread_t tid;
    char url[128];
    int port = 0;
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        sc = (struct srv_ctx){ .ctx = ctx, .status = cases[i].status,
                               .conns = 1 };
        sc.listen_fd = listen_loopback(&port);
        REQUIRE(sc.listen_fd >= 0);
        REQUIRE(pthread_create(&tid, NULL, srv_thread, &sc) == 0);
        snprintf(url, sizeof(url), "https://127.0.0.1:%d/.well-known/est",
                 port);
        srv.server_url = url;

        memset(&out, 0xA5, sizeof(out));
        REQUIRE(wolfcert_est_get_csr_attrs(&srv, &out) == cases[i].rc);
        pthread_join(tid, NULL);
        REQUIRE(out.data == NULL && out.len == 0);
    }
    return 0;
}

/* A keep-alive 401 returns AUTH and sends close_notify, so the server hangs up
 * on the still-open fd, and the next call returns CONN_CLOSED. */
static int check_401_closes_session(WOLFSSL_CTX* ctx,
                                    const WolfCertServerCfg* tmpl)
{
    struct srv_ctx sc = { .ctx = ctx, .status = 401, .conns = 1,
                          .keep_alive = 1 };
    WolfCertServerCfg srv = *tmpl;
    WolfCertEstSession* sess = NULL;
    WolfCertBuffer out = { 0 };
    struct pollfd pfd = { .events = POLLIN };
    pthread_t tid;
    char url[128];
    int port = 0;

    sc.listen_fd = listen_loopback(&port);
    REQUIRE(sc.listen_fd >= 0);
    REQUIRE(pthread_create(&tid, NULL, srv_thread, &sc) == 0);
    snprintf(url, sizeof(url), "https://127.0.0.1:%d/.well-known/est", port);
    srv.server_url = url;

    REQUIRE(wolfcert_est_session_open(&srv, &sess) == WOLFCERT_OK);
    REQUIRE(wolfcert_est_session_get_csr_attrs(sess, &out)
            == WOLFCERT_ERR_AUTH);
    pfd.fd = wolfcert_est_session_fd(sess);
    REQUIRE(pfd.fd >= 0);
    REQUIRE(poll(&pfd, 1, 5000) == 1);
    REQUIRE(wolfcert_est_session_get_cacerts(sess, WOLFCERT_ENCODING_PEM,
                                             &out)
            == WOLFCERT_ERR_CONN_CLOSED);
    wolfcert_est_session_close(sess);
    pthread_join(tid, NULL);
    return 0;
}

/* A body that decodes to nothing is (NULL, 0) for /csrattrs and an HTTP
 * error for a certificate request. */
static int check_body_decodes_empty(WOLFSSL_CTX* ctx,
                                    const WolfCertServerCfg* tmpl,
                                    const uint8_t* csr, size_t csr_len)
{
    static uint8_t body[] = "\r\n";
    struct srv_ctx sc = { .body = body, .len = sizeof(body) - 1, .ctx = ctx,
                          .conns = 5 };
    WolfCertServerCfg srv = *tmpl;
    WolfCertCertMeta meta = { 0 };
    WolfCertBuffer attrs = { .data = (uint8_t*)1, .len = 1 };
    WolfCertBuffer certs = { 0 };
    WolfCertEstResult res = { 0 };
    pthread_t tid;
    char url[128];
    int port = 0;

    sc.listen_fd = listen_loopback(&port);
    REQUIRE(sc.listen_fd >= 0);
    REQUIRE(pthread_create(&tid, NULL, srv_thread, &sc) == 0);
    snprintf(url, sizeof(url), "https://127.0.0.1:%d/.well-known/est", port);
    srv.server_url = url;

    REQUIRE(wolfcert_est_get_csr_attrs(&srv, &attrs) == WOLFCERT_OK);
    REQUIRE(attrs.data == NULL && attrs.len == 0);
    REQUIRE(wolfcert_client_fetch_meta(NULL, &srv, &meta) == WOLFCERT_OK);
    REQUIRE(wolfcert_est_get_cacerts(&srv, WOLFCERT_ENCODING_PEM,
                                     &certs) == WOLFCERT_ERR_HTTP);
    REQUIRE(certs.data == NULL);
    REQUIRE(wolfcert_est_get_cacerts(&srv, WOLFCERT_ENCODING_DER,
                                     &certs) == WOLFCERT_ERR_HTTP);
    REQUIRE(certs.data == NULL);
    REQUIRE(wolfcert_est_simple_enroll(&srv, WOLFCERT_ENCODING_PEM,
                                       csr, csr_len, &res)
            == WOLFCERT_ERR_HTTP);
    REQUIRE(res.status == WOLFCERT_EST_STATUS_FAILURE);
    REQUIRE(res.cert.data == NULL);
    pthread_join(tid, NULL);
    REQUIRE(meta.subject_dn == NULL && meta.key_usage == NULL);
    return 0;
}

#ifdef WOLFCERT_HAVE_ECC
/* A cert with an unknown critical extension and a CSR with an attribute
 * wolfSSL rejects both still match. */
static int test_issued_unparsed(const uint8_t* ca_der, size_t ca_len)
{
    const uint8_t* certs[3] = { ca_der, crit_ext_cert, unknown_attr_cert };
    size_t lens[3] = { ca_len, sizeof(crit_ext_cert),
                       sizeof(unknown_attr_cert) };
    uint8_t hash[WC_SHA256_DIGEST_SIZE];
    WolfCertBuffer p7 = { 0 };
    WolfCertBuffer pem = { 0 };
    int rc;

    REQUIRE(wolfcert_pkcs7_build_certs_only(certs, lens, 3, &p7, NULL)
            == WOLFCERT_OK);
    rc = wolfcert_spki_hash(crit_ext_cert, sizeof(crit_ext_cert), 0, hash,
                            NULL);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_pkcs7_issued_certs(p7.data, p7.len, hash, NULL,
                                         WOLFCERT_ENCODING_PEM, &pem, NULL);
    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(test_pem_cert_is(&pem, 0, crit_ext_cert, sizeof(crit_ext_cert)));
    wolfcert_buffer_free(&pem);

    rc = wolfcert_spki_hash(unknown_attr_csr, sizeof(unknown_attr_csr), 1,
                            hash, NULL);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_pkcs7_issued_certs(p7.data, p7.len, hash, NULL,
                                         WOLFCERT_ENCODING_PEM, &pem, NULL);
    wolfcert_buffer_free(&p7);
    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(test_pem_cert_is(&pem, 0, unknown_attr_cert,
                             sizeof(unknown_attr_cert)));
    wolfcert_buffer_free(&pem);
    return 0;
}
#endif

/* A TBS that ends before the SPKI or gives it an indefinite length is
 * WOLFCERT_ERR_PARSE, and a reply passes over such a cert without an error. */
static int test_issued_short_tbs(const uint8_t* ca_der, size_t ca_len,
                                 const uint8_t* dev_der, size_t dev_len)
{
    static const uint8_t short_tbs[] = {
        0x30, 0x0a, 0x30, 0x08, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01
    };
    static const uint8_t indef_spki[] = {
        0x30, 0x16, 0x30, 0x14, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01,
        0x30, 0x00, 0x30, 0x00, 0x30, 0x00, 0x30, 0x00, 0x30, 0x80, 0x00, 0x00
    };
    const uint8_t* certs[4] = { ca_der, short_tbs, indef_spki, dev_der };
    size_t lens[4] = { ca_len, sizeof(short_tbs), sizeof(indef_spki), dev_len };
    uint8_t hash[WC_SHA256_DIGEST_SIZE];
    WolfCertBuffer p7 = { 0 };
    WolfCertBuffer pem = { 0 };
    int rc;

    REQUIRE(wolfcert_spki_hash(short_tbs, sizeof(short_tbs), 0, hash, NULL)
            == WOLFCERT_ERR_PARSE);
    REQUIRE(wolfcert_spki_hash(indef_spki, sizeof(indef_spki), 0, hash, NULL)
            == WOLFCERT_ERR_PARSE);
    REQUIRE(wolfcert_spki_hash(dev_der, dev_len, 0, hash, NULL)
            == WOLFCERT_OK);
    REQUIRE(wolfcert_pkcs7_build_certs_only(certs, lens, 4, &p7, NULL)
            == WOLFCERT_OK);
    wolfcert_clear_error();
    rc = wolfcert_pkcs7_issued_certs(p7.data, p7.len, hash, NULL,
                                     WOLFCERT_ENCODING_PEM, &pem, NULL);
    wolfcert_buffer_free(&p7);
    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(wolfcert_last_error_message()[0] == '\0');
    REQUIRE(test_pem_cert_is(&pem, 0, dev_der, dev_len));
    REQUIRE(test_pem_cert_is(&pem, 2, short_tbs, sizeof(short_tbs)));
    REQUIRE(test_pem_cert_is(&pem, 3, indef_spki, sizeof(indef_spki)));
    wolfcert_buffer_free(&pem);
    return 0;
}

#ifdef ASN_BER_TO_DER
/* A certs-only reply with indefinite lengths, as Bouncy Castle writes it,
 * keeps both of its certs. */
static int test_certs_only_ber(const uint8_t* ca_der, size_t ca_len,
                               const uint8_t* dev_der, size_t dev_len)
{
    static const uint8_t head[] = {
        0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x07, 0x02, 0xa0, 0x80, 0x30, 0x80, 0x02, 0x01, 0x01, 0x31, 0x00,
        0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x07, 0x01, 0xa0, 0x80
    };
    static const uint8_t tail[] = {
        0x00, 0x00, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    uint8_t ber[sizeof(head) + 2 * 4096 + sizeof(tail)];
    size_t len = 0;
    WolfCertBuffer pem = { 0 };
#ifdef TEST_OOM
    int fails;
    int failed = 1;
    int rc;
#endif

    REQUIRE(ca_len <= 4096 && dev_len <= 4096);
    memcpy(ber, head, sizeof(head));
    len += sizeof(head);
    memcpy(ber + len, ca_der, ca_len);
    len += ca_len;
    memcpy(ber + len, dev_der, dev_len);
    len += dev_len;
    memcpy(ber + len, tail, sizeof(tail));
    len += sizeof(tail);

    REQUIRE(wolfcert_pkcs7_certs_to_pem(ber, len, &pem, NULL) == WOLFCERT_OK);
    REQUIRE(test_pem_cert_is(&pem, 0, ca_der, ca_len));
    REQUIRE(test_pem_cert_is(&pem, 1, dev_der, dev_len));
    wolfcert_buffer_free(&pem);
#ifdef TEST_OOM
    /* Each allocation failing in turn gives both certs or an error, never
     * the first cert alone. */
    for (fails = 0; failed; fails++) {
        test_oom_arm(fails);
        rc = wolfcert_pkcs7_certs_to_pem(ber, len, &pem, NULL);
        failed = test_oom_disarm();
        REQUIRE(rc == WOLFCERT_OK ? test_pem_cert_is(&pem, 1, dev_der,
                dev_len) : failed);
#ifdef TEST_OOM_CERT_NAME
        REQUIRE(rc == WOLFCERT_OK || rc == WOLFCERT_ERR_MEMORY);
#endif
        wolfcert_buffer_free(&pem);
    }
#endif

#ifndef NO_PKCS7_STREAM
    /* One cert and a trailing newline, which wc_BerToDer() refuses: the
     * reply is read as sent. */
    len = sizeof(head) + ca_len;
    memcpy(ber + len, tail, sizeof(tail));
    len += sizeof(tail);
    ber[len++] = '\n';
    REQUIRE(wolfcert_pkcs7_certs_to_pem(ber, len, &pem, NULL) == WOLFCERT_OK);
    REQUIRE(test_pem_cert_is(&pem, 0, ca_der, ca_len));
    wolfcert_buffer_free(&pem);
#endif
    return 0;
}
#endif

/* Serve one canned issued-cert reply holding certs on conns connections. */
static int start_canned(WOLFSSL_CTX* ctx, struct srv_ctx* sc, pthread_t* tid,
                        WolfCertBuffer* b64, const uint8_t* const* certs,
                        const size_t* lens, size_t n, int conns,
                        char* url, size_t url_cap)
{
    WolfCertBuffer p7 = { 0 };
    int port = 0;

    REQUIRE(wolfcert_pkcs7_build_certs_only(certs, lens, n, &p7, NULL)
            == WOLFCERT_OK);
    REQUIRE(wolfcert_base64_encode(p7.data, p7.len, b64, NULL)
            == WOLFCERT_OK);
    wolfcert_buffer_free(&p7);
    *sc = (struct srv_ctx){ .body = b64->data, .len = b64->len, .ctx = ctx,
                            .conns = conns };
    sc->listen_fd = listen_loopback(&port);
    REQUIRE(sc->listen_fd >= 0);
    REQUIRE(pthread_create(tid, NULL, srv_thread, sc) == 0);
    snprintf(url, url_cap, "https://127.0.0.1:%d/.well-known/est", port);
    return 0;
}

/* A renewal reply puts the new cert before the old one, which also holds the
 * key, and fails when only the old one is there. */
static int check_renewal_skips_old(WOLFSSL_CTX* ctx,
                                   const WolfCertServerCfg* tmpl,
                                   const WolfCertKey* dk,
                                   const WolfCertBuffer* csr,
                                   const uint8_t* ca_der, size_t ca_len)
{
    uint8_t old[4096], fresh[4096], cur[8192];
    size_t old_len = 0, fresh_len = 0;
    WolfCertBuffer b64 = { 0 };
    WolfCertServerCfg srv = *tmpl;
    WolfCertEstResult res = { 0 };
    struct srv_ctx sc;
    pthread_t tid;
    char url[128];
    int n;

    REQUIRE(make_test_cert(dk, old, sizeof(old), &old_len) == 0);
    REQUIRE(make_test_cert(dk, fresh, sizeof(fresh), &fresh_len) == 0);
    const uint8_t* certs[2] = { old, fresh };
    size_t lens[2] = { old_len, fresh_len };
    REQUIRE(start_canned(ctx, &sc, &tid, &b64, certs, lens, 2, 2, url,
                         sizeof(url)) == 0);
    srv.server_url = url;

    for (int pem = 0; pem <= 1; pem++) {
        if (pem) {
            n = wc_DerToPem(old, (word32)old_len, cur, sizeof(cur), CERT_TYPE);
            REQUIRE(n > 0);
            int m = wc_DerToPem(ca_der, (word32)ca_len, cur + n,
                                sizeof(cur) - (size_t)n, CERT_TYPE);
            REQUIRE(m > 0);
            n += m;
        }
        else {
            memcpy(cur, old, old_len);
            memcpy(cur + old_len, ca_der, ca_len);
            n = (int)(old_len + ca_len);
        }
        REQUIRE(wolfcert_est_simple_reenroll(&srv, WOLFCERT_ENCODING_PEM,
                                             cur, (size_t)n, dk,
                                             csr->data, csr->len, &res)
                == WOLFCERT_OK);
        REQUIRE(test_pem_cert_is(&res.cert, 0, fresh, fresh_len));
        REQUIRE(test_pem_cert_is(&res.cert, 1, old, old_len));
        wolfcert_est_result_free(&res);
    }
    pthread_join(tid, NULL);
    wolfcert_buffer_free(&b64);

    REQUIRE(start_canned(ctx, &sc, &tid, &b64, certs, lens, 1, 1, url,
                         sizeof(url)) == 0);
    int rc = wolfcert_est_simple_reenroll(&srv, WOLFCERT_ENCODING_PEM,
                                          old, old_len, dk, csr->data,
                                          csr->len, &res);
    pthread_join(tid, NULL);
    wolfcert_buffer_free(&b64);
    REQUIRE(rc == WOLFCERT_ERR_PROTOCOL);
    REQUIRE(res.status == WOLFCERT_EST_STATUS_FAILURE);
    REQUIRE(res.cert.data == NULL);
    return 0;
}

/* A CSR whose public key cannot be read is never sent, one-shot and on a
 * session. */
static int check_unparseable_csr(WOLFSSL_CTX* ctx,
                                 const WolfCertServerCfg* tmpl)
{
    static const uint8_t not_csr[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    struct srv_ctx sc = { .ctx = ctx, .conns = 2 };
    WolfCertServerCfg srv = *tmpl;
    WolfCertEstSession* sess = NULL;
    WolfCertEstResult res = { 0 };
    pthread_t tid;
    char url[128];
    int port = 0;

    sc.listen_fd = listen_loopback(&port);
    REQUIRE(sc.listen_fd >= 0);
    REQUIRE(pthread_create(&tid, NULL, srv_thread, &sc) == 0);
    snprintf(url, sizeof(url), "https://127.0.0.1:%d/.well-known/est", port);
    srv.server_url = url;
    REQUIRE(wolfcert_est_simple_enroll(&srv, WOLFCERT_ENCODING_PEM,
                                       not_csr, sizeof(not_csr), &res)
            == WOLFCERT_ERR_PARSE);
    REQUIRE(res.status == WOLFCERT_EST_STATUS_UNSET);
    REQUIRE(wolfcert_est_session_open(&srv, &sess) == WOLFCERT_OK);
    REQUIRE(wolfcert_est_session_simple_enroll_nb(sess, WOLFCERT_ENCODING_PEM,
                                                  not_csr,
                                                  sizeof(not_csr), &res)
            == WOLFCERT_ERR_PARSE);
    wolfcert_est_session_close(sess);
    pthread_join(tid, NULL);
    REQUIRE(sc.request_len == 0);
    return 0;
}

/* DER output from simpleenroll, issued cert first, then the CA; an unknown
 * encoding is BAD_ARG before the dial. */
static int check_der_output(WOLFSSL_CTX* ctx, const WolfCertServerCfg* tmpl,
                            uint8_t* body, size_t body_len,
                            const uint8_t* csr, size_t csr_len,
                            const uint8_t* ca_der, size_t ca_len,
                            const uint8_t* dev_der, size_t dev_len)
{
    struct srv_ctx sc = { .body = body, .len = body_len, .ctx = ctx,
                          .conns = 1 };
    WolfCertServerCfg srv = *tmpl;
    WolfCertServerCfg closed = *tmpl;
    WolfCertEstResult res = { 0 };
    pthread_t tid;
    char url[128];
    int port = 0;

    closed.server_url = "https://127.0.0.1:1/.well-known/est";
    REQUIRE(wolfcert_est_simple_enroll(&closed, (WolfCertEncoding)7, csr,
                                       csr_len, &res) == WOLFCERT_ERR_BAD_ARG);
    REQUIRE(strstr(wolfcert_last_error_message(), "bad encoding") != NULL);

    sc.listen_fd = listen_loopback(&port);
    REQUIRE(sc.listen_fd >= 0);
    REQUIRE(pthread_create(&tid, NULL, srv_thread, &sc) == 0);
    snprintf(url, sizeof(url), "https://127.0.0.1:%d/.well-known/est", port);
    srv.server_url = url;

    REQUIRE(wolfcert_est_simple_enroll(&srv, WOLFCERT_ENCODING_DER, csr,
                                       csr_len, &res) == WOLFCERT_OK);
    REQUIRE(test_der_cert_is(&res.cert, 0, dev_der, dev_len));
    REQUIRE(test_der_cert_is(&res.cert, 1, ca_der, ca_len));
    wolfcert_est_result_free(&res);

    pthread_join(tid, NULL);
    return 0;
}

/* An enroll reply without a cert for the CSR's key is a protocol error. */
static int check_no_key_cert(WOLFSSL_CTX* ctx, const WolfCertServerCfg* tmpl,
                             const uint8_t* csr, size_t csr_len,
                             const uint8_t* ca_der, size_t ca_len)
{
    const uint8_t* certs[1] = { ca_der };
    size_t lens[1] = { ca_len };
    WolfCertBuffer b64 = { 0 };
    WolfCertServerCfg srv = *tmpl;
    WolfCertEstResult res = { 0 };
    struct srv_ctx sc;
    pthread_t tid;
    char url[128];
    int rc;

    REQUIRE(start_canned(ctx, &sc, &tid, &b64, certs, lens, 1, 1, url,
                         sizeof(url)) == 0);
    srv.server_url = url;
    rc = wolfcert_est_simple_enroll(&srv, WOLFCERT_ENCODING_PEM,
                                    csr, csr_len, &res);
    pthread_join(tid, NULL);
    wolfcert_buffer_free(&b64);
    REQUIRE(rc == WOLFCERT_ERR_PROTOCOL);
    REQUIRE(res.status == WOLFCERT_EST_STATUS_FAILURE);
    REQUIRE(res.cert.data == NULL);
    return 0;
}

int main(void)
{
    /* The mock responder may write after the client closed the connection. */
    signal(SIGPIPE, SIG_IGN);

    REQUIRE(test_static_mem_init() == 0);
    REQUIRE(wolfcert_init(test_heap_hint()) == WOLFCERT_OK);
    REQUIRE(test_oom_init() == 0);

    if (test_oid_to_dotted())
        return 1;

    if (test_hex_encode())
        return 1;

    if (test_est_require_server_auth())
        return 1;

    if (test_est_rejects_scep_cfg())
        return 1;

    if (test_est_rejects_bad_encoding())
        return 1;

    if (test_est_uses_cfg_transport())
        return 1;

    if (test_est_result_defined_on_early_return())
        return 1;

    uint8_t ca_der[4096];
    size_t ca_len = 0;
    REQUIRE(make_test_cert(NULL, ca_der, sizeof(ca_der), &ca_len) == 0);
#ifdef WOLFCERT_HAVE_ECC
    REQUIRE(test_issued_unparsed(ca_der, ca_len) == 0);
#endif

    WolfCertKeyCfg kcfg = { .type = TEST_ENROLL_KEY_TYPE,
                            .param = TEST_ENROLL_KEY_PARAM,
                            .dev_id = INVALID_DEVID };
    WolfCertKey* dk = NULL;
    REQUIRE(wolfcert_key_generate(&kcfg, &dk) == WOLFCERT_OK);
    WolfCertCertMeta meta = { .subject_dn = "CN=device-99" };
    WolfCertBuffer csr = { 0 };
    REQUIRE(wolfcert_csr_build(dk, &meta, &csr) == WOLFCERT_OK);

    /* The CA cert comes first, so every enroll result must reorder. */
    uint8_t dev_der[4096];
    size_t dev_len = 0;
    REQUIRE(make_test_cert(dk, dev_der, sizeof(dev_der), &dev_len) == 0);
    REQUIRE(test_issued_short_tbs(ca_der, ca_len, dev_der, dev_len) == 0);
#ifdef ASN_BER_TO_DER
    REQUIRE(test_certs_only_ber(ca_der, ca_len, dev_der, dev_len) == 0);
#endif
    const uint8_t* certs_arr[2] = { ca_der, dev_der };
    size_t certs_sz[2] = { ca_len, dev_len };
    WolfCertBuffer p7 = { 0 };
    REQUIRE(wolfcert_pkcs7_build_certs_only(certs_arr, certs_sz, 2, &p7, NULL)
            == WOLFCERT_OK);

    WolfCertBuffer b64 = { 0 };
    REQUIRE(wolfcert_base64_encode(p7.data, p7.len, &b64, NULL) == WOLFCERT_OK);
    wolfcert_buffer_free(&p7);

    /* The mock responder gets a self-signed identity the client pins. */
    uint8_t *tls_cert = NULL, *tls_key = NULL;
    size_t tls_cert_len = 0, tls_key_len = 0;
    REQUIRE(gen_server_identity(&tls_cert, &tls_cert_len,
                                &tls_key, &tls_key_len) == 0);
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_server_method());
    REQUIRE(ctx != NULL);
    REQUIRE(wolfSSL_CTX_use_certificate_buffer(ctx, tls_cert, (long)tls_cert_len,
            WOLFSSL_FILETYPE_PEM) == WOLFSSL_SUCCESS);
    REQUIRE(wolfSSL_CTX_use_PrivateKey_buffer(ctx, tls_key, (long)tls_key_len,
            WOLFSSL_FILETYPE_PEM) == WOLFSSL_SUCCESS);

    struct srv_ctx sc = { .body = b64.data, .len = b64.len, .ctx = ctx };
    pthread_t tid;
    int port = 0;
    sc.listen_fd = listen_loopback(&port);
    REQUIRE(sc.listen_fd >= 0);
    REQUIRE(pthread_create(&tid, NULL, srv_thread, &sc) == 0);

    char url[128];
    snprintf(url, sizeof(url), "https://127.0.0.1:%d/.well-known/est", port);
    WolfCertServerCfg srv = { .protocol = WOLFCERT_PROTO_EST, .server_url = url,
                              .trust_anchors = tls_cert,
                              .trust_anchors_len = tls_cert_len,
                              .verify_server = 1,
                              .timeout_ms    = TEST_TIMEOUT_MS };

    WolfCertBuffer ca_pem = { 0 };
    REQUIRE(wolfcert_est_get_cacerts(&srv, WOLFCERT_ENCODING_PEM,
                                     &ca_pem) == WOLFCERT_OK);
    /* /cacerts keeps the order it was sent in. */
    REQUIRE(test_pem_cert_is(&ca_pem, 0, ca_der, ca_len));
    wolfcert_buffer_free(&ca_pem);

    WolfCertEstResult enrolled = { 0 };
    REQUIRE(wolfcert_est_simple_enroll(&srv, WOLFCERT_ENCODING_PEM,
                                       csr.data, csr.len, &enrolled)
            == WOLFCERT_OK);
    REQUIRE(test_pem_cert_is(&enrolled.cert, 0, dev_der, dev_len));
    REQUIRE(test_pem_cert_is(&enrolled.cert, 1, ca_der, ca_len));
    wolfcert_est_result_free(&enrolled);

    WolfCertEstResult reenrolled = { 0 };
    REQUIRE(wolfcert_est_simple_reenroll(&srv, WOLFCERT_ENCODING_PEM,
                                         ca_der, ca_len, dk,
                                         csr.data, csr.len, &reenrolled) == WOLFCERT_OK
            && reenrolled.status == WOLFCERT_EST_STATUS_SUCCESS);
    REQUIRE(test_pem_cert_is(&reenrolled.cert, 0, dev_der, dev_len));
    wolfcert_est_result_free(&reenrolled);

    /* Session enroll sends the base64 CTE header (RFC 7030 section 4.2.1). */
    WolfCertEstSession* sess = NULL;
    REQUIRE(wolfcert_est_session_open(&srv, &sess) == WOLFCERT_OK);
    WolfCertEstResult sess_enrolled = { 0 };
    REQUIRE(wolfcert_est_session_simple_enroll(sess, WOLFCERT_ENCODING_PEM,
                                               csr.data, csr.len,
                                               &sess_enrolled) == WOLFCERT_OK);
    REQUIRE(test_pem_cert_is(&sess_enrolled.cert, 0, dev_der, dev_len));
    wolfcert_est_result_free(&sess_enrolled);
    wolfcert_est_session_close(sess);

    /* Non-blocking session enroll also sends the base64 CTE header. */
    WolfCertEstSession* sess_nb = NULL;
    REQUIRE(wolfcert_est_session_open(&srv, &sess_nb) == WOLFCERT_OK);
    WolfCertEstResult sess_nb_enrolled = { 0 };
    REQUIRE(pump_simple_enroll(sess_nb, csr.data, csr.len,
                               &sess_nb_enrolled) == 0);
    REQUIRE(test_pem_cert_is(&sess_nb_enrolled.cert, 0, dev_der,
                             dev_len));
    wolfcert_est_result_free(&sess_nb_enrolled);
    wolfcert_est_session_close(sess_nb);

    REQUIRE(check_empty_body(ctx, &srv, csr.data, csr.len, ca_der, ca_len,
                             dk) == 0);
    REQUIRE(check_error_status(ctx, &srv) == 0);
    REQUIRE(check_401_closes_session(ctx, &srv) == 0);
    REQUIRE(check_body_decodes_empty(ctx, &srv, csr.data, csr.len) == 0);
    REQUIRE(check_unparseable_csr(ctx, &srv) == 0);
    REQUIRE(check_renewal_skips_old(ctx, &srv, dk, &csr, ca_der, ca_len)
            == 0);
    REQUIRE(check_no_key_cert(ctx, &srv, csr.data, csr.len, ca_der,
                              ca_len) == 0);
    REQUIRE(check_der_output(ctx, &srv, b64.data, b64.len, csr.data, csr.len,
                             ca_der, ca_len, dev_der, dev_len) == 0);

    wolfcert_buffer_free(&csr);
    wolfcert_key_free(dk);
    wolfcert_buffer_free(&b64);
    pthread_join(tid, NULL);

    /* sc.request is the last connection, the non-blocking enroll. */
    REQUIRE(strstr(sc.request, "Content-Transfer-Encoding: base64") != NULL);
    REQUIRE(sc.post_missing_ctenc == 0);
    wolfSSL_CTX_free(ctx);
    free(tls_cert);
    free(tls_key);
    wolfcert_cleanup();
    printf("OK\n");
    return 0;
}

#endif
