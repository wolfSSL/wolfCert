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

#ifndef WOLFCERT_SERVER_H
#define WOLFCERT_SERVER_H

#include <wolfcert/types.h>
#include "internal.h"
#include "net_posix.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Minimal EST/SCEP test servers for development and interop; not hardened
 * for production use. */

typedef struct WolfCertServer WolfCertServer;

typedef struct {
    WolfCertProtocol protocol;
    const char*      bind_host;          /* numeric IPv4, NULL = all
                                          * interfaces */
    uint16_t         bind_port;
    const char*      challenge_password; /* SCEP challengePassword to accept; NULL disables */
    const char*      http_basic_user;    /* EST HTTP Basic credentials to accept; NULL disables */
    const char*      http_basic_pass;    /* must be non-empty when http_basic_user is set */

    /* Key for each CA the server generates, including for GetNextCACert.
     * NULL/zero values fall back to library defaults. */
    WolfCertKeyType  ca_key_type;        /* RSA default, else the first of ECC,
                                          * Ed25519, Ed448, ML-DSA-44 built */
    int              ca_key_param;       /* wolfcert_default_key_param() */

    /* TLS identity, required for EST (wolfcert_server_start() returns
     * WOLFCERT_ERR_TLS without it) and optional for SCEP; half an identity,
     * a pointer without its length or the reverse, or tls_client_ca_pem
     * without an identity, is WOLFCERT_ERR_BAD_ARG. EST /simplereenroll
     * needs tls_client_ca_pem or tls_client_trust_issued (else 403) and a
     * wolfSSL built with KEEP_PEER_CERT (else 500). All three PEM buffers
     * are copied by wolfcert_server_start(). */
    const uint8_t*   tls_cert_pem;
    size_t           tls_cert_pem_len;
    const uint8_t*   tls_key_pem;
    size_t           tls_key_pem_len;
    const uint8_t*   tls_client_ca_pem;  /* optional mutual-TLS client CA */
    size_t           tls_client_ca_pem_len;

    /* SCEP manual approval: PKCSReq/RenewalReq answer PENDING, or FAILURE
     * for a bad CSR signature. The first GetCertInitial that quotes the
     * transactionID and is signed with the parked request's signer key
     * approves it. */
    int              scep_require_approval;

    /* SCEP CA roll-over: advertise GetNextCACert and answer it with a second
     * CA generated on demand. The current CA is not replaced. */
    int              scep_enable_next_ca;

    /* SCEP GetCert (RFC 8894 section 3.3.4), answered badRequest while clear.
     * When set, any client that can sign a pkiMessage can fetch the 16 most
     * recently issued certificates by serial; older ones answer badCertId. */
    int              scep_enable_get_cert;

    /* EST manual approval (RFC 7030 section 4.2.3): the first POST of a CSR
     * gets 202 Accepted with Retry-After: est_retry_after_sec (1 when 0), and
     * the next POST of the same CSR is issued. A CSR that fails to decode or
     * verify gets 400 and is never parked. */
    int              est_require_approval;
    int              est_retry_after_sec;

    /* TLS 1.3 post-handshake auth (RFC 8446 section 4.6.2) for EST enrollment,
     * checked against `tls_client_ca_pem`, which it requires. Other protocols
     * reject it with WOLFCERT_ERR_BAD_ARG. wolfcert_server_start() returns
     * WOLFCERT_ERR_UNSUPPORTED without KEEP_PEER_CERT and
     * WOLFSSL_HAVE_TLS_UNIQUE; see docs/ARCHITECTURE.md. */
    int              tls_post_handshake_auth;

    /* DER CsrAttrs (RFC 7030 section 4.5.2) served at /csrattrs; NULL or 0
     * answers 204 No Content. Copied by wolfcert_server_start(). */
    const uint8_t*   csr_attributes_der;
    size_t           csr_attributes_len;

    /* Answer 400 to an EST enroll CSR lacking an attribute named by a bare
     * OID in csr_attributes_der; Attribute items are ignored. */
    int              est_require_csr_attributes;

    /* Heap hint for server-internal allocations. */
    void*            heap;

    /* Lets EST start with neither Basic nor tls_client_ca_pem. */
    int              est_allow_anonymous_enroll;

    /* SCEP split CA/RA: the CA issues a new RA certificate at every start to
     * decrypt and sign SCEP messages. */
    int              scep_split_ra;

    /* CA to issue from: one certificate and its key, PEM or DER, copied at
     * start; the key is detected as in wolfcert_key_from_pem(). Both NULL
     * generates a CA; one alone is WOLFCERT_ERR_BAD_ARG. */
    const uint8_t*   ca_cert;
    size_t           ca_cert_len;
    const uint8_t*   ca_key;
    size_t           ca_key_len;

    /* EST: accept client certificates this CA issued, for /simplereenroll
     * only, so with tls_client_ca_pem naming this CA /simpleenroll needs
     * Basic. Needs KEEP_PEER_CERT, else start returns UNSUPPORTED. */
    int              tls_client_trust_issued;
} WolfCertServerCfgSrv;

int  wolfcert_server_start(const WolfCertServerCfgSrv* cfg, WolfCertServer** out);
/* Blocking accept loop. Closes a connection that does not finish its TLS
 * handshake or its next request within WOLFCERT_SERVER_REQUEST_TIMEOUT_MS. */
int  wolfcert_server_run(WolfCertServer* srv);
int  wolfcert_server_stop(WolfCertServer* srv);
void wolfcert_server_free(WolfCertServer* srv);

/* Returns the port the server is bound to. Useful after binding on port 0. */
uint16_t wolfcert_server_port(const WolfCertServer* srv);

/* Copies out the CA the server issues from, e.g. to keep a generated one.
 * out_key may be NULL; free the key with wolfcert_buffer_free_secure(). */
int wolfcert_server_get_ca(const WolfCertServer* srv,
                           WolfCertEncoding enc,
                           WolfCertBuffer* out_cert,
                           WolfCertBuffer* out_key);

/* Service exactly one request on an already-accepted connection; the caller
 * closes fd. WOLFCERT_SERVER_REQUEST_TIMEOUT_MS does not apply. The fd carries
 * no TLS, so EST enrollment on it needs http_basic_user or
 * est_allow_anonymous_enroll. */
int wolfcert_server_serve_fd(WolfCertServer* srv, int fd);

#ifndef WOLFCERT_HTTP_REQ_BUF_SZ
#define WOLFCERT_HTTP_REQ_BUF_SZ 2048   /* server request header read buffer */
#endif
#ifndef WOLFCERT_HTTP_PATH_SZ
#define WOLFCERT_HTTP_PATH_SZ    512    /* EST server request path field      */
#endif
#ifndef WOLFCERT_HTTP_QUERY_SZ
#define WOLFCERT_HTTP_QUERY_SZ   8192   /* percent-encoded SCEP GET pkiMessage  */
#endif
#if WOLFCERT_SCEP_MAX_GET_URL > WOLFCERT_HTTP_QUERY_SZ
#error "WOLFCERT_SCEP_MAX_GET_URL exceeds WOLFCERT_HTTP_QUERY_SZ; raise WOLFCERT_HTTP_QUERY_SZ so the SCEP server can receive the largest GET the client will build."
#endif

typedef struct {
    WolfCertKeyType type;
    void*    impl;
    uint8_t* cert_der;
    size_t   cert_der_len;
    uint8_t* key_der;
    size_t   key_der_len;
    void*    heap;
    int      skid_copies;  /* SKID is KEYID_SIZE, so issued AKIDs copy it */
} WolfCertCa;

int  wolfcert_ca_generate(WolfCertCa* ca, WolfCertKeyType type,
                          int param, void* heap);
int  wolfcert_ca_load(WolfCertCa* ca,
                      const uint8_t* cert, size_t cert_len,
                      const uint8_t* key, size_t key_len,
                      void* heap);
int  wolfcert_ca_export(const WolfCertCa* ca, WolfCertEncoding enc,
                        WolfCertBuffer* out_cert, WolfCertBuffer* out_key);
int  wolfcert_ca_skid_copies(const WolfCertCa* ca);
void wolfcert_ca_free(WolfCertCa* ca);

/* Rebuild an issued certificate's subject from a decoded CSR. */
int  wolfcert_copy_csr_subject(const DecodedCert* dc, Cert* nc);
int  wolfcert_csr_verify(const uint8_t* csr_der, size_t csr_len, void* heap);
int  wolfcert_ca_issue(WolfCertCa* ca, const uint8_t* csr_der,
                       size_t csr_len, uint8_t** out_cert,
                       size_t* out_len);

typedef struct {
    int  (*start)(const WolfCertServerCfgSrv* cfg, WolfCertServer* base);
    int  (*serve_fd)(WolfCertServer* srv, int fd);
    void (*free_priv)(WolfCertServer* srv);
} WolfCertServerOps;

struct WolfCertServer {
    WolfCertServerCfgSrv    cfg;
    char*                   cfg_challenge;
    char*                   cfg_basic_user;
    char*                   cfg_basic_pass;
    uint8_t*                cfg_csr_attrs;
    size_t                  cfg_csr_attrs_len;
    WolfCertCa              ca;
    int                     listen_fd;
    /* Set by wolfcert_server_stop() from another thread or a signal handler. */
    wolfSSL_Atomic_Int      stopping;
    const WolfCertServerOps* ops;
    void*                   priv;        /* protocol-specific state */
    WOLFSSL_CTX*            tls_ctx;
    WOLFSSL*                tls_current; /* owned by the accept loop */
    /* Only ca.cert_der; set when tls_client_trust_issued meets a client CA. */
    WOLFSSL_CERT_MANAGER*   issued_cm;
    int                     renew_only;  /* tls_client_trust_issued alone */
    int                     keep_alive;  /* handlers clear it to close */
    /* Set when the accept loop armed SO_RCVTIMEO/SO_SNDTIMEO; would-block
     * retries in wolfcert_io_{recv,send} are allowed only then. */
    int                     poll_timeouts_armed;
    void*                   heap;
    int64_t                 deadline_ms; /* 0 when none is armed */
#if defined(WOLFCERT_BUILD_TESTING)
    /* Set by wolfcert_server_set_request_timeout(). */
    int                     request_timeout_ms;
    /* Set by wolfcert_server_set_issue_fault() and _first(). */
    int                     issue_fault;
    const uint8_t*          issue_first;
    size_t                  issue_first_len;
#endif
};

/* Certs-only PKCS#7 carrying an issued certificate. */
int wolfcert_server_issued_p7(WolfCertServer* srv, const uint8_t* issued,
                              size_t issued_len, WolfCertBuffer* out_p7);

/* wolfSSL_read/write on a TLS connection, else recv()/send(). */
ssize_t wolfcert_io_recv(WolfCertServer* srv, int fd, void* buf, size_t len);
ssize_t wolfcert_io_send(WolfCertServer* srv, int fd, const void* buf, size_t len);

/* Message framing and persistence of one request to the test servers. */
typedef struct {
    size_t content_length;
    int    http10;
    int    chunked;
    int    cl_seen;
    int    keep_alive;
    int    close;
} WolfCertReqFraming;

void wolfcert_server_framing_init(WolfCertReqFraming* f, const char* ver,
                                  size_t ver_len);
/* 1 when the line is Content-Length, Transfer-Encoding or Connection, 0 for
 * any other field, WOLFCERT_ERR_PROTOCOL for a coding other than chunked. */
int wolfcert_server_framing_hdr(WolfCertReqFraming* f, const char* line,
                                size_t llen, const char* v, size_t vlen);
/* 1 when the connection closes after the response. */
int wolfcert_server_framing_close(const WolfCertReqFraming* f);

/* Receive the rest of a chunked request body that starts with have[0..have_len)
 * and decode it, rejecting a body over max_bytes. */
int wolfcert_server_read_chunked(WolfCertServer* srv, int fd, const void* have,
                                 size_t have_len, size_t max_bytes,
                                 uint8_t** body, size_t* body_len, void* heap);

/* DER OID to dotted decimal, NUL-terminated when out_cap > 0. Arcs that do
 * not fit are dropped; the return value can exceed out_cap. */
size_t wolfcert_oid_to_dotted(const uint8_t* oid, size_t oid_len,
                              char* out, size_t out_cap);

const WolfCertServerOps* wolfcert_est_server_ops(void);
const WolfCertServerOps* wolfcert_scep_server_ops(void);

/* GetNextCACert response (RFC 8894 section 4.7.1), signed by the current CA. */
int wolfcert_scep_build_next_ca_response(
    const uint8_t* next_ca_cert, size_t next_ca_cert_len,
    const uint8_t* ca_cert, size_t ca_cert_len,
    const uint8_t* ca_key, size_t ca_key_len,
    WolfCertBuffer* out_der, void* heap);

#if defined(WOLFCERT_BUILD_TESTING)
/* Overrides WOLFCERT_SERVER_REQUEST_TIMEOUT_MS before wolfcert_server_run();
 * 0 restores it and a negative value disables the deadline. */
void wolfcert_server_set_request_timeout(WolfCertServer* srv, int ms);

/* Issued-cert replies put der ahead of the issued cert; NULL clears it. */
void wolfcert_server_set_issue_first(WolfCertServer* srv, const uint8_t* der,
                                     size_t der_len);

/* While on, those replies leave the issued cert out, sending the
 * _issue_first cert, else the CA cert, alone. */
void wolfcert_server_set_issue_fault(WolfCertServer* srv, int on);

/* GetCert faults: answer with the CA cert, or drop the signer cert. */
void wolfcert_scep_server_set_getcert_fault(WolfCertServer* s, int wrong_cert,
                                            int no_signer);

/* CertRep faults: no recipientNonce, wrong signer key, senderNonce RNG fail. */
void wolfcert_scep_server_set_faults(WolfCertServer* s,
    int omit_recipient_nonce, int sign_with_wrong_key, int rng_fail);

/* Out of memory: 1 fails wolfcert_ca_issue, 2 the reply after issuing, 4
 * GetCertInitial and GetCert names; 0 clears it. */
void wolfcert_scep_server_set_oom_fault(WolfCertServer* s, int when);

/* GetCACaps: answer with this HTTP status and no body, or close on -1. */
void wolfcert_scep_server_set_caps_fault(WolfCertServer* s, int status);

/* RSA CA only. GetCACert: 1 adds a root over the CA, 3 an ECC leaf. With the
 * split RA reissued, 2 adds decoys, 4 a keyEncipherment twin, 5 expires it. */
int wolfcert_scep_server_set_bundle_fault(WolfCertServer* s, int mode);
#endif

#ifdef __cplusplus
}
#endif

#endif /* WOLFCERT_SERVER_H */
