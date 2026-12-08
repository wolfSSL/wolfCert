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

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE   /* expose memmem/strcasestr/INADDR_LOOPBACK on macOS */
#define _GNU_SOURCE

#include <wolfcert/wolfcert.h>
#include <wolfcert/scep.h>
#include <wolfcert/server.h>

#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/asn.h>          /* SHA256h */
#include <wolfssl/wolfcrypt/asn_public.h>
#ifdef WOLF_CRYPTO_CB
#include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#include <wolfssl/wolfcrypt/pkcs7.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/rsa.h>

#include "internal.h"                       /* whitebox SCEP pkiMessage helpers */
#include "tls_test_util.h"
#include "../http_test_util.h"
#include "../test_certs.h"
#include "../test_oom.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define REQUIRE(cond) \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                       \
        }                                                                   \
    } while (0)

static void* server_thread(void* arg)
{
    wolfcert_server_run((WolfCertServer*)arg);
    return NULL;
}

/* write() on a stream socket may return a short count. */
static int write_all_fd(int fd, const uint8_t* buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0)
            return -1;
        off += (size_t)w;
    }

    return 0;
}

#define RAW_KEEP_ALIVE 0x1
#define RAW_CHUNKED    0x2

/* Up to two chunks with a zero-padded size and a chunk-ext, then a trailer. */
static int write_chunked_fd(int fd, const uint8_t* body, size_t body_len)
{
    static const char TRAILER[] = "0\r\nX-T: 1\r\n\r\n";
    size_t half = body_len >= 2 ? body_len / 2 : body_len;
    char line[32];
    int n;

    if (half > 0) {
        n = snprintf(line, sizeof(line), "%09zx ;x=1\r\n", half);
        if (write_all_fd(fd, (const uint8_t*)line, (size_t)n) != 0 ||
                write_all_fd(fd, body, half) != 0 ||
                write_all_fd(fd, (const uint8_t*)"\r\n", 2) != 0)
            return -1;
    }

    if (body_len > half) {
        n = snprintf(line, sizeof(line), "%zx\r\n", body_len - half);
        if (write_all_fd(fd, (const uint8_t*)line, (size_t)n) != 0 ||
                write_all_fd(fd, body + half, body_len - half) != 0 ||
                write_all_fd(fd, (const uint8_t*)"\r\n", 2) != 0)
            return -1;
    }

    return write_all_fd(fd, (const uint8_t*)TRAILER, sizeof(TRAILER) - 1);
}

/* Sends hdr and body to the loopback server and reads the reply to EOF.
 * Returns the status code, or -1 on no reply. out_body is caller-freed. */
static int raw_exchange(uint16_t port, const char* hdr, size_t hdr_len,
                        const uint8_t* body, size_t body_len, int chunked,
                        uint8_t** out_body, size_t* out_body_len)
{
    struct sockaddr_in addr;
    struct timeval tv;
    uint8_t* resp = NULL;
    size_t resp_len = 0;
    size_t resp_cap = 0;
    const uint8_t* sep;
    int eof = 0;
    int fd;
    ssize_t r;
    int status = -1;

    if (out_body != NULL && out_body_len != NULL) {
        *out_body = NULL;
        *out_body_len = 0;
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    if (write_all_fd(fd, (const uint8_t*)hdr, hdr_len) != 0 ||
            (chunked && write_chunked_fd(fd, body, body_len) != 0) ||
            (!chunked && body_len > 0 &&
             write_all_fd(fd, body, body_len) != 0)) {
        close(fd);
        return -1;
    }

    /* Read to EOF; a grow failure, read error or SO_RCVTIMEO expiry fails. */
    for (;;) {
        if (resp_len + 4096 + 1 > resp_cap) {
            size_t want = resp_cap == 0 ? 8192 : resp_cap * 2;
            uint8_t* grown = (uint8_t*)realloc(resp, want);
            if (grown == NULL)
                break;
            resp = grown;
            resp_cap = want;
        }
        r = read(fd, resp + resp_len, 4096);
        if (r < 0)
            break;
        if (r == 0) {
            eof = 1;
            break;
        }
        resp_len += (size_t)r;
    }
    close(fd);

    if (resp == NULL || !eof) {
        free(resp);
        return -1;
    }
    resp[resp_len] = '\0';

    if (resp_len > 9 && memcmp(resp, "HTTP/1.1 ", 9) == 0)
        status = atoi((const char*)resp + 9);

    sep = (const uint8_t*)memmem(resp, resp_len, "\r\n\r\n", 4);
    if (out_body != NULL && out_body_len != NULL && sep != NULL) {
        size_t off = (size_t)(sep - resp) + 4;
        size_t len = resp_len - off;
        uint8_t* b = (uint8_t*)malloc(len + 1);
        if (b != NULL) {
            memcpy(b, resp + off, len);
            b[len] = '\0';
            *out_body = b;
            *out_body_len = len;
        }
    }

    free(resp);
    return status;
}

/* Raw HTTP/1.1 request to the loopback SCEP server, for malformed-request
 * branches the client API cannot produce. out_body, when set, is caller-freed. */
static int raw_http_req(uint16_t port, const char* method, const char* target,
                        const char* content_type,
                        const uint8_t* body, size_t body_len, int flags,
                        uint8_t** out_body, size_t* out_body_len)
{
    const char* conn = (flags & RAW_KEEP_ALIVE) ? "keep-alive" : "close";
    int chunked = body != NULL && (flags & RAW_CHUNKED);
    char hdr[512];
    int n;

    if (chunked)
        n = snprintf(hdr, sizeof(hdr),
                     "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: %s\r\n"
                     "%s%s%sTransfer-Encoding: chunked\r\n\r\n",
                     method, target, conn,
                     content_type != NULL ? "Content-Type: " : "",
                     content_type != NULL ? content_type : "",
                     content_type != NULL ? "\r\n" : "");
    else if (body != NULL)
        n = snprintf(hdr, sizeof(hdr),
                     "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: %s\r\n"
                     "%s%s%sContent-Length: %zu\r\n\r\n",
                     method, target, conn,
                     content_type != NULL ? "Content-Type: " : "",
                     content_type != NULL ? content_type : "",
                     content_type != NULL ? "\r\n" : "",
                     body_len);
    else
        n = snprintf(hdr, sizeof(hdr),
                     "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: %s\r\n\r\n",
                     method, target, conn);
    if (n < 0 || (size_t)n >= sizeof(hdr)) {
        if (out_body != NULL && out_body_len != NULL) {
            *out_body = NULL;
            *out_body_len = 0;
        }
        return -1;
    }

    return raw_exchange(port, hdr, (size_t)n, body, body_len, chunked,
                        out_body, out_body_len);
}

/* Status code of the reply to a hand-written request, or -1 on no reply. */
static int raw_request_status(uint16_t port, const char* req)
{
    return raw_exchange(port, req, strlen(req), NULL, 0, 0, NULL, NULL);
}

static int raw_http_status(uint16_t port, const char* target, const char* body)
{
    return raw_http_req(port, "GET", target, NULL,
                        (const uint8_t*)body,
                        body != NULL ? strlen(body) : 0, 0, NULL, NULL);
}

/* Enrollment over the GET PKIOperation fallback (RFC 8894 section 4.1), with
 * the issued cert verified against the CA. */
static int check_get_fallback(const WolfCertServerCfg* cli,
                              const WolfCertScepCaps* caps,
                              const WolfCertKeyCfg* kcfg,
                              const uint8_t* ca_der_buf, size_t ca_der_len)
{
    WolfCertScepCaps      caps_get = *caps;
    WolfCertCertMeta      meta_get = { .subject_dn = "CN=device-scep-get" };
    WolfCertKey*          dkg = NULL;
    WolfCertBuffer        csr_get = { 0 };
    WolfCertScepResult    issued_get = { 0 };
    WOLFSSL_CERT_MANAGER* cm = NULL;
    DerBuffer*            issued_der = NULL;
    int rc;

    caps_get.post_pki_operation = 0;

    rc = wolfcert_key_generate(kcfg, &dkg);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_csr_build(dkg, &meta_get, &csr_get);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_pkcs_req(cli, WOLFCERT_ENCODING_PEM,
                                    &caps_get, ca_der_buf, ca_der_len,
                                    ca_der_buf, ca_der_len,
                                    dkg, csr_get.data, csr_get.len, &issued_get);
    if (rc == WOLFCERT_OK &&
            issued_get.status != WOLFCERT_SCEP_STATUS_SUCCESS)
        rc = -1;

    if (rc == WOLFCERT_OK) {
        cm = wolfSSL_CertManagerNew();
        if (cm == NULL)
            rc = -1;
    }
    if (rc == WOLFCERT_OK &&
            wolfSSL_CertManagerLoadCABuffer(cm, ca_der_buf, (long)ca_der_len,
                WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS)
        rc = -1;
    if (rc == WOLFCERT_OK &&
            wc_PemToDer(issued_get.cert.data,
                (long)issued_get.cert.len, CERT_TYPE,
                &issued_der, NULL, NULL, NULL) != 0)
        rc = -1;
    if (rc == WOLFCERT_OK &&
            wolfSSL_CertManagerVerifyBuffer(cm, issued_der->buffer,
                (long)issued_der->length, WOLFSSL_FILETYPE_ASN1)
                    != WOLFSSL_SUCCESS)
        rc = -1;

    wc_FreeDer(&issued_der);
    if (cm != NULL)
        wolfSSL_CertManagerFree(cm);
    wolfcert_scep_result_free(&issued_get);
    wolfcert_buffer_free(&csr_get);
    wolfcert_key_free(dkg);
    return rc;
}

static int check_rsa4096(const WolfCertServerCfg* cli,
                         const WolfCertScepCaps* caps,
                         const uint8_t* ca_der_buf, size_t ca_der_len)
{
    WolfCertKeyCfg        kcfg = { .type = WOLFCERT_KEY_RSA, .param = 4096,
                                   .dev_id = INVALID_DEVID };
    WolfCertCertMeta      meta = { .subject_dn = "CN=device-scep-4096" };
    WolfCertKey*          key = NULL;
    WolfCertBuffer        csr = { 0 };
    WolfCertScepResult    issued = { 0 };
    WOLFSSL_CERT_MANAGER* cm = NULL;
    DerBuffer*            issued_der = NULL;
    int rc;

    rc = wolfcert_key_generate(&kcfg, &key);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_csr_build(key, &meta, &csr);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_pkcs_req(cli, WOLFCERT_ENCODING_PEM,
                                    caps, ca_der_buf, ca_der_len,
                                    ca_der_buf, ca_der_len,
                                    key, csr.data, csr.len, &issued);
    if (rc == WOLFCERT_OK && issued.status != WOLFCERT_SCEP_STATUS_SUCCESS)
        rc = -1;

    if (rc == WOLFCERT_OK) {
        cm = wolfSSL_CertManagerNew();
        if (cm == NULL)
            rc = -1;
    }
    if (rc == WOLFCERT_OK &&
            wolfSSL_CertManagerLoadCABuffer(cm, ca_der_buf, (long)ca_der_len,
                WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS)
        rc = -1;
    if (rc == WOLFCERT_OK &&
            wc_PemToDer(issued.cert.data, (long)issued.cert.len,
                CERT_TYPE,
                &issued_der, NULL, NULL, NULL) != 0)
        rc = -1;
    if (rc == WOLFCERT_OK &&
            wolfSSL_CertManagerVerifyBuffer(cm, issued_der->buffer,
                (long)issued_der->length, WOLFSSL_FILETYPE_ASN1)
                    != WOLFSSL_SUCCESS)
        rc = -1;

    wc_FreeDer(&issued_der);
    if (cm != NULL)
        wolfSSL_CertManagerFree(cm);
    wolfcert_scep_result_free(&issued);
    wolfcert_buffer_free(&csr);
    wolfcert_key_free(key);
    return rc;
}

#ifdef WOLF_CRYPTO_CB
#define ACCEL_DEVID 0x6163

static int accel_priv;
static int accel_pub;

/* Counts RSA operations and leaves them to software. */
static int accel_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    (void)ctx;

    if (info->algo_type == WC_ALGO_TYPE_PK && info->pk.type == WC_PK_TYPE_RSA) {
        if (info->pk.rsa.type == RSA_PRIVATE_ENCRYPT ||
                info->pk.rsa.type == RSA_PRIVATE_DECRYPT)
            accel_priv++;
        else
            accel_pub++;
    }
    return CRYPTOCB_UNAVAILABLE;
}

/* A PKCSReq with a default devId runs its PKCS#7 signing, decryption,
 * encryption and verification there; a software key and the built-in server
 * stay in software. */
static int check_default_dev_id(const WolfCertServerCfg* cli,
                                const WolfCertScepCaps* caps,
                                const uint8_t* ca_der_buf, size_t ca_der_len)
{
    WolfCertKeyCfg     kcfg = { .type = WOLFCERT_KEY_RSA,
                                .param = WOLFCERT_DEFAULT_RSA_PARAM,
                                .dev_id = INVALID_DEVID };
    WolfCertCertMeta   meta = { .subject_dn = "CN=device-scep-accel" };
    WolfCertKey*       key = NULL;
    WolfCertKey*       imported = NULL;
    WolfCertBuffer     pem = { 0 };
    WolfCertBuffer     csr = { 0 };
    WolfCertScepResult issued = { 0 };

#ifndef WOLF_CRYPTO_CB_FIND
    REQUIRE(wolfcert_set_default_dev_id(ACCEL_DEVID + 1) ==
            WOLFCERT_ERR_BAD_ARG);
#endif
    REQUIRE(wc_CryptoCb_RegisterDevice(ACCEL_DEVID, accel_cb, NULL) == 0);
    REQUIRE(wolfcert_set_default_dev_id(ACCEL_DEVID) == WOLFCERT_OK);

    REQUIRE(wolfcert_key_generate(&kcfg, &key) == WOLFCERT_OK);
    REQUIRE(wolfcert_key_dev_id(key) == INVALID_DEVID);
    REQUIRE(wolfcert_key_to_pem(key, &pem) == WOLFCERT_OK);
    REQUIRE(wolfcert_key_from_pem(pem.data, pem.len, NULL, &imported) ==
            WOLFCERT_OK);
    REQUIRE(wolfcert_key_dev_id(imported) == INVALID_DEVID);
    REQUIRE(wolfcert_csr_build(key, &meta, &csr) == WOLFCERT_OK);

    accel_priv = 0;
    accel_pub = 0;
    REQUIRE(wolfcert_scep_pkcs_req(cli, WOLFCERT_ENCODING_PEM,
                                   caps, ca_der_buf, ca_der_len,
                                   ca_der_buf, ca_der_len,
                                   key, csr.data, csr.len, &issued) ==
            WOLFCERT_OK);
    REQUIRE(issued.status == WOLFCERT_SCEP_STATUS_SUCCESS);
    /* pkiMessage signature and CertRep decryption. */
    REQUIRE(accel_priv >= 2);
    REQUIRE(accel_pub >= 2);

    REQUIRE(wolfcert_set_default_dev_id(INVALID_DEVID) == WOLFCERT_OK);
    wc_CryptoCb_UnRegisterDevice(ACCEL_DEVID);
    wolfcert_scep_result_free(&issued);
    wolfcert_buffer_free(&csr);
    wolfcert_buffer_free(&pem);
    wolfcert_key_free(imported);
    wolfcert_key_free(key);
    return WOLFCERT_OK;
}
#endif /* WOLF_CRYPTO_CB */

/* A CertRep with the CA cert first still hands out the device cert first,
 * and one without the device cert fails. */
static int check_issued_first(WolfCertServer* s, const WolfCertServerCfg* cli,
                              const WolfCertScepCaps* caps, WolfCertKey* dk,
                              const WolfCertBuffer* csr,
                              const uint8_t* ca_der_buf, size_t ca_der_len)
{
    WolfCertScepResult r = { 0 };
    int rc;

    wolfcert_server_set_issue_first(s, ca_der_buf, ca_der_len);
    rc = wolfcert_scep_pkcs_req(cli, WOLFCERT_ENCODING_PEM,
                                caps, ca_der_buf, ca_der_len,
                                ca_der_buf, ca_der_len,
                                dk, csr->data, csr->len, &r);
    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(r.status == WOLFCERT_SCEP_STATUS_SUCCESS);
    REQUIRE(test_first_has_csr_key(&r.cert, csr));
    REQUIRE(test_pem_cert_is(&r.cert, 1, ca_der_buf, ca_der_len));
    wolfcert_scep_result_free(&r);

    wolfcert_server_set_issue_fault(s, 1);
    rc = wolfcert_scep_pkcs_req(cli, WOLFCERT_ENCODING_PEM,
                                caps, ca_der_buf, ca_der_len,
                                ca_der_buf, ca_der_len,
                                dk, csr->data, csr->len, &r);
    wolfcert_server_set_issue_fault(s, 0);
    wolfcert_server_set_issue_first(s, NULL, 0);
    REQUIRE(rc == WOLFCERT_ERR_PROTOCOL);
    REQUIRE(r.status == WOLFCERT_SCEP_STATUS_UNSET);
    REQUIRE(r.cert.data == NULL);
    wolfcert_scep_result_free(&r);
    return 0;
}

/* A RenewalReq never takes the cert being renewed, its signer: the new cert
 * comes first, and a CertRep holding only the old cert fails. */
static int check_renewal_skips_old(WolfCertServer* s,
                                   const WolfCertServerCfg* cli,
                                   const WolfCertScepCaps* caps,
                                   WolfCertKey* dk, const WolfCertBuffer* csr,
                                   const uint8_t* ca_der_buf, size_t ca_der_len,
                                   const uint8_t* old, size_t old_len)
{
    WolfCertScepResult r = { 0 };
    int rc;

    wolfcert_server_set_issue_first(s, old, old_len);
    rc = wolfcert_scep_renewal_req(cli, WOLFCERT_ENCODING_PEM,
                                   caps, ca_der_buf, ca_der_len,
                                   ca_der_buf, ca_der_len, old, old_len, dk,
                                   csr->data, csr->len, &r);
    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(r.status == WOLFCERT_SCEP_STATUS_SUCCESS);
    REQUIRE(test_first_has_csr_key(&r.cert, csr));
    REQUIRE(!test_pem_cert_is(&r.cert, 0, old, old_len));
    REQUIRE(test_pem_cert_is(&r.cert, 1, old, old_len));
    wolfcert_scep_result_free(&r);

    wolfcert_server_set_issue_fault(s, 1);
    rc = wolfcert_scep_renewal_req(cli, WOLFCERT_ENCODING_PEM, caps,
                                   ca_der_buf, ca_der_len, ca_der_buf,
                                   ca_der_len, old, old_len, dk, csr->data,
                                   csr->len, &r);
    wolfcert_server_set_issue_fault(s, 0);
    wolfcert_server_set_issue_first(s, NULL, 0);
    REQUIRE(rc == WOLFCERT_ERR_PROTOCOL);
    REQUIRE(r.cert.data == NULL);
    wolfcert_scep_result_free(&r);
    return 0;
}

/* PKCSReq and RenewalReqs signed by its DER chain or PEM give DER, leaf first;
 * a bad encoding, a cut DER or a CSR as signer fails before the dial. */
static int check_der_output(WolfCertServer* s, const WolfCertServerCfg* cli,
                            const WolfCertScepCaps* caps, WolfCertKey* dk,
                            const WolfCertBuffer* csr,
                            const uint8_t* ca_der_buf, size_t ca_der_len)
{
    WolfCertEncoding bad = (WolfCertEncoding)7;
    WolfCertServerCfg closed = *cli;
    WolfCertScepResult r = { 0 };
    WolfCertScepResult rr = { 0 };
    static uint8_t pem[16384];
    size_t off = 0;
    size_t len = 0;
    int n;
    int m;
    int rc;

    closed.server_url = "http://127.0.0.1:1/scep";
    REQUIRE(wolfcert_scep_pkcs_req(&closed, bad, caps, ca_der_buf, ca_der_len,
                                   ca_der_buf, ca_der_len, dk, csr->data,
                                   csr->len, &r) == WOLFCERT_ERR_BAD_ARG);
    REQUIRE(wolfcert_scep_renewal_req(&closed, WOLFCERT_ENCODING_DER, caps,
                                      ca_der_buf, ca_der_len, ca_der_buf,
                                      ca_der_len, ca_der_buf, ca_der_len - 1,
                                      dk, csr->data, csr->len, &r)
            == WOLFCERT_ERR_PARSE);
    REQUIRE(wolfcert_scep_renewal_req(&closed, WOLFCERT_ENCODING_DER, caps,
                                      ca_der_buf, ca_der_len, ca_der_buf,
                                      ca_der_len, csr->data, csr->len,
                                      dk, csr->data, csr->len, &r)
            == WOLFCERT_ERR_PARSE);

    wolfcert_server_set_issue_first(s, ca_der_buf, ca_der_len);
    rc = wolfcert_scep_pkcs_req(cli, WOLFCERT_ENCODING_DER, caps, ca_der_buf,
                                ca_der_len, ca_der_buf, ca_der_len, dk,
                                csr->data, csr->len, &r);
    wolfcert_server_set_issue_first(s, NULL, 0);
    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(r.status == WOLFCERT_SCEP_STATUS_SUCCESS);
    REQUIRE(test_first_has_csr_key(&r.cert, csr));
    REQUIRE(test_der_cert_is(&r.cert, 1, ca_der_buf, ca_der_len));
    REQUIRE(test_der_cert_at(&r.cert, 0, &off, &len));

    /* The whole DER chain signs a RenewalReq. */
    rc = wolfcert_scep_renewal_req(cli, WOLFCERT_ENCODING_DER, caps,
                                   ca_der_buf, ca_der_len, ca_der_buf,
                                   ca_der_len, r.cert.data, r.cert.len, dk,
                                   csr->data, csr->len, &rr);
    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(rr.status == WOLFCERT_SCEP_STATUS_SUCCESS);
    REQUIRE(test_first_has_csr_key(&rr.cert, csr));
    wolfcert_scep_result_free(&rr);

    /* The same chain as PEM signs a RenewalReq too. */
    n = wc_DerToPem(r.cert.data + off, (word32)len, pem, sizeof(pem),
                    CERT_TYPE);
    REQUIRE(n > 0);
    m = wc_DerToPem(ca_der_buf, (word32)ca_der_len, pem + n,
                    (word32)(sizeof(pem) - (size_t)n), CERT_TYPE);
    REQUIRE(m > 0);
    rc = wolfcert_scep_renewal_req(cli, WOLFCERT_ENCODING_DER, caps,
                                   ca_der_buf, ca_der_len, ca_der_buf,
                                   ca_der_len, pem, (size_t)(n + m), dk,
                                   csr->data, csr->len, &rr);
    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(rr.status == WOLFCERT_SCEP_STATUS_SUCCESS);
    REQUIRE(test_first_has_csr_key(&rr.cert, csr));
    wolfcert_scep_result_free(&rr);
    wolfcert_scep_result_free(&r);
    return 0;
}

/* A RenewalReq whose CSR has no readable key fails without sending it. */
static int check_unparseable_csr(const WolfCertScepCaps* caps, WolfCertKey* dk,
                                 const uint8_t* ca_der_buf, size_t ca_der_len,
                                 const uint8_t* old, size_t old_len)
{
    static const uint8_t not_csr[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    WolfCertScepResult r = { 0 };
    uint16_t port = 0;
    char url[128];
    int fd = black_hole_listener(&port);
    int rc;

    REQUIRE(fd >= 0);
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/scep", port);
    WolfCertServerCfg cli = { .protocol = WOLFCERT_PROTO_SCEP,
                              .server_url = url, .timeout_ms = 2000 };
    rc = wolfcert_scep_renewal_req(&cli, WOLFCERT_ENCODING_PEM,
                                   caps, ca_der_buf, ca_der_len,
                                   ca_der_buf, ca_der_len, old, old_len, dk,
                                   not_csr, sizeof(not_csr), &r);
    close(fd);
    REQUIRE(rc == WOLFCERT_ERR_PARSE);
    REQUIRE(r.status == WOLFCERT_SCEP_STATUS_UNSET);
    wolfcert_scep_result_free(&r);
    return 0;
}

/* Two PKCSReqs of one key under txid_mode PUBKEY_HASH carry the same
 * transactionID, the upper-case hex SHA-256 of the CSR's SPKI. */
static int check_pubkey_txid(const WolfCertServerCfg* cli,
                             const WolfCertScepCaps* caps,
                             const WolfCertKeyCfg* kcfg,
                             const uint8_t* ca_der_buf, size_t ca_der_len)
{
    WolfCertServerCfg cli_ph = *cli;
    WolfCertCertMeta  meta = { .subject_dn = "CN=device-txid" };
    WolfCertKey*      key = NULL;
    WolfCertBuffer    csr = { 0 };
    WolfCertScepResult r1 = { 0 }, r2 = { 0 };
    int rc;

    cli_ph.proto_opts.scep.txid_mode = WOLFCERT_SCEP_TXID_PUBKEY_HASH;

    rc = wolfcert_key_generate(kcfg, &key);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_csr_build(key, &meta, &csr);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_pkcs_req(&cli_ph, WOLFCERT_ENCODING_PEM,
                                    caps, ca_der_buf, ca_der_len,
                                    ca_der_buf, ca_der_len, key,
                                    csr.data, csr.len, &r1);
    if (rc == WOLFCERT_OK && r1.status != WOLFCERT_SCEP_STATUS_SUCCESS)
        rc = -1;
    if (rc == WOLFCERT_OK && r1.transaction_id_len != 64)   /* SHA-256 hex */
        rc = -1;

    /* Recompute SHA-256(SPKI) from the CSR and compare, upper-case hex. */
    if (rc == WOLFCERT_OK) {
        DecodedCert dc;
        wc_InitDecodedCert(&dc, csr.data, (word32)csr.len, NULL);
        if (wc_ParseCert(&dc, CERTREQ_TYPE, NO_VERIFY, NULL) != 0) {
            rc = -1;
        }
        else {
            uint8_t digest[WC_SHA256_DIGEST_SIZE];
            if (wc_Sha256Hash(dc.publicKey, dc.pubKeySize, digest) != 0) {
                rc = -1;
            }
            else {
                static const char H[] = "0123456789ABCDEF";
                char hex[2 * WC_SHA256_DIGEST_SIZE];
                for (int i = 0; i < WC_SHA256_DIGEST_SIZE; i++) {
                    hex[i*2]   = H[digest[i] >> 4];
                    hex[i*2+1] = H[digest[i] & 0x0F];
                }
                if (memcmp(r1.transaction_id, hex, sizeof(hex)) != 0)
                    rc = -1;
            }
        }
        /* Freed on both branches: wc_ParseCert allocates before it can fail. */
        wc_FreeDecodedCert(&dc);
    }

    /* Deterministic: enrolling the same key again reuses the transactionID. */
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_pkcs_req(&cli_ph, WOLFCERT_ENCODING_PEM,
                                    caps, ca_der_buf, ca_der_len,
                                    ca_der_buf, ca_der_len, key,
                                    csr.data, csr.len, &r2);
    if (rc == WOLFCERT_OK &&
        (r2.transaction_id_len != r1.transaction_id_len ||
         memcmp(r1.transaction_id, r2.transaction_id, r1.transaction_id_len) != 0))
        rc = -1;

    wolfcert_scep_result_free(&r1);
    wolfcert_scep_result_free(&r2);
    wolfcert_buffer_free(&csr);
    wolfcert_key_free(key);
    return rc;
}

/* A CSR whose self-signature is broken gets past the SPKI and challenge checks
 * and is only refused at issuance, which must still answer with a CertRep. */
static int check_bad_csr_sig(const WolfCertServerCfg* cli,
                             const WolfCertScepCaps* caps,
                             const WolfCertKey* key,
                             const uint8_t* csr, size_t csr_len,
                             const uint8_t* ca_der_buf, size_t ca_der_len)
{
    WolfCertScepResult r = { 0 };
    uint8_t* bad = NULL;
    int rc = WOLFCERT_OK;

    bad = (uint8_t*)WOLFCERT_XMALLOC(csr_len, NULL);
    if (bad == NULL)
        rc = WOLFCERT_ERR_MEMORY;
    if (rc == WOLFCERT_OK) {
        memcpy(bad, csr, csr_len);
        bad[csr_len - 1] ^= 0x01;
        rc = wolfcert_scep_pkcs_req(cli, WOLFCERT_ENCODING_PEM,
                                    caps, ca_der_buf, ca_der_len,
                                    ca_der_buf, ca_der_len, key,
                                    bad, csr_len, &r);
        if (rc != WOLFCERT_OK)
            fprintf(stderr, "bad CSR signature: rc=%d (%s)\n", rc,
                    wolfcert_strerror(rc));
    }
    if (rc == WOLFCERT_OK && (r.status != WOLFCERT_SCEP_STATUS_FAILURE ||
                              r.fail_info != 2))
        rc = -1;

    wolfcert_scep_result_free(&r);
    WOLFCERT_XFREE(bad, NULL);
    return rc;
}

/* A PKCSReq signed with a key other than the CSR's gets FAILURE with
 * badRequest. */
static int check_csr_key_mismatch(const WolfCertServerCfg* cli,
                                  const WolfCertScepCaps* caps,
                                  const WolfCertKeyCfg* kcfg,
                                  const uint8_t* csr, size_t csr_len,
                                  const uint8_t* ca_der_buf, size_t ca_der_len)
{
    WolfCertScepResult r = { 0 };
    WolfCertKey* other = NULL;
    int rc = wolfcert_key_generate(kcfg, &other);

    if (rc == WOLFCERT_OK) {
        rc = wolfcert_scep_pkcs_req(cli, WOLFCERT_ENCODING_PEM, caps,
                                    ca_der_buf, ca_der_len,
                                    ca_der_buf, ca_der_len, other,
                                    csr, csr_len, &r);
        if (rc != WOLFCERT_OK)
            fprintf(stderr, "CSR key mismatch: rc=%d (%s)\n", rc,
                    wolfcert_strerror(rc));
    }
    if (rc == WOLFCERT_OK && (r.status != WOLFCERT_SCEP_STATUS_FAILURE ||
                              r.fail_info != 2))
        rc = -1;

    wolfcert_scep_result_free(&r);
    wolfcert_key_free(other);
    return rc;
}

/* RenewalReq signed by a self-signed cert with the CSR's key -> badRequest. */
static int check_renewal_foreign_signer(const WolfCertServerCfg* cli,
                                        const WolfCertScepCaps* caps,
                                        const WolfCertKey* key,
                                        const uint8_t* csr, size_t csr_len,
                                        const uint8_t* ca_der_buf,
                                        size_t ca_der_len)
{
    WolfCertScepResult r = { 0 };
    uint8_t* signer = NULL;
    size_t signer_len = 0;
    int rc;

    rc = wolfcert_scep_self_signed_rsa((RsaKey*)key->impl, csr, csr_len,
                                       &signer, &signer_len, INVALID_DEVID, NULL);
    if (rc == WOLFCERT_OK) {
        rc = wolfcert_scep_renewal_req(cli, WOLFCERT_ENCODING_PEM,
                                       caps, ca_der_buf, ca_der_len,
                                       ca_der_buf, ca_der_len,
                                       signer, signer_len, key,
                                       csr, csr_len, &r);
        if (rc != WOLFCERT_OK)
            fprintf(stderr, "foreign renewal signer: rc=%d (%s)\n", rc,
                    wolfcert_strerror(rc));
    }
    if (rc == WOLFCERT_OK && (r.status != WOLFCERT_SCEP_STATUS_FAILURE ||
                              r.fail_info != 2))
        rc = -1;

    wolfcert_scep_result_free(&r);
    WOLFCERT_XFREE(signer, NULL);
    return rc;
}

/* Enroll with the given caps digests and signing_hash; a cert comes back. */
static int check_signing_hash(const WolfCertServerCfg* cli,
                              const WolfCertScepCaps* caps, int sha512,
                              int sha384, WolfCertScepSigningHash hash,
                              WolfCertKey* key, const WolfCertBuffer* csr,
                              const uint8_t* ca_der_buf, size_t ca_der_len)
{
    WolfCertServerCfg c = *cli;
    WolfCertScepCaps  hc = *caps;
    WolfCertScepResult issued = { 0 };
    int rc;

    hc.sha512 = sha512;
    hc.sha384 = sha384;
    c.proto_opts.scep.signing_hash = hash;

    rc = wolfcert_scep_pkcs_req(&c, WOLFCERT_ENCODING_PEM,
                                &hc, ca_der_buf, ca_der_len,
                                ca_der_buf, ca_der_len, key,
                                csr->data, csr->len, &issued);
    if (rc == WOLFCERT_OK &&
            (issued.status != WOLFCERT_SCEP_STATUS_SUCCESS ||
             memmem(issued.cert.data, issued.cert.len,
                    "BEGIN CERTIFICATE", 17) == NULL))
        rc = -1;
    if (rc != WOLFCERT_OK)
        fprintf(stderr, "signing hash %d (caps 512=%d 384=%d): rc=%d\n",
                (int)hash, sha512, sha384, rc);

    wolfcert_scep_result_free(&issued);
    return rc;
}

/* Enrollment with an explicit proto_opts.scep.content_cipher. */
static int check_content_cipher(const WolfCertServerCfg* cli,
                                const WolfCertScepCaps* caps,
                                const WolfCertKeyCfg* kcfg,
                                const uint8_t* ca_der_buf, size_t ca_der_len,
                                WolfCertScepContentCipher cipher)
{
    WolfCertServerCfg c = *cli;
    WolfCertCertMeta  meta = { .subject_dn = "CN=device-cipher" };
    WolfCertKey*      key = NULL;
    WolfCertBuffer    csr = { 0 };
    WolfCertScepResult issued = { 0 };
    int rc;

    c.proto_opts.scep.content_cipher = cipher;

    rc = wolfcert_key_generate(kcfg, &key);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_csr_build(key, &meta, &csr);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_pkcs_req(&c, WOLFCERT_ENCODING_PEM,
                                    caps, ca_der_buf, ca_der_len,
                                    ca_der_buf, ca_der_len, key,
                                    csr.data, csr.len, &issued);
    if (rc == WOLFCERT_OK &&
            (issued.status != WOLFCERT_SCEP_STATUS_SUCCESS ||
             memmem(issued.cert.data, issued.cert.len,
                    "BEGIN CERTIFICATE", 17) == NULL))
        rc = -1;

    wolfcert_scep_result_free(&issued);
    wolfcert_buffer_free(&csr);
    wolfcert_key_free(key);
    return rc;
}

/* The listener canned_srv_thread() accepts on and the response it sends. */
struct canned_ctx {
    int            listen_fd;
    const char*    content_type;
    const uint8_t* body;
    size_t         body_len;
    int            saw_close;  /* the request sent Connection: close */
};

/* Bind a loopback listener and report its ephemeral port. */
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
    if (listen(ls, 1) < 0) {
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

/* Answers the request on cs with canned_ctx's Content-Type and body. */
static void canned_serve(struct canned_ctx* cc, int cs)
{
    char buf[1024];
    size_t n = 0;
    while (n < sizeof(buf) - 1) {
        ssize_t r = recv(cs, buf + n, sizeof(buf) - 1 - n, 0);
        if (r <= 0)
            break;
        n += (size_t)r;
        buf[n] = '\0';
        if (strstr(buf, "\r\n\r\n") != NULL)
            break;
    }
    buf[n] = '\0';
    cc->saw_close = strstr(buf, "Connection: close\r\n") != NULL;

    char head[256];
    int hn = snprintf(head, sizeof(head),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n",
        cc->content_type, cc->body_len);
    if (hn > 0 && (size_t)hn < sizeof(head) &&
            write_all_fd(cs, (const uint8_t*)head, (size_t)hn) == 0)
        (void)write_all_fd(cs, cc->body, cc->body_len);
    shutdown(cs, SHUT_WR);
    close(cs);
}

/* Answers one request with canned_ctx's Content-Type and body. */
static void* canned_srv_thread(void* arg)
{
    struct canned_ctx* cc = (struct canned_ctx*)arg;
    int cs = accept(cc->listen_fd, NULL, NULL);
    close(cc->listen_fd);
    if (cs >= 0)
        canned_serve(cc, cs);
    return NULL;
}

/* Start fn(ctx) on a loopback port stored in *listen_fd; the listener is
 * closed if the thread cannot start. */
static int start_canned(void* (*fn)(void*), void* ctx, int* listen_fd,
                        pthread_t* tid, char* url, size_t url_sz)
{
    int port = 0;

    *listen_fd = listen_loopback(&port);
    if (*listen_fd < 0)
        return -1;
    if (pthread_create(tid, NULL, fn, ctx) != 0) {
        close(*listen_fd);
        return -1;
    }

    snprintf(url, url_sz, "http://127.0.0.1:%d/scep", port);
    return 0;
}

/* A GetCACaps body of Renewal-Extra and AESGCM sets neither renewal nor aes. */
static int test_caps_token_matching(void)
{
    const char* caps_body =
        "POSTPKIOperation\r\n"
        "Renewal-Extra\r\n"
        "AESGCM\r\n";
    struct canned_ctx cc = { .listen_fd = -1, .content_type = "text/plain",
                             .body = (const uint8_t*)caps_body,
                             .body_len = strlen(caps_body) };
    pthread_t tid;
    char url[128];
    REQUIRE(start_canned(canned_srv_thread, &cc, &cc.listen_fd, &tid, url,
                         sizeof(url)) == 0);

    WolfCertServerCfg cli = {
        .protocol = WOLFCERT_PROTO_SCEP,
        .server_url = url,
        .timeout_ms = TEST_TIMEOUT_MS,
    };
    WolfCertScepCaps caps = { 0 };
    int rc = wolfcert_scep_get_ca_caps(&cli, &caps);
    pthread_join(tid, NULL);
    REQUIRE(rc == WOLFCERT_OK);

    /* Exact token still matches; substring-only lines do not. */
    REQUIRE(caps.post_pki_operation == 1);
    REQUIRE(caps.renewal == 0);
    REQUIRE(caps.aes == 0);
    return 0;
}

static int test_caps_scep_standard(void)
{
    const char* caps_body = "SCEPStandard\r\n";
    struct canned_ctx cc = { .listen_fd = -1, .content_type = "text/plain",
                             .body = (const uint8_t*)caps_body,
                             .body_len = strlen(caps_body) };
    pthread_t tid;
    char url[128];
    REQUIRE(start_canned(canned_srv_thread, &cc, &cc.listen_fd, &tid, url,
                         sizeof(url)) == 0);

    WolfCertServerCfg cli = {
        .protocol = WOLFCERT_PROTO_SCEP,
        .server_url = url,
        .timeout_ms = TEST_TIMEOUT_MS,
    };
    WolfCertScepCaps caps = { 0 };
    int rc = wolfcert_scep_get_ca_caps(&cli, &caps);
    pthread_join(tid, NULL);
    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(cc.saw_close == 1);

    REQUIRE(caps.scep_standard == 1);
    REQUIRE(caps.post_pki_operation == 1);
    REQUIRE(caps.aes == 1);
    REQUIRE(caps.sha256 == 1);
    REQUIRE(caps.renewal == 0);
    REQUIRE(caps.sha384 == 0);
    REQUIRE(caps.sha512 == 0);
    REQUIRE(caps.get_next_ca_cert == 0);
    return 0;
}

/* Serve `body` once under `content_type` and fetch it with GetCACert. */
static int fetch_ca(const char* content_type, const uint8_t* body,
                    size_t body_len, WolfCertEncoding enc, WolfCertBuffer* out)
{
    struct canned_ctx cc = { .listen_fd = -1, .content_type = content_type,
                             .body = body, .body_len = body_len };
    pthread_t tid;
    char url[128];
    REQUIRE(start_canned(canned_srv_thread, &cc, &cc.listen_fd, &tid, url,
                         sizeof(url)) == 0);

    WolfCertServerCfg cli = {
        .protocol = WOLFCERT_PROTO_SCEP,
        .server_url = url,
        .timeout_ms = TEST_TIMEOUT_MS,
    };
    int rc = wolfcert_scep_get_ca_cert(&cli, enc, out);
    pthread_join(tid, NULL);
    return rc;
}

/* Fetch body under content_type and check that exactly the CA cert comes back
 * in the requested encoding. */
static int check_getca_one(const char* content_type, const uint8_t* body,
                           size_t body_len, WolfCertEncoding enc,
                           const uint8_t* ca_der, size_t ca_der_len)
{
    WolfCertBuffer out = { 0 };
    DerBuffer* pem_der = NULL;
    const uint8_t* got = NULL;
    size_t got_len = 0;
    int rc;

    rc = fetch_ca(content_type, body, body_len, enc, &out);
    if (rc == WOLFCERT_OK && enc == WOLFCERT_ENCODING_PEM) {
        if (wc_PemToDer(out.data, (long)out.len, CERT_TYPE, &pem_der,
                        NULL, NULL, NULL) == 0) {
            got = pem_der->buffer;
            got_len = pem_der->length;
        }
    }
    else if (rc == WOLFCERT_OK) {
        got = out.data;
        got_len = out.len;
    }

    if (got == NULL || got_len != ca_der_len ||
            memcmp(got, ca_der, ca_der_len) != 0) {
        fprintf(stderr, "FAIL GetCACert as '%s' (enc %d): rc=%d len=%zu\n",
                content_type, (int)enc, rc, got_len);
        rc = -1;
    }

    if (pem_der != NULL)
        wc_FreeDer(&pem_der);
    wolfcert_buffer_free(&out);
    return rc == WOLFCERT_OK ? 0 : 1;
}

/* The CA/RA media type (RFC 8894 section 4.2.1.2) matches case-insensitively
 * and with parameters (RFC 9110 section 8.3.1). */
static int check_getca_media_type(const uint8_t* ca_der_buf, size_t ca_der_len)
{
    const uint8_t* certs[1] = { ca_der_buf };
    size_t lens[1] = { ca_der_len };
    WolfCertBuffer p7 = { 0 };
    int fails = 0;

    REQUIRE(wolfcert_pkcs7_build_certs_only(certs, lens, 1, &p7, NULL)
            == WOLFCERT_OK);

    fails += check_getca_one("Application/X-X509-CA-RA-Cert ; charset=binary",
                             p7.data, p7.len, WOLFCERT_ENCODING_PEM,
                             ca_der_buf, ca_der_len);
    fails += check_getca_one("application/x-x509-ca-ra-cert",
                             p7.data, p7.len, WOLFCERT_ENCODING_DER,
                             ca_der_buf, ca_der_len);
    fails += check_getca_one("application/x-x509-ca-cert",
                             p7.data, p7.len, WOLFCERT_ENCODING_DER,
                             ca_der_buf, ca_der_len);
    fails += check_getca_one("application/x-x509-ca-cert",
                             p7.data, p7.len, WOLFCERT_ENCODING_PEM,
                             ca_der_buf, ca_der_len);
    /* A longer subtype or another top-level type is not the bundle type. */
    fails += check_getca_one("application/x-x509-ca-ra-certs",
                             ca_der_buf, ca_der_len, WOLFCERT_ENCODING_DER,
                             ca_der_buf, ca_der_len);
    fails += check_getca_one("text/x-x509-ca-ra-cert",
                             ca_der_buf, ca_der_len, WOLFCERT_ENCODING_DER,
                             ca_der_buf, ca_der_len);

    wolfcert_buffer_free(&p7);
    return fails;
}

static int get_ca_cert_fails(const char* content_type, const void* body,
                             size_t len, WolfCertEncoding enc, int want)
{
    WolfCertBuffer ca = { 0 };
    int rc;
    int empty;

    rc = fetch_ca(content_type, (const uint8_t*)body, len, enc, &ca);
    empty = (ca.data == NULL && ca.len == 0);
    wolfcert_buffer_free(&ca);
    REQUIRE(rc == want);
    REQUIRE(empty);
    return 0;
}

/* An empty body, or one that is not a certificate, yields no CA. */
static int test_get_ca_cert_bad_body(void)
{
    static const char html[] = "<html><body>Sign in</body></html>";
    static const uint8_t not_cert[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    static const WolfCertEncoding encs[] = {
        WOLFCERT_ENCODING_DER, WOLFCERT_ENCODING_PEM
    };
    size_t i;

    for (i = 0; i < sizeof(encs) / sizeof(encs[0]); i++) {
        REQUIRE(get_ca_cert_fails("text/plain", NULL, 0, encs[i],
                                  WOLFCERT_ERR_HTTP) == 0);
        REQUIRE(get_ca_cert_fails("text/html", html, strlen(html), encs[i],
                                  WOLFCERT_ERR_PARSE) == 0);
        REQUIRE(get_ca_cert_fails("application/x-x509-ca-cert", not_cert,
                                  sizeof(not_cert), encs[i],
                                  WOLFCERT_ERR_PARSE) == 0);
    }
    return 0;
}

/* A certificate followed by other bytes is not a single certificate. */
static int check_getca_trailing(const uint8_t* ca_der_buf, size_t ca_der_len)
{
    WolfCertBuffer ca = { 0 };
    uint8_t* body;
    int rc;

    body = (uint8_t*)malloc(ca_der_len + 2);
    REQUIRE(body != NULL);
    memcpy(body, ca_der_buf, ca_der_len);
    memcpy(body + ca_der_len, "\r\n", 2);
    rc = fetch_ca("application/x-x509-ca-cert", body, ca_der_len + 2,
                  WOLFCERT_ENCODING_DER, &ca);
    free(body);
    REQUIRE(rc == WOLFCERT_ERR_PARSE);
    REQUIRE(ca.data == NULL && ca.len == 0);
    return 0;
}

#ifdef WOLFCERT_HAVE_ECC
/* An unknown critical extension does not stop a reply being a certificate. */
static int test_get_ca_cert_crit_ext(void)
{
    WolfCertBuffer ca = { 0 };
    int same;
    int rc;

    rc = fetch_ca("application/x-x509-ca-cert", crit_ext_cert,
                  sizeof(crit_ext_cert), WOLFCERT_ENCODING_DER, &ca);
    same = ca.len == sizeof(crit_ext_cert) &&
           memcmp(ca.data, crit_ext_cert, ca.len) == 0;
    wolfcert_buffer_free(&ca);
    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(same);
    return 0;
}
#endif

#if defined(WOLFCERT_HAVE_ECC) && defined(TEST_OOM_CERT_NAME)
#define TEST_GET_CA_CERT_OOM

/* The canned reply, plus the read end of a pipe whose close ends the wait for
 * a client that never connected. */
struct sweep_ctx {
    struct canned_ctx cc;
    int stop_fd;
};

static void* sweep_srv_thread(void* arg)
{
    struct sweep_ctx* sc = (struct sweep_ctx*)arg;
    struct pollfd pfd[2] = { { .fd = sc->cc.listen_fd, .events = POLLIN },
                             { .fd = sc->stop_fd, .events = POLLIN } };
    int cs = -1;

    if (poll(pfd, 2, -1) > 0 && (pfd[0].revents & POLLIN))
        cs = accept(sc->cc.listen_fd, NULL, NULL);
    close(sc->cc.listen_fd);
    if (cs >= 0)
        canned_serve(&sc->cc, cs);
    return NULL;
}

/* 1 if ca holds crit_ext_cert in encoding enc. */
static int same_ca(const WolfCertBuffer* ca, WolfCertEncoding enc)
{
    DerBuffer* der = NULL;
    int same;

    if (enc != WOLFCERT_ENCODING_PEM)
        return ca->len == sizeof(crit_ext_cert) &&
               memcmp(ca->data, crit_ext_cert, ca->len) == 0;
    if (wc_PemToDer(ca->data, (long)ca->len, CERT_TYPE, &der, NULL, NULL,
                    NULL) != 0)
        return 0;
    same = der->length == sizeof(crit_ext_cert) &&
           memcmp(der->buffer, crit_ext_cert, der->length) == 0;
    wc_FreeDer(&der);
    return same;
}

/* GetCACert of crit_ext_cert with allocation n refused, *failed set if it
 * was; an OK reply that is not crit_ext_cert gives GENERIC. */
static int fetch_ca_oom(WolfCertEncoding enc, int n, int* failed)
{
    struct sweep_ctx sc = { .cc = { .listen_fd = -1, .body = crit_ext_cert,
                                    .body_len = sizeof(crit_ext_cert) } };
    WolfCertServerCfg cli = { .protocol = WOLFCERT_PROTO_SCEP,
                              .timeout_ms = TEST_TIMEOUT_MS };
    WolfCertBuffer ca = { 0 };
    pthread_t tid;
    char url[128];
    int stop[2];
    int rc;

    REQUIRE(pipe(stop) == 0);
    sc.cc.content_type = "application/x-x509-ca-cert";
    sc.stop_fd = stop[0];
    REQUIRE(start_canned(sweep_srv_thread, &sc, &sc.cc.listen_fd, &tid, url,
                         sizeof(url)) == 0);
    cli.server_url = url;

    test_oom_arm(n);
    rc = wolfcert_scep_get_ca_cert(&cli, enc, &ca);
    *failed = test_oom_disarm();

    close(stop[1]);
    pthread_join(tid, NULL);
    close(stop[0]);
    if (rc == WOLFCERT_OK && !same_ca(&ca, enc))
        rc = WOLFCERT_ERR_GENERIC;
    wolfcert_buffer_free(&ca);
    return rc;
}

/* Failing each allocation in turn gives WOLFCERT_ERR_MEMORY or the CA. */
static int test_get_ca_cert_oom(void)
{
    static const WolfCertEncoding encs[] = {
        WOLFCERT_ENCODING_DER, WOLFCERT_ENCODING_PEM
    };
    void (*old_pipe)(int) = signal(SIGPIPE, SIG_IGN);
    size_t i;

    for (i = 0; i < sizeof(encs) / sizeof(encs[0]); i++) {
        int failed = 1;
        int fails;
        int rc = WOLFCERT_OK;

        for (fails = 0; failed; fails++) {
            rc = fetch_ca_oom(encs[i], fails, &failed);
            if (rc != WOLFCERT_OK && rc != WOLFCERT_ERR_MEMORY) {
                fprintf(stderr, "GetCACert OOM at %d: %d\n", fails, rc);
                break;
            }
        }
        REQUIRE(rc == WOLFCERT_OK);
        REQUIRE(fails > 1);
    }

    signal(SIGPIPE, old_pipe);
    return 0;
}
#endif

/* Captures one request and the pkiMessage fields it carried. Every instance
 * has an initializer, so the strings stay "" if the thread bails early. */
struct msgtype_ctx {
    int    listen_fd;
    char   seen[8];      /* the messageType attribute, or "" if not reached */
    char   reqline[256]; /* the HTTP request line, for the GET operations */
    size_t tid_len;      /* transactionID length, 0 if not reached */
    char   cipher[8];    /* content-encryption OID seen in the EnvelopedData */
    char   digest[8];    /* SignedData digest OID seen in the pkiMessage */
    /* When reply is set, answer with a CertRep signed by rep_cert/rep_key that
     * carries rep_status and rep_fail_info; NULL leaves that attribute out. */
    const uint8_t* rep_cert;
    size_t         rep_cert_len;
    const uint8_t* rep_key;
    size_t         rep_key_len;
    const char*    rep_status;
    const char*    rep_fail_info;
    int            reply;
};

/* Send a CertRep echoing the request's transactionID and senderNonce. */
static void msgtype_send_cert_rep(const struct msgtype_ctx* mc, int cs,
                                  const uint8_t* tid, size_t tid_len,
                                  const uint8_t* snonce, size_t snonce_len)
{
    uint8_t my_nonce[16];
    memset(my_nonce, 0x3C, sizeof(my_nonce));
    WolfCertScepAttrs attrs = {
        .transaction_id  = tid,      .transaction_id_len  = tid_len,
        .sender_nonce    = my_nonce, .sender_nonce_len    = sizeof(my_nonce),
        .message_type    = "3",      .pki_status          = mc->rep_status,
        .recipient_nonce = snonce,   .recipient_nonce_len = snonce_len,
        .fail_info       = mc->rep_fail_info,
    };
    WolfCertBuffer rep = { 0 };
    if (wolfcert_scep_build_pki_message(NULL, 0, mc->rep_cert, mc->rep_cert_len,
                                        mc->rep_key, mc->rep_key_len, SHA256h,
                                        &attrs, &rep, INVALID_DEVID, NULL) != WOLFCERT_OK)
        return;

    char hdr[160];
    int hl = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 200 OK\r\n"
                      "Content-Type: application/x-pki-message\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: close\r\n\r\n", rep.len);
    if (hl > 0 && (size_t)hl < sizeof(hdr) &&
        write_all_fd(cs, (const uint8_t*)hdr, (size_t)hl) == 0)
        (void)write_all_fd(cs, rep.data, rep.len);
    wolfcert_buffer_free(&rep);
}

static void* msgtype_srv_thread(void* arg)
{
    struct msgtype_ctx* mc = (struct msgtype_ctx*)arg;
    int cs = accept(mc->listen_fd, NULL, NULL);
    close(mc->listen_fd);
    if (cs < 0)
        return NULL;

    /* Bound the read so a client that never POSTs fails the assertion instead
     * of hanging until the ctest timeout. */
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    /* One byte is held back so the header block can be NUL-terminated. */
    uint8_t buf[16384];
    size_t n = 0;
    size_t hdr_end = 0, want = 0;
    while (n < sizeof(buf) - 1) {
        ssize_t r = recv(cs, buf + n, sizeof(buf) - 1 - n, 0);
        if (r <= 0)
            break;
        n += (size_t)r;
        if (hdr_end == 0) {
            for (size_t i = 3; i < n; i++) {
                if (memcmp(buf + i - 3, "\r\n\r\n", 4) == 0) {
                    hdr_end = i + 1;
                    break;
                }
            }
            if (hdr_end != 0) {
                buf[hdr_end - 1] = '\0';   /* terminate the header block only */
                const char* cl = strstr((const char*)buf, "Content-Length:");
                if (cl != NULL)
                    want = (size_t)strtoul(cl + 15, NULL, 10);
                buf[hdr_end - 1] = '\n';   /* restore; the body starts after */
            }
        }
        if (hdr_end != 0 && n >= hdr_end + want)
            break;
    }

    /* The request line, which is all a GET operation carries. */
    for (size_t i = 0; i < n && i < sizeof(mc->reqline) - 1; i++) {
        if (buf[i] == '\r' || buf[i] == '\n')
            break;
        mc->reqline[i] = (char)buf[i];
        mc->reqline[i + 1] = '\0';
    }

    if (hdr_end != 0 && want > 0 && n >= hdr_end + want) {
        char*    mt  = NULL;
        uint8_t* tid = NULL;
        size_t   tid_len = 0;
        uint8_t* sn  = NULL;
        size_t   sn_len = 0;
        WolfCertBuffer env = { 0 };
        if (wolfcert_scep_parse_pki_message(buf + hdr_end, want, &env,
                                            &tid, &tid_len,     /* txid      */
                                            &sn, &sn_len,       /* senderNonce */
                                            NULL, NULL,         /* recipNonce  */
                                            &mt,                /* messageType */
                                            NULL,               /* pkiStatus   */
                                            NULL, NULL,         /* signer cert */
                                            NULL,               INVALID_DEVID, /* failInfo    */
                                            NULL) == WOLFCERT_OK) {
            if (mt != NULL)
                snprintf(mc->seen, sizeof(mc->seen), "%s", mt);
            mc->tid_len = tid_len;

            /* The content-encryption OID inside the EnvelopedData. */
            static const uint8_t OID_AES128[] =
                { 0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x01,0x02 };
            static const uint8_t OID_AES256[] =
                { 0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x01,0x2a };
            static const uint8_t OID_DES3[] =
                { 0x06,0x08,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x03,0x07 };
            if (env.data != NULL) {
                if (memmem(env.data, env.len, OID_AES256, sizeof(OID_AES256)))
                    snprintf(mc->cipher, sizeof(mc->cipher), "aes256");
                else if (memmem(env.data, env.len, OID_AES128, sizeof(OID_AES128)))
                    snprintf(mc->cipher, sizeof(mc->cipher), "aes128");
                else if (memmem(env.data, env.len, OID_DES3, sizeof(OID_DES3)))
                    snprintf(mc->cipher, sizeof(mc->cipher), "des3");
            }

            static const uint8_t OID_SHA256[] =
                { 0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01 };
            static const uint8_t OID_SHA384[] =
                { 0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02 };
            static const uint8_t OID_SHA512[] =
                { 0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03 };
            if (memmem(buf + hdr_end, want, OID_SHA512, sizeof(OID_SHA512)))
                snprintf(mc->digest, sizeof(mc->digest), "sha512");
            else if (memmem(buf + hdr_end, want, OID_SHA384, sizeof(OID_SHA384)))
                snprintf(mc->digest, sizeof(mc->digest), "sha384");
            else if (memmem(buf + hdr_end, want, OID_SHA256, sizeof(OID_SHA256)))
                snprintf(mc->digest, sizeof(mc->digest), "sha256");

            if (mc->reply)
                msgtype_send_cert_rep(mc, cs, tid, tid_len, sn, sn_len);
        }
        /* Parser output comes from the wolfCert heap, not libc. */
        WOLFCERT_XFREE(mt, NULL);
        WOLFCERT_XFREE(tid, NULL);
        WOLFCERT_XFREE(sn, NULL);
        wolfcert_buffer_free(&env);
    }

    close(cs);
    return NULL;
}

/* The content_cipher override as seen in the request's EnvelopedData. */
static int check_content_cipher_wire(const WolfCertScepCaps* caps,
                                     const WolfCertKeyCfg* kcfg,
                                     const uint8_t* ca_der_buf, size_t ca_der_len,
                                     WolfCertScepContentCipher cipher,
                                     const char* expect)
{
    struct msgtype_ctx mc = { .listen_fd = -1 };
    pthread_t tid;
    char url[128];
    REQUIRE(start_canned(msgtype_srv_thread, &mc, &mc.listen_fd, &tid, url,
                         sizeof(url)) == 0);
    WolfCertServerCfg cli = {
        .protocol   = WOLFCERT_PROTO_SCEP,
        .server_url = url,
        .proto_opts.scep = { .content_cipher = cipher },
        .timeout_ms      = TEST_TIMEOUT_MS,
    };

    WolfCertCertMeta meta = { .subject_dn = "CN=device-cipher-wire" };
    WolfCertKey*     key = NULL;
    WolfCertBuffer   csr = { 0 };
    WolfCertScepResult issued = { 0 };
    REQUIRE(wolfcert_key_generate(kcfg, &key) == WOLFCERT_OK);
    REQUIRE(wolfcert_csr_build(key, &meta, &csr) == WOLFCERT_OK);

    /* The listener never answers, so the call fails. */
    (void)wolfcert_scep_pkcs_req(&cli, WOLFCERT_ENCODING_PEM,
                                 caps, ca_der_buf, ca_der_len,
                                 ca_der_buf, ca_der_len, key,
                                 csr.data, csr.len, &issued);
    wolfcert_scep_result_free(&issued);
    wolfcert_buffer_free(&csr);
    wolfcert_key_free(key);
    pthread_join(tid, NULL);

    REQUIRE(strcmp(mc.cipher, expect) == 0);
    return 0;
}

/* The signing_hash and caps digests as seen in the request's SignedData. */
static int check_signing_hash_wire(const WolfCertScepCaps* caps, int sha512,
                                   int sha384, WolfCertScepSigningHash hash,
                                   WolfCertKey* key, const WolfCertBuffer* csr,
                                   const uint8_t* ca_der_buf, size_t ca_der_len,
                                   const char* expect)
{
    struct msgtype_ctx mc = { .listen_fd = -1 };
    WolfCertScepCaps hc = *caps;
    pthread_t tid;
    char url[128];
    REQUIRE(start_canned(msgtype_srv_thread, &mc, &mc.listen_fd, &tid, url,
                         sizeof(url)) == 0);
    WolfCertServerCfg cli = {
        .protocol   = WOLFCERT_PROTO_SCEP,
        .server_url = url,
        .proto_opts.scep = { .signing_hash = hash },
        .timeout_ms      = TEST_TIMEOUT_MS,
    };
    hc.sha512 = sha512;
    hc.sha384 = sha384;

    WolfCertScepResult issued = { 0 };
    /* The listener never answers, so the call fails. */
    (void)wolfcert_scep_pkcs_req(&cli, WOLFCERT_ENCODING_PEM,
                                 &hc, ca_der_buf, ca_der_len,
                                 ca_der_buf, ca_der_len, key,
                                 csr->data, csr->len, &issued);
    wolfcert_scep_result_free(&issued);
    pthread_join(tid, NULL);

    if (strcmp(mc.digest, expect) != 0)
        fprintf(stderr, "signing hash %d (caps 512=%d 384=%d): saw \"%s\"\n",
                (int)hash, sha512, sha384, mc.digest);
    REQUIRE(strcmp(mc.digest, expect) == 0);
    return 0;
}

/* A renewal under renewal_msg_type mode carries messageType expect. */
static int check_renewal_msg_type(const WolfCertScepCaps* caps,
                                  const uint8_t* ca_der_buf, size_t ca_der_len,
                                  const uint8_t* cur_cert, size_t cur_cert_len,
                                  const WolfCertKey* cur_key,
                                  const uint8_t* csr, size_t csr_len,
                                  WolfCertScepRenewalMsgType mode,
                                  const char* expect)
{
    struct msgtype_ctx mc = { .listen_fd = -1 };
    pthread_t tid;
    char url[128];
    REQUIRE(start_canned(msgtype_srv_thread, &mc, &mc.listen_fd, &tid, url,
                         sizeof(url)) == 0);
    WolfCertServerCfg cli = {
        .protocol   = WOLFCERT_PROTO_SCEP,
        .server_url = url,
        .proto_opts.scep = { .renewal_msg_type = mode },
        .timeout_ms      = TEST_TIMEOUT_MS,
    };

    WolfCertScepResult r = { 0 };
    /* The capture server never answers, so the call fails. */
    (void)wolfcert_scep_renewal_req(&cli, WOLFCERT_ENCODING_PEM,
                                    caps, ca_der_buf, ca_der_len,
                                    ca_der_buf, ca_der_len,
                                    cur_cert, cur_cert_len, cur_key,
                                    csr, csr_len, &r);
    wolfcert_scep_result_free(&r);
    pthread_join(tid, NULL);

    REQUIRE(strcmp(mc.seen, expect) == 0);
    return 0;
}

/* Answer a PKCSReq with an otherwise valid CertRep carrying the given
 * pkiStatus and failInfo (NULL omits either). */
static int check_pki_status(const WolfCertScepCaps* caps,
                            const uint8_t* signer_cert, size_t signer_cert_len,
                            const WolfCertKey* key,
                            const uint8_t* csr, size_t csr_len,
                            const char* status, const char* fail_info,
                            int expect_rc, WolfCertScepStatus expect_status,
                            int expect_fail)
{
    uint8_t key_der[4096];
    int kl = wc_RsaKeyToDer((RsaKey*)key->impl, key_der, sizeof(key_der));
    REQUIRE(kl > 0);

    struct msgtype_ctx mc = {
        .listen_fd    = -1,
        .rep_cert     = signer_cert, .rep_cert_len = signer_cert_len,
        .rep_key      = key_der,     .rep_key_len  = (size_t)kl,
        .rep_status   = status,
        .rep_fail_info = fail_info,
        .reply        = 1,
    };
    pthread_t tid;
    char url[128];
    REQUIRE(start_canned(msgtype_srv_thread, &mc, &mc.listen_fd, &tid, url,
                         sizeof(url)) == 0);
    WolfCertServerCfg cli = {
        .protocol = WOLFCERT_PROTO_SCEP,
        .server_url = url,
        .timeout_ms = TEST_TIMEOUT_MS,
    };

    WolfCertScepResult r = { 0 };
    int rc = wolfcert_scep_pkcs_req(&cli, WOLFCERT_ENCODING_PEM,
                                    caps, signer_cert, signer_cert_len,
                                    signer_cert, signer_cert_len, key,
                                    csr, csr_len, &r);
    WolfCertScepStatus got = r.status;
    int got_tid  = r.transaction_id != NULL || r.transaction_id_len != 0;
    int got_cert = r.cert.data != NULL || r.cert.len != 0;
    int got_fail = r.fail_info;
    wolfcert_scep_result_free(&r);
    pthread_join(tid, NULL);
    wc_ForceZero(key_der, sizeof(key_der));

    REQUIRE(rc == expect_rc);
    REQUIRE(got == expect_status);
    /* Only an accepted CertRep hands back its transactionID. The reply never
     * carries a certificate. */
    REQUIRE(got_tid == (expect_rc == WOLFCERT_OK));
    REQUIRE(got_cert == 0);
    REQUIRE(got_fail == expect_fail);
    return 0;
}

/* A renewal on a session opened with RENEWAL_MSG_PKCS_REQ and PUBKEY_HASH
 * sends messageType 19 and a 64-character transactionID. */
static int check_session_opts_capture(const WolfCertScepCaps* caps,
                                      const uint8_t* ca_der_buf, size_t ca_der_len,
                                      const uint8_t* cur_cert, size_t cur_cert_len,
                                      const WolfCertKey* cur_key,
                                      const uint8_t* csr, size_t csr_len)
{
    struct msgtype_ctx mc = { .listen_fd = -1 };
    pthread_t tid;
    char url[128];
    REQUIRE(start_canned(msgtype_srv_thread, &mc, &mc.listen_fd, &tid, url,
                         sizeof(url)) == 0);
    WolfCertServerCfg cli = {
        .protocol   = WOLFCERT_PROTO_SCEP,
        .server_url = url,
        .proto_opts.scep = {
            .txid_mode        = WOLFCERT_SCEP_TXID_PUBKEY_HASH,
            .renewal_msg_type = WOLFCERT_SCEP_RENEWAL_MSG_PKCS_REQ,
            .signing_hash     = WOLFCERT_SCEP_HASH_SHA256,
        },
        .timeout_ms = TEST_TIMEOUT_MS,
    };
    WolfCertScepCaps hc = *caps;
    hc.sha512 = 1;

    WolfCertScepSession* sess = NULL;
    REQUIRE(wolfcert_scep_session_open(&cli, &sess) == WOLFCERT_OK);

    WolfCertScepResult r = { 0 };
    /* The listener never answers, so this fails. */
    (void)wolfcert_scep_session_renewal_req(sess, WOLFCERT_ENCODING_PEM,
                                            &hc, ca_der_buf, ca_der_len,
                                            ca_der_buf, ca_der_len,
                                            cur_cert, cur_cert_len, cur_key,
                                            csr, csr_len, &r);
    wolfcert_scep_result_free(&r);
    wolfcert_scep_session_close(sess);
    pthread_join(tid, NULL);

    REQUIRE(strcmp(mc.seen, "19") == 0);       /* renewal_msg_type captured */
    REQUIRE(mc.tid_len == 64);                 /* txid_mode captured        */
    REQUIRE(strcmp(mc.digest, "sha256") == 0); /* signing_hash captured     */
    return 0;
}

/* GetNextCACert carries the CA identifier as its message (RFC 8894 4.1). */
static int check_getnextca_ca_id(const uint8_t* ca_der_buf, size_t ca_der_len)
{
    struct msgtype_ctx mc = { .listen_fd = -1 };
    pthread_t tid;
    char url[128];
    REQUIRE(start_canned(msgtype_srv_thread, &mc, &mc.listen_fd, &tid, url,
                         sizeof(url)) == 0);
    WolfCertServerCfg cli = {
        .protocol   = WOLFCERT_PROTO_SCEP,
        .server_url = url,
        .proto_opts.scep = { .ca_id = "RolloverCA" },
        .timeout_ms      = TEST_TIMEOUT_MS,
    };

    WolfCertBuffer next = { 0 };
    (void)wolfcert_scep_get_next_ca_cert(&cli, WOLFCERT_ENCODING_PEM,
                                         ca_der_buf, ca_der_len, &next);
    wolfcert_buffer_free(&next);
    pthread_join(tid, NULL);

    REQUIRE(strstr(mc.reqline, "operation=GetNextCACert") != NULL);
    REQUIRE(strstr(mc.reqline, "message=RolloverCA") != NULL);
    return 0;
}

/* RFC 8894 section 3.2.1 requires transactionID and a fresh senderNonce in every
 * pkiMessage; the client always sends both, so POST hand-built ones instead. */
static int check_required_attrs(WolfCertServer* s, const WolfCertKeyCfg* kcfg,
                                const uint8_t* ca_der_buf, size_t ca_der_len)
{
    WolfCertCertMeta meta = { .subject_dn = "CN=scep-attrs" };
    WolfCertKey*   key  = NULL;
    WolfCertBuffer csr  = { 0 };
    WolfCertBuffer kder = { 0 };
    WolfCertBuffer env  = { 0 };
    uint8_t* signer = NULL;
    size_t   signer_len = 0;
    uint8_t  tid[16], snonce[16], snonce_long[17];
    size_t   i;
    int      rc;

    rc = wolfcert_key_generate(kcfg, &key);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_csr_build(key, &meta, &csr);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_key_to_der(key, &kder);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_self_signed_rsa((RsaKey*)key->impl, csr.data,
                                           csr.len, &signer, &signer_len, INVALID_DEVID, NULL);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_envelop(ca_der_buf, ca_der_len, csr.data, csr.len,
                                   AES128CBCb, &env, INVALID_DEVID, NULL);

    memset(tid,    'A', sizeof(tid));
    memset(snonce, 0x22, sizeof(snonce));
    memset(snonce_long, 0x33, sizeof(snonce_long));

    /* Each round omits or mis-sizes one required attribute; the last is the
     * control that reaches issuance. */
    for (i = 0; rc == WOLFCERT_OK && i < 9; ++i) {
        WolfCertScepAttrs a = { .message_type = i == 4 ? NULL :
                                                i == 5 ? ""   : "19" };
        WolfCertBuffer msg = { 0 };
        WolfCertBuffer renv = { 0 };
        uint8_t *r_tid = NULL, *r_sn = NULL, *r_rn = NULL, *r_sc = NULL;
        size_t   r_tidl = 0,   r_snl = 0,   r_rnl = 0,   r_scl = 0;
        char    *r_mt = NULL,  *r_st = NULL, *r_fi = NULL;
        uint8_t* rsp = NULL;
        size_t   rsp_len = 0;
        int      st;
        int      ok;

        if (i == 0) {                       /* no transactionID */
            a.sender_nonce = snonce;  a.sender_nonce_len = sizeof(snonce);
        }
        else if (i == 1) {                  /* zero-length transactionID */
            a.transaction_id = tid;   a.transaction_id_len = 0;
            a.sender_nonce = snonce;  a.sender_nonce_len = sizeof(snonce);
        }
        else if (i == 2) {                  /* no senderNonce */
            a.transaction_id = tid;   a.transaction_id_len = sizeof(tid);
        }
        else if (i == 3) {                  /* zero-length senderNonce */
            a.transaction_id = tid;   a.transaction_id_len = sizeof(tid);
            a.sender_nonce = snonce;  a.sender_nonce_len = 0;
        }
        else if (i == 4 || i == 5) {        /* no / zero-length messageType */
            a.transaction_id = tid;   a.transaction_id_len = sizeof(tid);
            a.sender_nonce = snonce;  a.sender_nonce_len = sizeof(snonce);
        }
        else if (i == 6) {                  /* short senderNonce */
            a.transaction_id = tid;   a.transaction_id_len = sizeof(tid);
            a.sender_nonce = snonce;  a.sender_nonce_len = 8;
        }
        else if (i == 7) {                  /* long senderNonce */
            a.transaction_id = tid;   a.transaction_id_len = sizeof(tid);
            a.sender_nonce = snonce_long;
            a.sender_nonce_len = sizeof(snonce_long);
        }
        else {                              /* control: all three present */
            a.transaction_id = tid;   a.transaction_id_len = sizeof(tid);
            a.sender_nonce = snonce;  a.sender_nonce_len = sizeof(snonce);
        }

        rc = wolfcert_scep_build_pki_message(env.data, env.len,
                    signer, signer_len, kder.data, kder.len,
                    SHA256h, &a, &msg, INVALID_DEVID, NULL);
        if (rc != WOLFCERT_OK)
            break;

        st = raw_http_req(wolfcert_server_port(s), "POST",
                          "/scep?operation=PKIOperation",
                          "application/x-pki-message",
                          msg.data, msg.len, 0, &rsp, &rsp_len);
        wolfcert_buffer_free(&msg);

        if (i < 8) {
            /* An absent, empty or missized attribute is not a pkiMessage. */
            ok = (st == 400);
        }
        else {
            ok = (st == 200 && rsp != NULL &&
                  wolfcert_scep_parse_pki_message(rsp, rsp_len, &renv,
                      &r_tid, &r_tidl, &r_sn, &r_snl, &r_rn, &r_rnl,
                      &r_mt, &r_st, &r_sc, &r_scl, &r_fi, INVALID_DEVID, NULL) == WOLFCERT_OK);

            ok = ok && r_tid != NULL && r_tidl == sizeof(tid) &&
                 memcmp(r_tid, tid, sizeof(tid)) == 0 &&
                 r_st != NULL && strcmp(r_st, "0") == 0 && renv.len > 0 &&
                 r_sn != NULL && r_snl == sizeof(snonce) &&
                 r_rn != NULL && r_rnl == sizeof(snonce) &&
                 memcmp(r_rn, snonce, sizeof(snonce)) == 0;

            WOLFCERT_XFREE(r_tid, NULL); WOLFCERT_XFREE(r_sn, NULL);
            WOLFCERT_XFREE(r_rn,  NULL); WOLFCERT_XFREE(r_sc, NULL);
            WOLFCERT_XFREE(r_mt,  NULL); WOLFCERT_XFREE(r_st, NULL);
            WOLFCERT_XFREE(r_fi,  NULL);
            wolfcert_buffer_free(&renv);
        }

        free(rsp);
        if (!ok) {
            fprintf(stderr, "FAIL %s:%d required-attrs round %zu (status %d)\n",
                    __FILE__, __LINE__, i, st);
            rc = -1;
        }
    }

    /* No messageType and no senderNonce on a keep-alive POST gets 400 and a
     * close; a socket left open reads as -1. */
    if (rc == WOLFCERT_OK) {
        WolfCertScepAttrs a = { .transaction_id = tid,
                                .transaction_id_len = sizeof(tid) };
        WolfCertBuffer msg = { 0 };

        rc = wolfcert_scep_build_pki_message(env.data, env.len,
                    signer, signer_len, kder.data, kder.len,
                    SHA256h, &a, &msg, INVALID_DEVID, NULL);
        if (rc == WOLFCERT_OK) {
            if (raw_http_req(wolfcert_server_port(s), "POST",
                             "/scep?operation=PKIOperation",
                             "application/x-pki-message",
                             msg.data, msg.len, RAW_KEEP_ALIVE,
                             NULL, NULL) != 400) {
                fprintf(stderr, "FAIL %s:%d required-attrs did not reject "
                                "and close ahead of the messageType check\n",
                        __FILE__, __LINE__);
                rc = -1;
            }
            wolfcert_buffer_free(&msg);
        }
    }

    WOLFCERT_XFREE(signer, NULL);
    wolfcert_buffer_free(&env);
    wolfcert_buffer_free(&kder);
    wolfcert_buffer_free(&csr);
    wolfcert_key_free(key);

    return rc;
}

/* POST a signed PKCSReq whose transactionID `tid` is tagged PrintableString
 * whatever its bytes, which wolfcert_scep_build_pki_message will not encode. */
static int post_raw_tid(uint16_t port, const uint8_t* signer, size_t signer_len,
                        const WolfCertBuffer* kder, const char* tid, int flags)
{
    static const byte oid_msg_type[] =
        { 0x06,0x0A,0x60,0x86,0x48,0x01,0x86,0xF8,0x45,0x01,0x09,0x02 };
    static const byte oid_snonce[] =
        { 0x06,0x0A,0x60,0x86,0x48,0x01,0x86,0xF8,0x45,0x01,0x09,0x05 };
    static const byte oid_tid[] =
        { 0x06,0x0A,0x60,0x86,0x48,0x01,0x86,0xF8,0x45,0x01,0x09,0x07 };
    static const byte msg_type[] = { 0x13, 0x02, '1', '9' };
    static const byte junk[] = { 0x04, 0x02, 0xAB, 0xCD };
    byte        tid_val[2 + 16];
    byte        snonce[2 + 16];
    PKCS7Attrib attribs[3];
    PKCS7*      p7 = NULL;
    WC_RNG      rng;
    uint8_t*    buf = NULL;
    uint8_t*    rsp = NULL;
    size_t      rsp_len = 0;
    size_t      tid_len = strlen(tid);
    int         n = 0;
    int         st = -1;

    if (tid_len > 16 || wc_InitRng(&rng) != 0)
        return -1;

    tid_val[0] = 0x13;
    tid_val[1] = (byte)tid_len;
    memcpy(tid_val + 2, tid, tid_len);
    snonce[0] = 0x04;
    snonce[1] = 16;
    memset(snonce + 2, 0x22, 16);

    attribs[0].oid     = oid_msg_type;
    attribs[0].oidSz   = sizeof(oid_msg_type);
    attribs[0].value   = msg_type;
    attribs[0].valueSz = sizeof(msg_type);
    attribs[1].oid     = oid_tid;
    attribs[1].oidSz   = sizeof(oid_tid);
    attribs[1].value   = tid_val;
    attribs[1].valueSz = (word32)(2 + tid_len);
    attribs[2].oid     = oid_snonce;
    attribs[2].oidSz   = sizeof(oid_snonce);
    attribs[2].value   = snonce;
    attribs[2].valueSz = sizeof(snonce);

    p7 = wc_PKCS7_New(NULL, INVALID_DEVID);
    buf = (uint8_t*)malloc(8192);
    if (p7 != NULL && buf != NULL &&
            wc_PKCS7_InitWithCert(p7, (byte*)signer, (word32)signer_len) == 0) {
        p7->rng             = &rng;
        p7->privateKey      = kder->data;
        p7->privateKeySz    = (word32)kder->len;
        p7->encryptOID      = RSAk;
        p7->hashOID         = SHA256h;
        p7->content         = (byte*)junk;
        p7->contentSz       = sizeof(junk);
        p7->signedAttribs   = attribs;
        p7->signedAttribsSz = 3;
        n = wc_PKCS7_EncodeSignedData(p7, buf, 8192);
    }

    if (n > 0)
        st = raw_http_req(port, "POST", "/scep?operation=PKIOperation",
                          "application/x-pki-message", buf, (size_t)n, flags,
                          &rsp, &rsp_len);

    free(rsp);
    free(buf);
    if (p7 != NULL)
        wc_PKCS7_Free(p7);
    wc_FreeRng(&rng);
    return st;
}

static int connect_loopback(uint16_t port)
{
    struct sockaddr_in addr;
    struct timeval tv = { .tv_sec = 5 };
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Send req on fd and read one response into buf; returns its status or -1. */
static int exchange(int fd, const char* req, char* buf, size_t cap)
{
    const char* eoh = NULL;
    const char* cl;
    size_t need = 0;
    size_t n = 0;
    ssize_t r;

    if (write_all_fd(fd, (const uint8_t*)req, strlen(req)) != 0)
        return -1;

    while (n + 1 < cap && (eoh == NULL || n < need)) {
        r = read(fd, buf + n, cap - 1 - n);
        if (r <= 0)
            break;
        n += (size_t)r;
        buf[n] = '\0';
        if (eoh == NULL && (eoh = strstr(buf, "\r\n\r\n")) != NULL) {
            cl = strstr(buf, "Content-Length:");
            need = (size_t)(eoh + 4 - buf) +
                   (cl != NULL && cl < eoh ? strtoul(cl + 15, NULL, 10) : 0);
        }
    }
    buf[n] = '\0';

    if (eoh == NULL || n < need || strncmp(buf, "HTTP/1.1 ", 9) != 0)
        return -1;
    return atoi(buf + 9);
}

#define CAPS_REQ "GET /scep?operation=GetCACaps HTTP/1.1\r\nHost: 127.0.0.1\r\n"
#define CAPS_REQ_10 \
    "GET /scep?operation=GetCACaps HTTP/1.0\r\nHost: 127.0.0.1\r\n"

/* Chunked framing is consumed exactly, bad framing gets 400, and TE with
 * Content-Length or HTTP/1.0 without keep-alive closes the connection. */
static int check_scep_chunked_framing(uint16_t port)
{
    static const char* const kept[] = {
        CAPS_REQ "Transfer-Encoding: chunked\r\nContent-Length-Hint: 0\r\n"
                 "\r\n4 ;x=1\r\nAAAA\r\n0\r\nX-T: 1\r\n\r\n",
        CAPS_REQ_10 "Connection: keep-alive\r\n\r\n",
        CAPS_REQ_10 "Connection: TE, keep-alive\r\n\r\n",
    };
    static const char plain[] = CAPS_REQ "\r\n";
    static const char* const closing[] = {
        CAPS_REQ "Transfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n"
                 "4\r\nAAAA\r\n0\r\n\r\n",
        CAPS_REQ_10 "Transfer-Encoding: chunked\r\n\r\n4\r\nAAAA\r\n0\r\n\r\n",
        CAPS_REQ_10 "\r\n",
        CAPS_REQ_10 "Connection: keep-alive, close\r\n\r\n",
        CAPS_REQ_10 "Connection: keep-alive\r\nTransfer-Encoding: chunked\r\n"
                    "\r\n4\r\nAAAA\r\n0\r\n\r\n",
    };
    static const char* const bad[] = {
        CAPS_REQ "Transfer-Encoding: chunked\r\n\r\n4 5\r\nAAAA\r\n0\r\n\r\n",
        CAPS_REQ "Transfer-Encoding: chunkedX\r\n\r\n4\r\nAAAA\r\n0\r\n\r\n",
        CAPS_REQ "Transfer-Encoding: gzip, chunked\r\n\r\n"
                 "4\r\nAAAA\r\n0\r\n\r\n",
        CAPS_REQ "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n"
                 "\r\n4\r\nAAAA\r\n0\r\n\r\n",
        CAPS_REQ "Transfer-Encoding : chunked\r\n\r\n4\r\nAAAA\r\n0\r\n\r\n",
    };
    char buf[2048];
    size_t i;
    int fails = 0;
    int fd;
    int st1, st2;

    for (i = 0; i < sizeof(kept) / sizeof(kept[0]); i++) {
        fd = connect_loopback(port);
        REQUIRE(fd >= 0);
        st1 = exchange(fd, kept[i], buf, sizeof(buf));
        st2 = exchange(fd, plain, buf, sizeof(buf));
        close(fd);
        if (st1 != 200 || st2 != 200) {
            fprintf(stderr, "FAIL keep-alive case %zu: %d then %d\n", i, st1,
                    st2);
            fails++;
        }
    }

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        fd = connect_loopback(port);
        REQUIRE(fd >= 0);
        st1 = exchange(fd, bad[i], buf, sizeof(buf));
        close(fd);
        if (st1 != 400) {
            fprintf(stderr, "FAIL bad framing %zu got %d\n", i, st1);
            fails++;
        }
    }

    for (i = 0; i < sizeof(closing) / sizeof(closing[0]); i++) {
        fd = connect_loopback(port);
        REQUIRE(fd >= 0);
        st1 = exchange(fd, closing[i], buf, sizeof(buf));
        st2 = st1 == 200 && strstr(buf, "Connection: close") != NULL &&
              read(fd, buf, sizeof(buf)) == 0;
        close(fd);
        if (!st2) {
            fprintf(stderr, "FAIL closing case %zu kept the connection "
                            "(status %d)\n", i, st1);
            fails++;
        }
    }

    return fails;
}

/* A transactionID that is not a PrintableString gets 400. */
static int check_unprintable_tid(uint16_t port, const WolfCertKeyCfg* kcfg)
{
    WolfCertCertMeta meta = { .subject_dn = "CN=scep-tid" };
    WolfCertKey*   key  = NULL;
    WolfCertBuffer csr  = { 0 };
    WolfCertBuffer kder = { 0 };
    uint8_t* signer = NULL;
    size_t   signer_len = 0;
    int      st;
    int      rc;

    rc = wolfcert_key_generate(kcfg, &key);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_csr_build(key, &meta, &csr);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_key_to_der(key, &kder);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_self_signed_rsa((RsaKey*)key->impl, csr.data,
                                           csr.len, &signer, &signer_len, INVALID_DEVID, NULL);

    if (rc == WOLFCERT_OK) {
        st = post_raw_tid(port, signer, signer_len, &kder, "tid@1", 0);
        if (st != 400) {
            fprintf(stderr, "FAIL %s:%d '@' transactionID got status %d\n",
                    __FILE__, __LINE__, st);
            rc = -1;
        }
    }

    /* The control reaches de-enveloping, which answers the junk content with
     * a signed FAILURE. */
    if (rc == WOLFCERT_OK) {
        st = post_raw_tid(port, signer, signer_len, &kder, "tid-1", 0);
        if (st != 200) {
            fprintf(stderr, "FAIL %s:%d control transactionID got status %d\n",
                    __FILE__, __LINE__, st);
            rc = -1;
        }
    }

    if (rc == WOLFCERT_OK) {
        st = post_raw_tid(port, signer, signer_len, &kder, "tid-2",
                          RAW_CHUNKED);
        if (st != 200) {
            fprintf(stderr, "FAIL %s:%d chunked control got status %d\n",
                    __FILE__, __LINE__, st);
            rc = -1;
        }
    }

    WOLFCERT_XFREE(signer, NULL);
    wolfcert_buffer_free(&kder);
    wolfcert_buffer_free(&csr);
    wolfcert_key_free(key);

    return rc;
}

/* Junk content, messageType 99 and an unknown content cipher each get a
 * signed CertRep FAILURE (badRequest, badRequest, badAlg). */
static int check_malformed_dispatch(uint16_t port, const WolfCertKeyCfg* kcfg,
                                    const uint8_t* ca_der_buf, size_t ca_der_len)
{
    static const uint8_t junk[4] = { 0x04, 0x02, 0xAB, 0xCD };
    static const char* const msg_type[3] = { "19", "99", "19" };
    static const char* const want_fi[3]  = { "2",  "2",  "0"  };

    WolfCertCertMeta meta = { .subject_dn = "CN=scep-dispatch" };
    WolfCertKey*   key  = NULL;
    WolfCertBuffer csr  = { 0 };
    WolfCertBuffer kder = { 0 };
    WolfCertBuffer env  = { 0 };
    uint8_t* signer = NULL;
    size_t   signer_len = 0;
    uint8_t  tid[16], snonce[16];
    uint8_t  prev_sn[16];
    uint8_t* bad_env = NULL;
    int      have_prev = 0;
    char url[160];
    size_t i;
    int rc;

    memset(tid,    0x33, sizeof(tid));
    memset(snonce, 0x44, sizeof(snonce));
    snprintf(url, sizeof(url),
             "http://127.0.0.1:%u/scep?operation=PKIOperation", port);

    rc = wolfcert_key_generate(kcfg, &key);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_csr_build(key, &meta, &csr);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_key_to_der(key, &kder);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_self_signed_rsa((RsaKey*)key->impl, csr.data,
                                           csr.len, &signer, &signer_len, INVALID_DEVID, NULL);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_envelop(ca_der_buf, ca_der_len, csr.data, csr.len,
                                   AES128CBCb, &env, INVALID_DEVID, NULL);

    /* The last round needs a cipher the CA cannot run: copy the envelope and
     * point its algorithm at an unassigned OID under the same arc. */
    if (rc == WOLFCERT_OK) {
        static const uint8_t aes128_cbc[] =
            { 0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x01,0x02 };
        uint8_t* at = NULL;

        bad_env = (uint8_t*)WOLFCERT_XMALLOC(env.len, NULL);
        if (bad_env == NULL)
            rc = WOLFCERT_ERR_MEMORY;
        if (rc == WOLFCERT_OK) {
            memcpy(bad_env, env.data, env.len);
            at = (uint8_t*)memmem(bad_env, env.len, aes128_cbc,
                                  sizeof(aes128_cbc));
            if (at == NULL)
                rc = -1;
            else
                at[sizeof(aes128_cbc) - 1] = 0x63;
        }
    }

    for (i = 0; rc == WOLFCERT_OK && i < 3; ++i) {
        WolfCertScepAttrs a = {
            .transaction_id = tid,    .transaction_id_len = sizeof(tid),
            .sender_nonce   = snonce, .sender_nonce_len   = sizeof(snonce),
            .message_type   = msg_type[i],
        };
        /* Round 1 needs an envelope the CA can open, or it trips the
         * decrypt branch first; round 2 needs the unrunnable one. */
        const uint8_t* content     = i == 1 ? env.data :
                                     i == 2 ? bad_env  : junk;
        size_t         content_len = i >= 1 ? env.len  : sizeof(junk);
        WolfCertBuffer msg  = { 0 };
        WolfCertBuffer renv = { 0 };
        uint8_t *r_tid = NULL, *r_sn = NULL, *r_rn = NULL, *r_sc = NULL;
        size_t   r_tidl = 0,   r_snl = 0,   r_rnl = 0,   r_scl = 0;
        char    *r_mt = NULL,  *r_st = NULL, *r_fi = NULL;
        WolfCertHttpResponse resp = { 0 };
        WolfCertHttpSessionCfg cfg = { .timeout_ms = TEST_TIMEOUT_MS };

        rc = wolfcert_scep_build_pki_message(content, content_len,
                 signer, signer_len, kder.data, kder.len,
                 SHA256h, &a, &msg, INVALID_DEVID, NULL);
        if (rc == WOLFCERT_OK) {
            WolfCertHttpRequest req = {
                .method       = "POST",
                .url          = url,
                .content_type = "application/x-pki-message",
                .body         = msg.data,
                .body_len     = msg.len,
            };
            int ok = test_http_request(&cfg, &req, &resp) == WOLFCERT_OK &&
                     resp.status_code == 200 && resp.body != NULL;

            ok = ok && wolfcert_scep_parse_pki_message(resp.body,
                           resp.body_len, &renv, &r_tid, &r_tidl, &r_sn,
                           &r_snl, &r_rn, &r_rnl, &r_mt, &r_st, &r_sc,
                           &r_scl, &r_fi, INVALID_DEVID, NULL) == WOLFCERT_OK;

            ok = ok && r_mt != NULL && strcmp(r_mt, "3") == 0 &&
                 r_st != NULL && strcmp(r_st, "2") == 0 &&
                 r_fi != NULL && strcmp(r_fi, want_fi[i]) == 0 &&
                 r_tid != NULL && r_tidl == sizeof(tid) &&
                 memcmp(r_tid, tid, sizeof(tid)) == 0 &&
                 r_rn != NULL && r_rnl == sizeof(snonce) &&
                 memcmp(r_rn, snonce, sizeof(snonce)) == 0 &&
                 renv.len == 0;

            /* Each reply carries a fresh senderNonce of its own. */
            ok = ok && r_sn != NULL && r_snl == sizeof(prev_sn) &&
                 (!have_prev ||
                  memcmp(r_sn, prev_sn, sizeof(prev_sn)) != 0);
            if (ok) {
                memcpy(prev_sn, r_sn, sizeof(prev_sn));
                have_prev = 1;
            }

            WOLFCERT_XFREE(r_tid, NULL); WOLFCERT_XFREE(r_sn, NULL);
            WOLFCERT_XFREE(r_rn,  NULL); WOLFCERT_XFREE(r_sc, NULL);
            WOLFCERT_XFREE(r_mt,  NULL); WOLFCERT_XFREE(r_st, NULL);
            WOLFCERT_XFREE(r_fi,  NULL);
            wolfcert_buffer_free(&renv);
            wolfcert_http_response_free(&resp);
            if (!ok)
                rc = -1;
        }

        wolfcert_buffer_free(&msg);
    }

    /* With keep-alive requested the CertRep comes back and the server hangs
     * up; a held-open socket would read as -1. */
    if (rc == WOLFCERT_OK) {
        WolfCertScepAttrs a = {
            .transaction_id = tid,    .transaction_id_len = sizeof(tid),
            .sender_nonce   = snonce, .sender_nonce_len   = sizeof(snonce),
            .message_type   = "99",
        };
        WolfCertBuffer msg = { 0 };

        rc = wolfcert_scep_build_pki_message(env.data, env.len, signer,
                 signer_len, kder.data, kder.len, SHA256h, &a, &msg, INVALID_DEVID, NULL);
        if (rc == WOLFCERT_OK) {
            if (raw_http_req(port, "POST", "/scep?operation=PKIOperation",
                             "application/x-pki-message",
                             msg.data, msg.len, RAW_KEEP_ALIVE,
                             NULL, NULL) != 200) {
                fprintf(stderr, "FAIL %s:%d dispatch failure did not answer "
                                "and close\n", __FILE__, __LINE__);
                rc = -1;
            }
            wolfcert_buffer_free(&msg);
        }
    }

    WOLFCERT_XFREE(bad_env, NULL);
    WOLFCERT_XFREE(signer, NULL);
    wolfcert_buffer_free(&env);
    wolfcert_buffer_free(&kder);
    wolfcert_buffer_free(&csr);
    wolfcert_key_free(key);

    return rc;
}

/* Enroll through a split CA/RA server; the issued cert chains to the CA. */
static int test_split_ra(void)
{
    WolfCertServerCfgSrv cfg = { .protocol = WOLFCERT_PROTO_SCEP,
                                 .bind_host = "127.0.0.1", .bind_port = 0,
                                 TEST_CA_CFG,
                                 .scep_split_ra = 1 };
    WolfCertKeyCfg kcfg = { .type = WOLFCERT_KEY_RSA,
                            .param = WOLFCERT_DEFAULT_RSA_PARAM,
                            .dev_id = INVALID_DEVID };
    WolfCertCertMeta meta = { .subject_dn = "CN=device-split-ra" };
    WolfCertServer* s = NULL;
    WolfCertScepCaps caps = { 0 };
    WolfCertBuffer pem = { 0 };
    WolfCertBuffer bundle = { 0 };
    WolfCertBuffer csr = { 0 };
    WolfCertKey* key = NULL;
    WolfCertScepResult via_ra = { 0 };
    WolfCertScepResult ca_trust = { 0 };
    WolfCertScepResult to_ca = { 0 };
    DerBuffer* ra = NULL;
    DerBuffer* ca = NULL;
    DerBuffer* issued = NULL;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    const char* second = NULL;
    pthread_t tid;
    char url[128];
    int via_ra_rc = -1, ca_trust_rc = -1, to_ca_rc = -1;
    int chains = 0;
    int rc;

    REQUIRE(wolfcert_server_start(&cfg, &s) == WOLFCERT_OK);
    REQUIRE(wolfcert_scep_server_set_bundle_fault(s, 1)
            == WOLFCERT_ERR_BAD_ARG);
    REQUIRE(wolfcert_scep_server_set_bundle_fault(s, 3)
            == WOLFCERT_ERR_BAD_ARG);
    if (pthread_create(&tid, NULL, server_thread, s) != 0) {
        wolfcert_server_free(s);
        return 1;
    }
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/scep",
             wolfcert_server_port(s));
    WolfCertServerCfg cli = { .protocol = WOLFCERT_PROTO_SCEP,
                              .server_url = url,
                              .timeout_ms = TEST_TIMEOUT_MS };

    rc = wolfcert_scep_get_ca_caps(&cli, &caps);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_get_ca_cert(&cli, WOLFCERT_ENCODING_PEM, &pem);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_scep_get_ca_cert(&cli, WOLFCERT_ENCODING_DER,
                                       &bundle);
    if (rc == WOLFCERT_OK) {
        second = (const char*)memmem(pem.data + 1, pem.len - 1,
                                     "-----BEGIN CERTIFICATE", 22);
        if (second == NULL ||
                wc_PemToDer(pem.data, (long)pem.len, CERT_TYPE, &ra,
                            NULL, NULL, NULL) != 0 ||
                wc_PemToDer((const unsigned char*)second,
                            (long)((const char*)pem.data + pem.len - second),
                            CERT_TYPE, &ca, NULL, NULL, NULL) != 0)
            rc = -1;
    }
    if (rc == WOLFCERT_OK)
        rc = wolfcert_key_generate(&kcfg, &key);
    if (rc == WOLFCERT_OK)
        rc = wolfcert_csr_build(key, &meta, &csr);

    if (rc == WOLFCERT_OK) {
        via_ra_rc = wolfcert_scep_pkcs_req(&cli, WOLFCERT_ENCODING_PEM,
                        &caps, ra->buffer,
                        ra->length, bundle.data, bundle.len, key, csr.data,
                        csr.len, &via_ra);
        ca_trust_rc = wolfcert_scep_pkcs_req(&cli, WOLFCERT_ENCODING_PEM,
                        &caps, ra->buffer,
                        ra->length, ca->buffer, ca->length, key, csr.data,
                        csr.len, &ca_trust);
        to_ca_rc = wolfcert_scep_pkcs_req(&cli, WOLFCERT_ENCODING_PEM,
                        &caps, ca->buffer,
                        ca->length, bundle.data, bundle.len, key, csr.data,
                        csr.len, &to_ca);
    }

    if (via_ra_rc == WOLFCERT_OK &&
            via_ra.status == WOLFCERT_SCEP_STATUS_SUCCESS &&
            wc_PemToDer(via_ra.cert.data, (long)via_ra.cert.len,
                        CERT_TYPE, &issued, NULL, NULL, NULL) == 0) {
        cm = wolfSSL_CertManagerNew();
        chains = cm != NULL &&
            wolfSSL_CertManagerLoadCABuffer(cm, ca->buffer, (long)ca->length,
                WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS &&
            wolfSSL_CertManagerVerifyBuffer(cm, issued->buffer,
                (long)issued->length, WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS;
    }

    wolfcert_server_stop(s);
    pthread_join(tid, NULL);
    wolfcert_server_free(s);
    if (cm != NULL)
        wolfSSL_CertManagerFree(cm);
    if (issued != NULL)
        wc_FreeDer(&issued);
    if (ra != NULL)
        wc_FreeDer(&ra);
    if (ca != NULL)
        wc_FreeDer(&ca);
    int to_ca_refused = to_ca_rc == WOLFCERT_OK &&
                        to_ca.status == WOLFCERT_SCEP_STATUS_FAILURE &&
                        to_ca.fail_info == 2;
    wolfcert_scep_result_free(&via_ra);
    wolfcert_scep_result_free(&ca_trust);
    wolfcert_scep_result_free(&to_ca);
    wolfcert_buffer_free(&csr);
    wolfcert_buffer_free(&bundle);
    wolfcert_buffer_free(&pem);
    wolfcert_key_free(key);

    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(chains);
    REQUIRE(ca_trust_rc != WOLFCERT_OK);
    REQUIRE(to_ca_refused);
    return 0;
}

#ifdef WOLFCERT_HAVE_ECC
static int test_bundle_fault_ecc_ca(void)
{
    WolfCertServerCfgSrv cfg = { .protocol = WOLFCERT_PROTO_SCEP,
                                 .bind_host = "127.0.0.1", .bind_port = 0,
                                 .ca_key_type = WOLFCERT_KEY_ECC };
    WolfCertServer* s = NULL;
    int rc;

    REQUIRE(wolfcert_server_start(&cfg, &s) == WOLFCERT_OK);
    rc = wolfcert_scep_server_set_bundle_fault(s, 1);
    wolfcert_server_free(s);
    REQUIRE(rc == WOLFCERT_ERR_BAD_ARG);
    return 0;
}
#endif

int main(void)
{
    REQUIRE(wolfcert_init(NULL) == WOLFCERT_OK);
    REQUIRE(test_oom_init() == 0);

    if (test_caps_token_matching())
        return 1;
    if (test_caps_scep_standard())
        return 1;
    if (test_get_ca_cert_bad_body())
        return 1;
#ifdef WOLFCERT_HAVE_ECC
    if (test_get_ca_cert_crit_ext())
        return 1;
#endif
#ifdef TEST_GET_CA_CERT_OOM
    if (test_get_ca_cert_oom())
        return 1;
#endif
    if (test_split_ra())
        return 1;
#ifdef WOLFCERT_HAVE_ECC
    if (test_bundle_fault_ecc_ca())
        return 1;
#endif

    WolfCertServerCfgSrv cfg = { .protocol = WOLFCERT_PROTO_SCEP,
                                 .bind_host = "127.0.0.1", .bind_port = 0,
                                 TEST_CA_CFG };
    WolfCertServer* s = NULL;
    REQUIRE(wolfcert_server_start(&cfg, &s) == WOLFCERT_OK);
    REQUIRE(wolfcert_scep_server_set_bundle_fault(s, 2)
            == WOLFCERT_ERR_BAD_ARG);
    REQUIRE(wolfcert_scep_server_set_bundle_fault(s, 4)
            == WOLFCERT_ERR_BAD_ARG);
    REQUIRE(wolfcert_scep_server_set_bundle_fault(s, 5)
            == WOLFCERT_ERR_BAD_ARG);
    pthread_t tid;
    REQUIRE(pthread_create(&tid, NULL, server_thread, s) == 0);

    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/scep", wolfcert_server_port(s));
    WolfCertServerCfg cli = {
        .protocol = WOLFCERT_PROTO_SCEP,
        .server_url = url,
        .timeout_ms = TEST_TIMEOUT_MS,
    };

    WolfCertScepCaps caps = { 0 };
    REQUIRE(wolfcert_scep_get_ca_caps(&cli, &caps) == WOLFCERT_OK);
    REQUIRE(caps.post_pki_operation);
    REQUIRE(caps.sha256);

    REQUIRE(caps.aes == 1);
    REQUIRE(caps.scep_standard == 1);
    REQUIRE(caps.renewal);

    WolfCertBuffer ca_pem = { 0 };
    REQUIRE(wolfcert_scep_get_ca_cert(&cli, WOLFCERT_ENCODING_PEM,
                                      &ca_pem) == WOLFCERT_OK);
    DerBuffer* ca_der = NULL;
    REQUIRE(wc_PemToDer(ca_pem.data, (long)ca_pem.len, CERT_TYPE,
                        &ca_der, NULL, NULL, NULL) == 0);

    /* A CA/RA bundle is recognised whatever the media type's case. */
    REQUIRE(check_getca_media_type(ca_der->buffer, ca_der->length) == 0);
    REQUIRE(check_getca_trailing(ca_der->buffer, ca_der->length) == 0);

    WolfCertKeyCfg kcfg = { .type = WOLFCERT_KEY_RSA,
                            .param = WOLFCERT_DEFAULT_RSA_PARAM,
                            .dev_id = INVALID_DEVID };
    WolfCertKey* dk = NULL;
    REQUIRE(wolfcert_key_generate(&kcfg, &dk) == WOLFCERT_OK);
    WolfCertCertMeta meta = { .subject_dn = "CN=device-scep-1" };
    WolfCertBuffer csr = { 0 };
    REQUIRE(wolfcert_csr_build(dk, &meta, &csr) == WOLFCERT_OK);

    WolfCertScepResult issued = { 0 };
    int rc = wolfcert_scep_pkcs_req(&cli, WOLFCERT_ENCODING_PEM,
                                    &caps, ca_der->buffer, ca_der->length,
                                    ca_der->buffer, ca_der->length,
                                    dk, csr.data, csr.len, &issued);
    if (rc != WOLFCERT_OK)
        fprintf(stderr, "SCEP rc=%d (%s)\n", rc, wolfcert_strerror(rc));
    REQUIRE(rc == WOLFCERT_OK);
    REQUIRE(issued.status == WOLFCERT_SCEP_STATUS_SUCCESS);
    REQUIRE(memmem(issued.cert.data, issued.cert.len,
                   "BEGIN CERTIFICATE", 17) != NULL);

    WOLFSSL_CERT_MANAGER* cm = wolfSSL_CertManagerNew();
    REQUIRE(cm != NULL);
    REQUIRE(wolfSSL_CertManagerLoadCABuffer(cm, ca_pem.data, (long)ca_pem.len,
                                            WOLFSSL_FILETYPE_PEM) == WOLFSSL_SUCCESS);
    DerBuffer* issued_der = NULL;
    REQUIRE(wc_PemToDer(issued.cert.data, (long)issued.cert.len,
                        CERT_TYPE, &issued_der, NULL, NULL, NULL) == 0);
    REQUIRE(wolfSSL_CertManagerVerifyBuffer(cm, issued_der->buffer,
                                            (long)issued_der->length,
                                            WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);

    REQUIRE(check_issued_first(s, &cli, &caps, dk, &csr, ca_der->buffer,
                               ca_der->length) == 0);
    REQUIRE(check_der_output(s, &cli, &caps, dk, &csr, ca_der->buffer,
                             ca_der->length) == 0);

    REQUIRE(check_get_fallback(&cli, &caps, &kcfg,
                               ca_der->buffer, ca_der->length) == WOLFCERT_OK);

    REQUIRE(check_pubkey_txid(&cli, &caps, &kcfg,
                              ca_der->buffer, ca_der->length) == WOLFCERT_OK);

    REQUIRE(check_bad_csr_sig(&cli, &caps, dk, csr.data, csr.len,
                              ca_der->buffer, ca_der->length) == WOLFCERT_OK);

    REQUIRE(check_csr_key_mismatch(&cli, &caps, &kcfg, csr.data, csr.len,
                                   ca_der->buffer, ca_der->length)
            == WOLFCERT_OK);

    REQUIRE(check_renewal_foreign_signer(&cli, &caps, dk, csr.data, csr.len,
                                         ca_der->buffer, ca_der->length)
            == WOLFCERT_OK);

    rc = check_rsa4096(&cli, &caps, ca_der->buffer, ca_der->length);
    if (rc != WOLFCERT_OK)
        fprintf(stderr, "SCEP rsa:4096 rc=%d (%s)\n", rc, wolfcert_strerror(rc));
    REQUIRE(rc == WOLFCERT_OK);
#ifdef WOLF_CRYPTO_CB
    REQUIRE(check_default_dev_id(&cli, &caps, ca_der->buffer, ca_der->length)
            == WOLFCERT_OK);
#endif

    /* A CA advertising SHA-512 or SHA-384 still enrolls within the digests
     * wolfSSL was built with, and so does a forced SHA-256. */
    REQUIRE(check_signing_hash(&cli, &caps, 1, 0, WOLFCERT_SCEP_HASH_AUTO,
                               dk, &csr, ca_der->buffer, ca_der->length)
            == WOLFCERT_OK);
    REQUIRE(check_signing_hash(&cli, &caps, 0, 1, WOLFCERT_SCEP_HASH_AUTO,
                               dk, &csr, ca_der->buffer, ca_der->length)
            == WOLFCERT_OK);
    REQUIRE(check_signing_hash(&cli, &caps, 1, 1, WOLFCERT_SCEP_HASH_SHA256,
                               dk, &csr, ca_der->buffer, ca_der->length)
            == WOLFCERT_OK);
#ifdef WOLFSSL_SHA384
    REQUIRE(check_signing_hash(&cli, &caps, 0, 0, WOLFCERT_SCEP_HASH_SHA384,
                               dk, &csr, ca_der->buffer, ca_der->length)
            == WOLFCERT_OK);
#endif

    /* The pkiMessage carries the digest signing_hash or the caps chose. */
    REQUIRE(check_signing_hash_wire(&caps, 1, 1, WOLFCERT_SCEP_HASH_SHA256,
                                    dk, &csr, ca_der->buffer, ca_der->length,
                                    "sha256") == 0);
#ifdef WOLFSSL_SHA384
    REQUIRE(check_signing_hash_wire(&caps, 0, 1, WOLFCERT_SCEP_HASH_AUTO,
                                    dk, &csr, ca_der->buffer, ca_der->length,
                                    "sha384") == 0);
    REQUIRE(check_signing_hash_wire(&caps, 0, 0, WOLFCERT_SCEP_HASH_SHA384,
                                    dk, &csr, ca_der->buffer, ca_der->length,
                                    "sha384") == 0);
#endif
#ifdef WOLFSSL_SHA512
    REQUIRE(check_signing_hash_wire(&caps, 1, 0, WOLFCERT_SCEP_HASH_AUTO,
                                    dk, &csr, ca_der->buffer, ca_der->length,
                                    "sha512") == 0);
    REQUIRE(check_signing_hash_wire(&caps, 0, 0, WOLFCERT_SCEP_HASH_SHA512,
                                    dk, &csr, ca_der->buffer, ca_der->length,
                                    "sha512") == 0);
#endif

    /* Explicit AES-256 and AES-128 content ciphers both enroll. */
#if defined(WOLFSSL_AES_256)
    REQUIRE(check_content_cipher(&cli, &caps, &kcfg, ca_der->buffer,
                                 ca_der->length, WOLFCERT_SCEP_CIPHER_AES256)
            == WOLFCERT_OK);
#endif
    REQUIRE(check_content_cipher(&cli, &caps, &kcfg, ca_der->buffer,
                                 ca_der->length, WOLFCERT_SCEP_CIPHER_AES128)
            == WOLFCERT_OK);

    REQUIRE(check_renewal_skips_old(s, &cli, &caps, dk, &csr, ca_der->buffer,
                                    ca_der->length, issued_der->buffer,
                                    issued_der->length) == 0);
    REQUIRE(check_unparseable_csr(&caps, dk, ca_der->buffer, ca_der->length,
                                  issued_der->buffer,
                                  issued_der->length) == 0);

    REQUIRE(check_renewal_msg_type(&caps, ca_der->buffer, ca_der->length,
                                   issued_der->buffer, issued_der->length, dk,
                                   csr.data, csr.len,
                                   WOLFCERT_SCEP_RENEWAL_MSG_RENEWAL_REQ,
                                   "17") == 0);
    REQUIRE(check_renewal_msg_type(&caps, ca_der->buffer, ca_der->length,
                                   issued_der->buffer, issued_der->length, dk,
                                   csr.data, csr.len,
                                   WOLFCERT_SCEP_RENEWAL_MSG_PKCS_REQ,
                                   "19") == 0);

    /* A pkiStatus outside RFC 8894's 0/2/3, or absent, is a protocol error;
     * the two "2" replies are the controls. */
    REQUIRE(check_pki_status(&caps, issued_der->buffer, issued_der->length,
                             dk, csr.data, csr.len, "2", "0", WOLFCERT_OK,
                             WOLFCERT_SCEP_STATUS_FAILURE, 0) == 0);
    REQUIRE(check_pki_status(&caps, issued_der->buffer, issued_der->length,
                             dk, csr.data, csr.len, "2", "4", WOLFCERT_OK,
                             WOLFCERT_SCEP_STATUS_FAILURE, 4) == 0);
    REQUIRE(check_pki_status(&caps, issued_der->buffer, issued_der->length,
                             dk, csr.data, csr.len, "1", NULL,
                             WOLFCERT_ERR_PROTOCOL,
                             WOLFCERT_SCEP_STATUS_UNSET, -1) == 0);
    REQUIRE(check_pki_status(&caps, issued_der->buffer, issued_der->length,
                             dk, csr.data, csr.len, NULL, NULL,
                             WOLFCERT_ERR_PROTOCOL,
                             WOLFCERT_SCEP_STATUS_UNSET, -1) == 0);
    /* A valid code as a prefix is not a match. */
    REQUIRE(check_pki_status(&caps, issued_der->buffer, issued_der->length,
                             dk, csr.data, csr.len, "30", NULL,
                             WOLFCERT_ERR_PROTOCOL,
                             WOLFCERT_SCEP_STATUS_UNSET, -1) == 0);
    REQUIRE(check_pki_status(&caps, issued_der->buffer, issued_der->length,
                             dk, csr.data, csr.len, "00", NULL,
                             WOLFCERT_ERR_PROTOCOL,
                             WOLFCERT_SCEP_STATUS_UNSET, -1) == 0);

    /* A FAILURE whose failInfo is outside 0..4, or absent, is also an error. */
    REQUIRE(check_pki_status(&caps, issued_der->buffer, issued_der->length,
                             dk, csr.data, csr.len, "2", "5",
                             WOLFCERT_ERR_PROTOCOL,
                             WOLFCERT_SCEP_STATUS_UNSET, -1) == 0);
    REQUIRE(check_pki_status(&caps, issued_der->buffer, issued_der->length,
                             dk, csr.data, csr.len, "2", "12",
                             WOLFCERT_ERR_PROTOCOL,
                             WOLFCERT_SCEP_STATUS_UNSET, -1) == 0);
    REQUIRE(check_pki_status(&caps, issued_der->buffer, issued_der->length,
                             dk, csr.data, csr.len, "2", NULL,
                             WOLFCERT_ERR_PROTOCOL,
                             WOLFCERT_SCEP_STATUS_UNSET, -1) == 0);
    REQUIRE(check_pki_status(&caps, issued_der->buffer, issued_der->length,
                             dk, csr.data, csr.len, "2", "",
                             WOLFCERT_ERR_PROTOCOL,
                             WOLFCERT_SCEP_STATUS_UNSET, -1) == 0);
    /* A failInfo on a non-FAILURE CertRep is ignored. */
    REQUIRE(check_pki_status(&caps, issued_der->buffer, issued_der->length,
                             dk, csr.data, csr.len, "3", "2", WOLFCERT_OK,
                             WOLFCERT_SCEP_STATUS_PENDING, -1) == 0);

    /* An explicit content_cipher shows up as that OID in the request. */
#if defined(WOLFSSL_AES_256)
    REQUIRE(check_content_cipher_wire(&caps, &kcfg, ca_der->buffer,
                                      ca_der->length,
                                      WOLFCERT_SCEP_CIPHER_AES256,
                                      "aes256") == 0);
#endif
    REQUIRE(check_content_cipher_wire(&caps, &kcfg, ca_der->buffer,
                                      ca_der->length,
                                      WOLFCERT_SCEP_CIPHER_AES128,
                                      "aes128") == 0);

    REQUIRE(check_session_opts_capture(&caps, ca_der->buffer, ca_der->length,
                                       issued_der->buffer, issued_der->length,
                                       dk, csr.data, csr.len) == 0);

    /* The CA identifier belongs on GetNextCACert as well (RFC 8894 4.1). */
    REQUIRE(check_getnextca_ca_id(ca_der->buffer, ca_der->length) == 0);

    /* GetCACaps and GetCACert to https:// with verify_server 0 get ERR_TLS. */
    {
        WolfCertServerCfg tls_cli = { .protocol = WOLFCERT_PROTO_SCEP,
                                      .server_url = "https://127.0.0.1:1/scep",
                                      .timeout_ms = TEST_TIMEOUT_MS };
        WolfCertScepCaps tls_caps = { 0 };
        WolfCertBuffer   tls_ca = { 0 };
        REQUIRE(wolfcert_scep_get_ca_caps(&tls_cli, &tls_caps) == WOLFCERT_ERR_TLS);
        REQUIRE(wolfcert_scep_get_ca_cert(&tls_cli, WOLFCERT_ENCODING_PEM,
                                          &tls_ca) == WOLFCERT_ERR_TLS);
        wolfcert_buffer_free(&tls_ca);

        /* With verify_server 1, GetCACaps to the closed port 1 fails with an
         * error other than ERR_TLS. */
        tls_cli.verify_server = 1;
        REQUIRE(wolfcert_scep_get_ca_caps(&tls_cli, &tls_caps) != WOLFCERT_ERR_TLS);
    }

    /* A longer field name that starts with Content-Length is not one. */
    REQUIRE(raw_request_status(wolfcert_server_port(s),
                "GET /scep?operation=GetCACaps HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\nContent-Length-Foo: 4\r\n"
                "Connection: close\r\n\r\n") == 200);
    REQUIRE(raw_request_status(wolfcert_server_port(s),
                "GET /scep?operation=GetCACaps HTTP/1.1\r\n"
                "Host : 127.0.0.1\r\nConnection: close\r\n\r\n") == 400);

    /* Malformed GET PKIOperation requests get 400 (RFC 8894 section 4.1). */
    REQUIRE(raw_http_status(wolfcert_server_port(s),
                "/scep?operation=PKIOperation", NULL) == 400);              /* no message= */
    REQUIRE(raw_http_status(wolfcert_server_port(s),
                "/scep?operation=PKIOperation&message=%ZZ", NULL) == 400);  /* bad %-escape */
    REQUIRE(raw_http_status(wolfcert_server_port(s),
                "/scep?operation=PKIOperation&message=@@@@", NULL) == 400); /* bad base64  */
    {
        uint8_t* eb = NULL;
        size_t eb_len = 0;
        int st = raw_http_req(wolfcert_server_port(s), "GET",
                              "/scep?operation=PKIOperation&message=%0D%0A",
                              NULL, NULL, 0, 0, &eb, &eb_len);
        int empty_msg = eb != NULL && eb_len == strlen("message is empty\n") &&
                        memcmp(eb, "message is empty\n", eb_len) == 0;
        free(eb);
        REQUIRE(st == 400);
        REQUIRE(empty_msg);
    }

    /* A GET with valid base64 message=QUJD and a body "XYZ" gets 400; ASan
     * reports the body if the server leaks it. */
    REQUIRE(raw_http_status(wolfcert_server_port(s),
                "/scep?operation=PKIOperation&message=QUJD", "XYZ") == 400);

    REQUIRE(check_required_attrs(s, &kcfg, ca_der->buffer,
                                 ca_der->length) == WOLFCERT_OK);

    REQUIRE(check_unprintable_tid(wolfcert_server_port(s), &kcfg)
            == WOLFCERT_OK);
    REQUIRE(check_scep_chunked_framing(wolfcert_server_port(s)) == 0);

    REQUIRE(check_malformed_dispatch(wolfcert_server_port(s), &kcfg,
                                     ca_der->buffer, ca_der->length)
            == WOLFCERT_OK);

#ifdef WOLFCERT_HAVE_ED25519
    /* Ed25519 signer must be rejected cleanly (RFC 8894 requires RSA). */
    WolfCertKeyCfg edcfg = { .type = WOLFCERT_KEY_ED25519, .param = 0,
                             .dev_id = INVALID_DEVID };
    WolfCertKey* edk = NULL;
    REQUIRE(wolfcert_key_generate(&edcfg, &edk) == WOLFCERT_OK);
    WolfCertCertMeta edmeta = { .subject_dn = "CN=ed-scep" };
    WolfCertBuffer edcsr = { 0 };
    REQUIRE(wolfcert_csr_build(edk, &edmeta, &edcsr) == WOLFCERT_OK);
    WolfCertScepResult edout = { 0 };
    REQUIRE(wolfcert_scep_pkcs_req(&cli, WOLFCERT_ENCODING_PEM,
                                   &caps, ca_der->buffer, ca_der->length,
                                   ca_der->buffer, ca_der->length,
                                   edk, edcsr.data, edcsr.len, &edout)
            == WOLFCERT_ERR_UNSUPPORTED);
    wolfcert_scep_result_free(&edout);
    wolfcert_buffer_free(&edcsr);
    wolfcert_key_free(edk);
#endif

    wolfcert_server_stop(s);
    pthread_join(tid, NULL);
    wolfcert_server_free(s);

    /* Challenge password (RFC 8894 section 2.9). */
    WolfCertServerCfgSrv cfg2 = { .protocol = WOLFCERT_PROTO_SCEP,
                                  .bind_host = "127.0.0.1", .bind_port = 0,
                                  TEST_CA_CFG,
                                  .challenge_password = "correct-horse" };
    WolfCertServer* s2 = NULL;
    REQUIRE(wolfcert_server_start(&cfg2, &s2) == WOLFCERT_OK);
    pthread_t tid2;
    REQUIRE(pthread_create(&tid2, NULL, server_thread, s2) == 0);

    char url2[128];
    snprintf(url2, sizeof(url2), "http://127.0.0.1:%u/scep", wolfcert_server_port(s2));
    WolfCertServerCfg cli2 = {
        .protocol = WOLFCERT_PROTO_SCEP,
        .server_url = url2,
        .timeout_ms = TEST_TIMEOUT_MS,
    };

    WolfCertScepCaps caps2 = { 0 };
    REQUIRE(wolfcert_scep_get_ca_caps(&cli2, &caps2) == WOLFCERT_OK);
    WolfCertBuffer ca2_pem = { 0 };
    REQUIRE(wolfcert_scep_get_ca_cert(&cli2, WOLFCERT_ENCODING_PEM,
                                      &ca2_pem) == WOLFCERT_OK);
    DerBuffer* ca2_der = NULL;
    REQUIRE(wc_PemToDer(ca2_pem.data, (long)ca2_pem.len, CERT_TYPE,
                        &ca2_der, NULL, NULL, NULL) == 0);

    WolfCertKey* dk2 = NULL;
    REQUIRE(wolfcert_key_generate(&kcfg, &dk2) == WOLFCERT_OK);

    /* 1) no challenge -> signed CertRep FAILURE; a bare HTTP 4xx would read
     * back as ERR_HTTP. */
    WolfCertCertMeta meta_none = { .subject_dn = "CN=chal-none" };
    WolfCertBuffer csr_none = { 0 };
    REQUIRE(wolfcert_csr_build(dk2, &meta_none, &csr_none) == WOLFCERT_OK);
    WolfCertScepResult out_none = { 0 };
    REQUIRE(wolfcert_scep_pkcs_req(&cli2, WOLFCERT_ENCODING_PEM,
                                   &caps2, ca2_der->buffer, ca2_der->length,
                                    ca2_der->buffer, ca2_der->length,
                                    dk2, csr_none.data, csr_none.len, &out_none)
            == WOLFCERT_OK);
    REQUIRE(out_none.status == WOLFCERT_SCEP_STATUS_FAILURE);
    wolfcert_scep_result_free(&out_none);
    wolfcert_buffer_free(&csr_none);

    /* 2) wrong challenge -> same CertRep FAILURE path */
    WolfCertCertMeta meta_bad = { .subject_dn = "CN=chal-bad",
                                  .challenge_password = "battery-staple" };
    WolfCertBuffer csr_bad = { 0 };
    REQUIRE(wolfcert_csr_build(dk2, &meta_bad, &csr_bad) == WOLFCERT_OK);
    WolfCertScepResult out_bad = { 0 };
    REQUIRE(wolfcert_scep_pkcs_req(&cli2, WOLFCERT_ENCODING_PEM,
                                   &caps2, ca2_der->buffer, ca2_der->length,
                                    ca2_der->buffer, ca2_der->length,
                                    dk2, csr_bad.data, csr_bad.len, &out_bad)
            == WOLFCERT_OK);
    REQUIRE(out_bad.status == WOLFCERT_SCEP_STATUS_FAILURE);
    wolfcert_scep_result_free(&out_bad);
    wolfcert_buffer_free(&csr_bad);

    /* 3) correct challenge -> issuance succeeds */
    WolfCertCertMeta meta_ok = { .subject_dn = "CN=chal-ok",
                                 .challenge_password = "correct-horse" };
    WolfCertBuffer csr_ok = { 0 };
    REQUIRE(wolfcert_csr_build(dk2, &meta_ok, &csr_ok) == WOLFCERT_OK);
    WolfCertScepResult out_ok = { 0 };
    REQUIRE(wolfcert_scep_pkcs_req(&cli2, WOLFCERT_ENCODING_PEM,
                                   &caps2, ca2_der->buffer, ca2_der->length,
                                    ca2_der->buffer, ca2_der->length,
                                    dk2, csr_ok.data, csr_ok.len, &out_ok)
            == WOLFCERT_OK);
    REQUIRE(out_ok.status == WOLFCERT_SCEP_STATUS_SUCCESS);
    REQUIRE(memmem(out_ok.cert.data, out_ok.cert.len,
                   "BEGIN CERTIFICATE", 17) != NULL);
    wolfcert_buffer_free(&csr_ok);
    wolfcert_scep_result_free(&out_ok);

    wolfcert_server_stop(s2);
    pthread_join(tid2, NULL);
    wolfcert_server_free(s2);
    wc_FreeDer(&ca2_der);
    wolfcert_buffer_free(&ca2_pem);
    wolfcert_key_free(dk2);

    /* recipientNonce survives the encoder and parser (RFC 8894 3.2.1.2). */
    {
        WC_RNG rng;
        REQUIRE(wc_InitRng(&rng) == 0);
        RsaKey rsa;
        REQUIRE(wc_InitRsaKey(&rsa, NULL) == 0);
        REQUIRE(wc_MakeRsaKey(&rsa, WOLFCERT_DEFAULT_RSA_PARAM, 65537, &rng)
                == 0);

        Cert sc;
        REQUIRE(wc_InitCert(&sc) == 0);
        strncpy(sc.subject.commonName, "scep-nonce", CTC_NAME_SIZE - 1);
        sc.sigType = CTC_SHA256wRSA;
        uint8_t signer_cert[2048];
        int cl = wc_MakeSelfCert(&sc, signer_cert, sizeof(signer_cert), &rsa, &rng);
        REQUIRE(cl > 0);

        uint8_t signer_key[4096];
        int kl = wc_RsaKeyToDer(&rsa, signer_key, sizeof(signer_key));
        REQUIRE(kl > 0);

        const uint8_t content[] = { 0x04, 0x02, 0xAB, 0xCD }; /* arbitrary signed content */
        uint8_t snonce[16], rnonce[16];
        memset(snonce, 0x5A, sizeof(snonce));
        memset(rnonce, 0xA5, sizeof(rnonce));
        const uint8_t wtid[16] =
            { '0','1','2','3','4','5','6','7','8','9','A','B','C','D','E','F' };
        WolfCertScepAttrs wattrs = {
            .transaction_id  = wtid,   .transaction_id_len  = sizeof(wtid),
            .sender_nonce    = snonce, .sender_nonce_len    = sizeof(snonce),
            .message_type    = "3",    .pki_status          = "0",
            .recipient_nonce = rnonce, .recipient_nonce_len = sizeof(rnonce),
        };
        WolfCertBuffer wmsg = { 0 };
        REQUIRE(wolfcert_scep_build_pki_message(content, sizeof(content),
                    signer_cert, (size_t)cl, signer_key, (size_t)kl,
                    SHA256h, &wattrs, &wmsg, INVALID_DEVID, NULL) == WOLFCERT_OK);

        WolfCertBuffer wenv = { 0 };
        uint8_t *w_tid = NULL, *w_sn = NULL, *w_rn = NULL, *w_sc = NULL;
        size_t   w_tidl = 0,   w_snl = 0,   w_rnl = 0,   w_scl = 0;
        char    *w_mt = NULL,  *w_st = NULL;
        REQUIRE(wolfcert_scep_parse_pki_message(wmsg.data, wmsg.len, &wenv,
                    &w_tid, &w_tidl, &w_sn, &w_snl, &w_rn, &w_rnl,
                    &w_mt, &w_st, &w_sc, &w_scl, NULL, INVALID_DEVID, NULL) == WOLFCERT_OK);
        REQUIRE(w_rn != NULL);                              /* present */
        REQUIRE(w_rnl == sizeof(rnonce));
        REQUIRE(memcmp(w_rn, rnonce, sizeof(rnonce)) == 0); /* unchanged */

        WOLFCERT_XFREE(w_tid, NULL); WOLFCERT_XFREE(w_sn, NULL);
        WOLFCERT_XFREE(w_rn,  NULL); WOLFCERT_XFREE(w_sc, NULL);
        WOLFCERT_XFREE(w_mt,  NULL); WOLFCERT_XFREE(w_st, NULL);
        wolfcert_buffer_free(&wenv);
        wolfcert_buffer_free(&wmsg);
        wc_FreeRsaKey(&rsa);
        wc_FreeRng(&rng);
    }

    /* A CertRep with no recipientNonce is rejected (RFC 8894 3.2.1.2). */
    WolfCertServerCfgSrv cfg3 = { .protocol = WOLFCERT_PROTO_SCEP,
                                  .bind_host = "127.0.0.1", .bind_port = 0,
                                  TEST_CA_CFG };
    WolfCertServer* s3 = NULL;
    REQUIRE(wolfcert_server_start(&cfg3, &s3) == WOLFCERT_OK);
    wolfcert_scep_server_set_faults(s3, 1 /* omit recipientNonce */, 0, 0);
    pthread_t tid3;
    REQUIRE(pthread_create(&tid3, NULL, server_thread, s3) == 0);

    char url3[128];
    snprintf(url3, sizeof(url3), "http://127.0.0.1:%u/scep", wolfcert_server_port(s3));
    WolfCertServerCfg cli3 = {
        .protocol = WOLFCERT_PROTO_SCEP,
        .server_url = url3,
        .timeout_ms = TEST_TIMEOUT_MS,
    };

    WolfCertScepCaps caps3 = { 0 };
    REQUIRE(wolfcert_scep_get_ca_caps(&cli3, &caps3) == WOLFCERT_OK);
    WolfCertBuffer ca3_pem = { 0 };
    REQUIRE(wolfcert_scep_get_ca_cert(&cli3, WOLFCERT_ENCODING_PEM,
                                      &ca3_pem) == WOLFCERT_OK);
    DerBuffer* ca3_der = NULL;
    REQUIRE(wc_PemToDer(ca3_pem.data, (long)ca3_pem.len, CERT_TYPE,
                        &ca3_der, NULL, NULL, NULL) == 0);

    WolfCertKey* dk3 = NULL;
    REQUIRE(wolfcert_key_generate(&kcfg, &dk3) == WOLFCERT_OK);
    WolfCertCertMeta meta3 = { .subject_dn = "CN=scep-no-rnonce" };
    WolfCertBuffer csr3 = { 0 };
    REQUIRE(wolfcert_csr_build(dk3, &meta3, &csr3) == WOLFCERT_OK);
    WolfCertScepResult out3 = { 0 };
    REQUIRE(wolfcert_scep_pkcs_req(&cli3, WOLFCERT_ENCODING_PEM,
                                   &caps3, ca3_der->buffer, ca3_der->length,
                                   ca3_der->buffer, ca3_der->length,
                                   dk3, csr3.data, csr3.len, &out3)
            == WOLFCERT_ERR_PROTOCOL);

    wolfcert_server_stop(s3);
    pthread_join(tid3, NULL);
    wolfcert_server_free(s3);
    wc_FreeDer(&ca3_der);
    wolfcert_buffer_free(&ca3_pem);
    wolfcert_buffer_free(&csr3);
    wolfcert_scep_result_free(&out3);
    wolfcert_key_free(dk3);

    /* A CertRep signed by a key other than the CA's is rejected. */
    WolfCertServerCfgSrv cfg4 = { .protocol = WOLFCERT_PROTO_SCEP,
                                  .bind_host = "127.0.0.1", .bind_port = 0,
                                  TEST_CA_CFG };
    WolfCertServer* s4 = NULL;
    REQUIRE(wolfcert_server_start(&cfg4, &s4) == WOLFCERT_OK);
    wolfcert_scep_server_set_faults(s4, 0, 1 /* sign with wrong key */, 0);
    pthread_t tid4;
    REQUIRE(pthread_create(&tid4, NULL, server_thread, s4) == 0);

    char url4[128];
    snprintf(url4, sizeof(url4), "http://127.0.0.1:%u/scep", wolfcert_server_port(s4));
    WolfCertServerCfg cli4 = {
        .protocol = WOLFCERT_PROTO_SCEP,
        .server_url = url4,
        .timeout_ms = TEST_TIMEOUT_MS,
    };

    WolfCertScepCaps caps4 = { 0 };
    REQUIRE(wolfcert_scep_get_ca_caps(&cli4, &caps4) == WOLFCERT_OK);
    WolfCertBuffer ca4_pem = { 0 };
    REQUIRE(wolfcert_scep_get_ca_cert(&cli4, WOLFCERT_ENCODING_PEM,
                                      &ca4_pem) == WOLFCERT_OK);
    DerBuffer* ca4_der = NULL;
    REQUIRE(wc_PemToDer(ca4_pem.data, (long)ca4_pem.len, CERT_TYPE,
                        &ca4_der, NULL, NULL, NULL) == 0);

    WolfCertKey* dk4 = NULL;
    REQUIRE(wolfcert_key_generate(&kcfg, &dk4) == WOLFCERT_OK);
    WolfCertCertMeta meta4 = { .subject_dn = "CN=scep-wrong-signer" };
    WolfCertBuffer csr4 = { 0 };
    REQUIRE(wolfcert_csr_build(dk4, &meta4, &csr4) == WOLFCERT_OK);
    WolfCertScepResult out4 = { 0 };
    REQUIRE(wolfcert_scep_pkcs_req(&cli4, WOLFCERT_ENCODING_PEM,
                                   &caps4, ca4_der->buffer, ca4_der->length,
                                   ca4_der->buffer, ca4_der->length,
                                   dk4, csr4.data, csr4.len, &out4)
            == WOLFCERT_ERR_AUTH);

    wolfcert_server_stop(s4);
    pthread_join(tid4, NULL);
    wolfcert_server_free(s4);
    wc_FreeDer(&ca4_der);
    wolfcert_buffer_free(&ca4_pem);
    wolfcert_buffer_free(&csr4);
    wolfcert_scep_result_free(&out4);
    wolfcert_key_free(dk4);

    /* A failed senderNonce RNG draw on the server answers HTTP 500. */
    WolfCertServerCfgSrv cfg5 = { .protocol = WOLFCERT_PROTO_SCEP,
                                  .bind_host = "127.0.0.1", .bind_port = 0,
                                  TEST_CA_CFG };
    WolfCertServer* s5 = NULL;
    REQUIRE(wolfcert_server_start(&cfg5, &s5) == WOLFCERT_OK);
    wolfcert_scep_server_set_faults(s5, 0, 0, 1 /* RNG draw fails */);
    pthread_t tid5;
    REQUIRE(pthread_create(&tid5, NULL, server_thread, s5) == 0);

    char url5[128];
    snprintf(url5, sizeof(url5), "http://127.0.0.1:%u/scep", wolfcert_server_port(s5));
    WolfCertServerCfg cli5 = {
        .protocol = WOLFCERT_PROTO_SCEP,
        .server_url = url5,
        .timeout_ms = TEST_TIMEOUT_MS,
    };

    WolfCertScepCaps caps5 = { 0 };
    REQUIRE(wolfcert_scep_get_ca_caps(&cli5, &caps5) == WOLFCERT_OK);
    WolfCertBuffer ca5_pem = { 0 };
    REQUIRE(wolfcert_scep_get_ca_cert(&cli5, WOLFCERT_ENCODING_PEM,
                                      &ca5_pem) == WOLFCERT_OK);
    DerBuffer* ca5_der = NULL;
    REQUIRE(wc_PemToDer(ca5_pem.data, (long)ca5_pem.len, CERT_TYPE,
                        &ca5_der, NULL, NULL, NULL) == 0);

    WolfCertKey* dk5 = NULL;
    REQUIRE(wolfcert_key_generate(&kcfg, &dk5) == WOLFCERT_OK);
    WolfCertCertMeta meta5 = { .subject_dn = "CN=scep-rng-fail" };
    WolfCertBuffer csr5 = { 0 };
    REQUIRE(wolfcert_csr_build(dk5, &meta5, &csr5) == WOLFCERT_OK);
    WolfCertScepResult out5 = { 0 };
    REQUIRE(wolfcert_scep_pkcs_req(&cli5, WOLFCERT_ENCODING_PEM,
                                   &caps5, ca5_der->buffer, ca5_der->length,
                                   ca5_der->buffer, ca5_der->length,
                                   dk5, csr5.data, csr5.len, &out5)
            == WOLFCERT_ERR_HTTP);

    wolfcert_server_stop(s5);
    pthread_join(tid5, NULL);
    wolfcert_server_free(s5);
    wc_FreeDer(&ca5_der);
    wolfcert_buffer_free(&ca5_pem);
    wolfcert_buffer_free(&csr5);
    wolfcert_scep_result_free(&out5);
    wolfcert_key_free(dk5);

    wc_FreeDer(&ca_der);
    wc_FreeDer(&issued_der);
    wolfcert_buffer_free(&ca_pem);
    wolfcert_buffer_free(&csr);
    wolfcert_scep_result_free(&issued);
    wolfcert_key_free(dk);
    test_ca_close();
    wolfcert_cleanup();
    printf("OK\n");
    return 0;
}
