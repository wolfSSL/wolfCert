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

#include <wolfcert/wolfcert.h>
#include "server.h"
#include "../test_static_mem.h"

#include <wolfssl/wolfcrypt/asn.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(cond) \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                       \
        }                                                                   \
    } while (0)

/* A hand-filled DecodedCert with a CTC_NAME_SIZE-byte CN, which no
 * wolfSSL-built CSR can carry, gets BAD_ARG from wolfcert_copy_csr_subject. */
static int subject_copy_rejects_oversized_rdn(void)
{
    char longcn[CTC_NAME_SIZE + 8];
    DecodedCert dc;
    Cert nc;

    memset(longcn, 'A', sizeof(longcn));
    memset(&dc, 0, sizeof(dc));
    REQUIRE(wc_InitCert(&nc) == 0);

    dc.subjectCN    = longcn;
    dc.subjectCNLen = CTC_NAME_SIZE;
    dc.subjectCNEnc = CTC_PRINTABLE;
    REQUIRE(wolfcert_copy_csr_subject(&dc, &nc) == WOLFCERT_ERR_BAD_ARG);

    /* One byte under the limit still copies, and carries its encoding. */
    dc.subjectCNLen = CTC_NAME_SIZE - 1;
    REQUIRE(wolfcert_copy_csr_subject(&dc, &nc) == WOLFCERT_OK);
    REQUIRE(strlen(nc.subject.commonName) == CTC_NAME_SIZE - 1);
    REQUIRE(nc.subject.commonNameEnc == CTC_PRINTABLE);

    return 0;
}

/* The server's chunked reader decodes a buffered body and enforces its decoded
 * cap at the size line, and its raw cap, before it would read the socket. */
static int test_server_read_chunked_caps(void)
{
    static const char ok[]  = "4\r\nabcd\r\n0\r\n\r\n";
    static const char big[] = "11\r\n";
    static const char sum[] = "8\r\n01234567\r\n9\r\n";
    const size_t raw_max = 16 + 64 * 1024;
    void* heap = wolfcert_default_heap();
    uint8_t* body = NULL;
    size_t body_len = 0;
    uint8_t* raw;
    int ok_rc, big_rc, sum_rc, full_rc, over_rc, ok_body;

    ok_rc = wolfcert_server_read_chunked(NULL, -1, ok, sizeof(ok) - 1, 16,
                                         &body, &body_len, heap);
    ok_body = body != NULL && body_len == 4 && memcmp(body, "abcd", 4) == 0;
    WOLFCERT_XFREE(body, heap);
    body = NULL;

    big_rc = wolfcert_server_read_chunked(NULL, -1, big, sizeof(big) - 1, 16,
                                          &body, &body_len, heap);
    sum_rc = wolfcert_server_read_chunked(NULL, -1, sum, sizeof(sum) - 1, 16,
                                          &body, &body_len, heap);

    raw = (uint8_t*)malloc(raw_max + 1);
    REQUIRE(raw != NULL);
    memcpy(raw, "1;", 2);
    memset(raw + 2, 'A', raw_max + 1 - 2);
    full_rc = wolfcert_server_read_chunked(NULL, -1, raw, raw_max, 16,
                                           &body, &body_len, heap);
    over_rc = wolfcert_server_read_chunked(NULL, -1, raw, raw_max + 1, 16,
                                           &body, &body_len, heap);
    free(raw);

    REQUIRE(ok_rc == WOLFCERT_OK && ok_body);
    REQUIRE(big_rc == WOLFCERT_ERR_PROTOCOL);
    REQUIRE(sum_rc == WOLFCERT_ERR_PROTOCOL);
    REQUIRE(full_rc == WOLFCERT_ERR_PROTOCOL);
    REQUIRE(over_rc == WOLFCERT_ERR_PROTOCOL);
    REQUIRE(body == NULL);
    return 0;
}

#ifdef WOLFCERT_HAVE_EST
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
#endif

#ifdef WOLFCERT_HAVE_SCEP
/* A GetNextCACert reply built by the server verifies against the signing CA
 * and yields exactly the next CA certificate. */
static int test_next_ca_response_is_signed(void)
{
    void* heap = wolfcert_default_heap();
    int param = wolfcert_default_key_param(WOLFCERT_KEY_RSA);
    WolfCertCa ca;
    WolfCertCa next;
    WolfCertBuffer resp     = { 0 };
    WolfCertBuffer next_der = { 0 };

    REQUIRE(wolfcert_ca_generate(&ca, WOLFCERT_KEY_RSA, param, heap)
            == WOLFCERT_OK);
    REQUIRE(wolfcert_ca_generate(&next, WOLFCERT_KEY_RSA, param, heap)
            == WOLFCERT_OK);
    REQUIRE(wolfcert_scep_build_next_ca_response(next.cert_der,
            next.cert_der_len, ca.cert_der, ca.cert_der_len, ca.key_der,
            ca.key_der_len, &resp, heap) == WOLFCERT_OK);

    REQUIRE(wolfcert_scep_verify_next_ca_response(resp.data, resp.len,
            ca.cert_der, ca.cert_der_len, WOLFCERT_ENCODING_DER, &next_der,
            heap) == WOLFCERT_OK);
    REQUIRE(next_der.len == next.cert_der_len);
    REQUIRE(memcmp(next_der.data, next.cert_der, next.cert_der_len) == 0);

    wolfcert_buffer_free(&next_der);
    wolfcert_buffer_free(&resp);
    wolfcert_ca_free(&next);
    wolfcert_ca_free(&ca);
    return 0;
}
#endif

int main(void)
{
    REQUIRE(test_static_mem_init() == 0);
    REQUIRE(wolfcert_init(test_heap_hint()) == WOLFCERT_OK);

    if (subject_copy_rejects_oversized_rdn())
        return 1;
    if (test_server_read_chunked_caps())
        return 1;
#ifdef WOLFCERT_HAVE_EST
    if (test_oid_to_dotted())
        return 1;
#endif
#ifdef WOLFCERT_HAVE_SCEP
    if (test_next_ca_response_is_signed())
        return 1;
#endif

    wolfcert_cleanup();
    printf("OK\n");
    return 0;
}
