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

#include "internal.h"
#include <wolfcert/errors.h>

#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/coding.h>
#ifdef WOLF_CRYPTO_CB
#include <wolfssl/wolfcrypt/cryptocb.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void*            g_default_heap = NULL;
static int              g_default_dev_id = WOLFCERT_DEFAULT_DEVID;
static WolfCertLogCb    g_log_cb       = NULL;
static void*            g_log_ctx      = NULL;
static WolfCertLogLevel g_log_level    = WOLFCERT_LOG_WARN;

typedef struct {
    int  wolfcert_rc;
    int  wolfssl_rc;
    char module[32];
    char message[256];
} WolfCertErrState;

static THREAD_LS_T WolfCertErrState g_err;

void  wolfcert_set_default_heap(void* heap)
{
    g_default_heap = heap;
}

void* wolfcert_default_heap(void)
{
    return g_default_heap;
}

int wolfcert_dev_id_check(int dev_id, const char* module)
{
    if (dev_id == INVALID_DEVID)
        return WOLFCERT_OK;
#ifndef WOLF_CRYPTO_CB
    return WOLFCERT_ERR(WOLFCERT_ERR_UNSUPPORTED, module,
                        "wolfSSL lacks WOLF_CRYPTO_CB");
#else
#ifndef WOLF_CRYPTO_CB_FIND
    if (!wc_CryptoCb_IsDeviceRegistered(dev_id))
        return WOLFCERT_ERR(WOLFCERT_ERR_BAD_ARG, module,
                            "no CryptoCb device %d is registered", dev_id);
#else
    (void)module;
#endif
    return WOLFCERT_OK;
#endif
}

int wolfcert_set_default_dev_id(int dev_id)
{
    int rc = wolfcert_dev_id_check(dev_id, "wolfcert");

    if (rc == WOLFCERT_OK)
        g_default_dev_id = dev_id;
    return rc;
}

int wolfcert_default_dev_id(void)
{
    return g_default_dev_id;
}

void wolfcert_default_dev_id_reset(void)
{
    g_default_dev_id = WOLFCERT_DEFAULT_DEVID;
}

int wolfcert_default_key_param(WolfCertKeyType type)
{
#ifdef WOLFCERT_HAVE_RSA
    if (type == WOLFCERT_KEY_RSA)
        return WOLFCERT_DEFAULT_RSA_PARAM;
#endif
#ifdef WOLFCERT_HAVE_ECC
    if (type == WOLFCERT_KEY_ECC)
        return WOLFCERT_DEFAULT_ECC_PARAM;
#endif
    (void)type;
    return 0;
}

void wolfcert_set_log_cb(WolfCertLogCb cb, void* ctx)
{
    g_log_cb = cb;
    g_log_ctx = ctx;
}

void wolfcert_set_log_level(WolfCertLogLevel lvl)
{
    g_log_level = lvl;
}

WolfCertLogLevel wolfcert_log_level(void)
{
    return g_log_level;
}

char* wolfcert_strdup(const char* s, void* heap)
{
    if (s == NULL)
        return NULL;

    size_t n = strlen(s);
    char* r = (char*)WOLFCERT_XMALLOC(n + 1, heap);
    if (r == NULL)
        return NULL;

    memcpy(r, s, n + 1);

    return r;
}

int wolfcert_is_printable_string(const uint8_t* s, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        uint8_t c = s[i];
        if ((c < 'A' || c > 'Z') && (c < 'a' || c > 'z') &&
                (c < '0' || c > '9') &&
                (c == 0 || strchr(" '()+,-./:=?", c) == NULL))
            return 0;
    }
    return 1;
}

const char* wolfcert_last_error_message(void)
{
    return g_err.message;
}

int wolfcert_last_wolfssl_err(void)
{
    return g_err.wolfssl_rc;
}

void wolfcert_clear_error(void)
{
    memset(&g_err, 0, sizeof(g_err));
}

/* One decimal octet, refusing an octal-ambiguous leading zero. Returns the
 * value or -1, advancing *p. */
static int parse_octet(const char** p)
{
    const char* s = *p;
    int v = 0;
    int n = 0;

    while (n < 3 && s[n] >= '0' && s[n] <= '9') {
        v = v * 10 + (s[n] - '0');
        n++;
    }

    if (n == 0 || v > 255 || (n > 1 && s[0] == '0'))
        return -1;

    *p = s + n;
    return v;
}

static int parse_ipv4(const char* s, uint8_t out[4])
{
    int i;
    int v;

    for (i = 0; i < 4; i++) {
        if (i > 0) {
            if (*s != '.')
                return WOLFCERT_ERR_PARSE;
            s++;
        }

        v = parse_octet(&s);
        if (v < 0)
            return WOLFCERT_ERR_PARSE;
        out[i] = (uint8_t)v;
    }

    return (*s == '\0') ? WOLFCERT_OK : WOLFCERT_ERR_PARSE;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;

    return -1;
}

/* 1 if the group at s is a dotted-quad tail. */
static int group_is_ipv4(const char* s)
{
    int i;

    for (i = 0; s[i] != '\0' && s[i] != ':'; i++) {
        if (s[i] == '.')
            return 1;
    }

    return 0;
}

static int parse_ipv6(const char* s, uint8_t out[16])
{
    uint8_t buf[16];
    int filled = 0;
    int gap = -1;     /* byte offset the "::" run expands at */
    int tail;
    int val;
    int n;
    int d;

    XMEMSET(buf, 0, sizeof(buf));

    if (s[0] == ':') {
        if (s[1] != ':')
            return WOLFCERT_ERR_PARSE;
        s += 2;
        gap = 0;
    }

    while (*s != '\0') {
        if (group_is_ipv4(s)) {
            if (filled > 12 || parse_ipv4(s, buf + filled) != WOLFCERT_OK)
                return WOLFCERT_ERR_PARSE;
            filled += 4;
            s += strlen(s);
            break;
        }

        val = 0;
        n = 0;
        while (n < 4 && (d = hex_digit(*s)) >= 0) {
            val = val * 16 + d;
            s++;
            n++;
        }

        if (n == 0 || filled > 14)
            return WOLFCERT_ERR_PARSE;
        buf[filled++] = (uint8_t)(val >> 8);
        buf[filled++] = (uint8_t)(val & 0xFF);

        if (*s == '\0')
            break;
        if (*s != ':')
            return WOLFCERT_ERR_PARSE;
        s++;

        if (*s == ':') {
            if (gap >= 0)
                return WOLFCERT_ERR_PARSE;
            gap = filled;
            s++;
        }
        else if (*s == '\0') {
            return WOLFCERT_ERR_PARSE;
        }
    }

    if (gap < 0) {
        if (filled != 16)
            return WOLFCERT_ERR_PARSE;
    }
    else {
        if (filled >= 16)
            return WOLFCERT_ERR_PARSE;

        /* Slide the groups after "::" down to the end, zeroing the middle.
         * Destinations run ahead of sources, so a descending walk is safe. */
        tail = filled - gap;
        for (d = 0; d < tail; d++)
            buf[15 - d] = buf[filled - 1 - d];
        for (d = gap; d < 16 - tail; d++)
            buf[d] = 0;
    }

    XMEMCPY(out, buf, 16);
    return WOLFCERT_OK;
}

WOLFCERT_TEST_VIS int wolfcert_parse_ip(const char* s, uint8_t out[16],
                                        size_t* out_len)
{
    if (s == NULL || out == NULL || out_len == NULL)
        return WOLFCERT_ERR_BAD_ARG;

    if (parse_ipv4(s, out) == WOLFCERT_OK) {
        *out_len = 4;
        return WOLFCERT_OK;
    }

    if (parse_ipv6(s, out) == WOLFCERT_OK) {
        *out_len = 16;
        return WOLFCERT_OK;
    }

    return WOLFCERT_ERR_PARSE;
}

void wolfcert_logv(WolfCertLogLevel lvl, const char* module,
                    const char* fmt, ...)
{
    if (g_log_cb == NULL || lvl > g_log_level)
        return;

    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_log_cb(lvl, module, buf, g_log_ctx);
}

int wolfcert_set_error(int wolfcert_rc, int wolfssl_rc,
                        const char* module, const char* fmt, ...)
{
    g_err.wolfcert_rc = wolfcert_rc;
    g_err.wolfssl_rc  = wolfssl_rc;

    if (module) {
        strncpy(g_err.module, module, sizeof(g_err.module) - 1);
        g_err.module[sizeof(g_err.module) - 1] = '\0';
    }
    else {
        g_err.module[0] = '\0';
    }

    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_err.message, sizeof(g_err.message), fmt, ap);
    va_end(ap);

    wolfcert_logv(WOLFCERT_LOG_WARN, module ? module : "wolfcert",
                   "%s (rc=%d wc=%d)", g_err.message, wolfcert_rc, wolfssl_rc);

    return wolfcert_rc;
}

int wolfcert_rng_new(WC_RNG* rng)
{
    int rc = wc_InitRng(rng);
    return rc == 0 ? WOLFCERT_OK : wolfcert_map_wc_err(rc);
}

int wolfcert_cfg_require_proto(const WolfCertServerCfg* srv,
                               WolfCertProtocol want, const char* module)
{
    if (srv->protocol == want)
        return WOLFCERT_OK;

    return WOLFCERT_ERR(WOLFCERT_ERR_BAD_ARG, module,
        "WolfCertServerCfg.protocol is %d, not %d: it selects the proto_opts "
        "arm, so a %s entry point cannot read a config built for another "
        "protocol", (int)srv->protocol, (int)want, module);
}

WOLFCERT_TEST_VIS int wolfcert_map_wc_err(int wc_rc)
{
    switch (wc_rc) {
        case MEMORY_E:
            return WOLFCERT_ERR_MEMORY;
        case BAD_FUNC_ARG:
            return WOLFCERT_ERR_BAD_ARG;
        case BUFFER_E:
            return WOLFCERT_ERR_MEMORY;
        case ASN_PARSE_E:
            return WOLFCERT_ERR_PARSE;
        case NOT_COMPILED_IN:
        case ALGO_ID_E:
        case NO_VALID_DEVID:
            return WOLFCERT_ERR_UNSUPPORTED;
        default:
            return WOLFCERT_ERR_CRYPTO;
    }
}

#ifdef WOLFCERT_HAVE_ECC
static const struct {
    int param;
    int curve_id;
    int key_size;
} ecc_curves[] = {
    { 256, ECC_SECP256R1, 32 },
    { 384, ECC_SECP384R1, 48 },
    { 521, ECC_SECP521R1, 66 },
};

int wolfcert_ecc_curve_from_param(int param, int* out_curve_id, int* out_key_size)
{
    size_t i;

    for (i = 0; i < sizeof(ecc_curves) / sizeof(ecc_curves[0]); i++) {
        if (ecc_curves[i].param == param &&
                wc_ecc_get_curve_idx(ecc_curves[i].curve_id) >= 0) {
            *out_curve_id = ecc_curves[i].curve_id;
            *out_key_size = ecc_curves[i].key_size;
            return WOLFCERT_OK;
        }
    }
    return WOLFCERT_ERR_UNSUPPORTED;
}

int wolfcert_ecc_param_from_curve(int curve_id, int* out_param)
{
    size_t i;

    for (i = 0; i < sizeof(ecc_curves) / sizeof(ecc_curves[0]); i++) {
        if (ecc_curves[i].curve_id == curve_id) {
            *out_param = ecc_curves[i].param;
            return WOLFCERT_OK;
        }
    }
    return WOLFCERT_ERR_UNSUPPORTED;
}
#endif /* WOLFCERT_HAVE_ECC */

WOLFCERT_TEST_VIS int wolfcert_base64_encode(const uint8_t* in, size_t in_len,
                                             WolfCertBuffer* out, void* heap)
{
    if (in == NULL || out == NULL)
        return WOLFCERT_ERR_BAD_ARG;

    word32 cap = (word32)(((in_len + 2) / 3) * 4 + 4);
    uint8_t* buf = (uint8_t*)WOLFCERT_XMALLOC(cap, heap);
    if (buf == NULL)
        return WOLFCERT_ERR_MEMORY;

    word32 len = cap;
    int rc = Base64_Encode_NoNl(in, (word32)in_len, buf, &len);
    if (rc != 0) {
        WOLFCERT_XFREE(buf, heap);
        return wolfcert_map_wc_err(rc);
    }

    out->data = buf;
    out->len = len;
    out->heap = heap;

    return WOLFCERT_OK;
}

WOLFCERT_TEST_VIS int wolfcert_base64_encode_mime(const uint8_t* in, size_t in_len,
                                                  WolfCertBuffer* out, void* heap)
{
    if (in == NULL || out == NULL)
        return WOLFCERT_ERR_BAD_ARG;

    word32 cap = (word32)(((in_len + 2) / 3) * 4 + (in_len / 48 + 2) + 4);
    uint8_t* buf = (uint8_t*)WOLFCERT_XMALLOC(cap, heap);
    if (buf == NULL)
        return WOLFCERT_ERR_MEMORY;

    word32 len = cap;
    int rc = Base64_Encode(in, (word32)in_len, buf, &len);
    if (rc != 0) {
        WOLFCERT_XFREE(buf, heap);
        return wolfcert_map_wc_err(rc);
    }

    out->data = buf;
    out->len = len;
    out->heap = heap;

    return WOLFCERT_OK;
}

WOLFCERT_TEST_VIS int wolfcert_base64_decode(const uint8_t* in, size_t in_len,
                                             WolfCertBuffer* out, void* heap)
{
    if (in == NULL || out == NULL)
        return WOLFCERT_ERR_BAD_ARG;

    word32 cap = (word32)in_len;
    if (cap < 4)
        cap = 4;
    uint8_t* buf = (uint8_t*)WOLFCERT_XMALLOC(cap, heap);
    if (buf == NULL)
        return WOLFCERT_ERR_MEMORY;

    word32 len = cap;
    int rc = Base64_Decode(in, (word32)in_len, buf, &len);
    if (rc != 0) {
        WOLFCERT_XFREE(buf, heap);
        return wolfcert_map_wc_err(rc);
    }
    if (len == 0) {
        WOLFCERT_XFREE(buf, heap);
        buf = NULL;
    }

    out->data = buf;
    out->len = len;
    out->heap = heap;

    return WOLFCERT_OK;
}

WOLFCERT_TEST_VIS void wolfcert_hex_encode(const uint8_t* in, size_t in_len,
                                           int upper, char* out)
{
    static const char HEX_LOWER[] = "0123456789abcdef";
    static const char HEX_UPPER[] = "0123456789ABCDEF";
    const char* hex = upper ? HEX_UPPER : HEX_LOWER;
    size_t i;

    if (in == NULL || out == NULL)
        return;

    for (i = 0; i < in_len; ++i) {
        out[i*2]   = hex[in[i] >> 4];
        out[i*2+1] = hex[in[i] & 0x0F];
    }
}

int wolfcert_der_next(const uint8_t* in, word32* idx, word32 end, byte tag,
                      int* len)
{
    *len = 0;
    if (*idx >= end || end - *idx < 2 || in[*idx] != tag ||
            in[*idx + 1] == 0x80)
        return -1;
    ++*idx;
    return GetLength(in, idx, len, end) < 0 ? -1 : 0;
}

size_t wolfcert_der_seq_len(const uint8_t* in, size_t in_len)
{
    word32 idx = 0;
    int len = 0;

    if (in == NULL || (size_t)(word32)in_len != in_len ||
            wolfcert_der_next(in, &idx, (word32)in_len, 0x30, &len) != 0)
        return 0;
    return (size_t)idx + (size_t)len;
}

int wolfcert_der_is_single(const uint8_t* in, size_t in_len)
{
    word32 idx = 0;
    int len = 0;

    return in != NULL && in_len > 0 && (size_t)(word32)in_len == in_len &&
           wolfcert_der_next(in, &idx, (word32)in_len, in[0], &len) == 0 &&
           (size_t)idx + (size_t)len == in_len;
}

static int der_is_filler(uint8_t b)
{
    return b == 0x00 || b == 0xFF || b == ' ' || b == '\t' || b == '\r' ||
           b == '\n';
}

WOLFCERT_TEST_VIS int wolfcert_der_chain_next(const uint8_t* buf, size_t len,
                                              size_t* off, const uint8_t** item,
                                              size_t* item_len)
{
    size_t n;

    if (buf == NULL || off == NULL || item == NULL || item_len == NULL ||
            (size_t)(word32)len != len || *off > len)
        return WOLFCERT_ERR_BAD_ARG;

    while (*off < len && der_is_filler(buf[*off]))
        ++*off;
    n = wolfcert_der_seq_len(buf + *off, len - *off);
    if (n == 0)
        return 0;

    *item = buf + *off;
    *item_len = n;
    *off += n;
    return 1;
}

/* Skips the element at in[*idx] if it carries tag; *body gets its contents. */
static int der_skip(const uint8_t* in, word32* idx, word32 len, uint8_t tag,
                    word32* body)
{
    word32 i = *idx;
    int part = 0;

    if (wolfcert_der_next(in, &i, len, tag, &part) != 0)
        return 0;
    if (body != NULL)
        *body = i;
    *idx = i + (word32)part;
    return 1;
}

/* A TBSCertificate has serial, signature algorithm, issuer, then Validity,
 * where a CSR has subject after its version and a CRL has a time. */
static int der_tbs_is_cert(const uint8_t* in, word32 len)
{
    word32 idx = 0;
    word32 alg = 0;

    if (len > 0 && in[0] == 0xA0 && !der_skip(in, &idx, len, 0xA0, NULL))
        return 0;
    return der_skip(in, &idx, len, 0x02, NULL) &&
           der_skip(in, &idx, len, 0x30, &alg) && alg < idx &&
           in[alg] == 0x06 && der_skip(in, &idx, len, 0x30, NULL) &&
           idx < len && in[idx] == 0x30;
}

WOLFCERT_TEST_VIS int wolfcert_der_is_cert(const uint8_t* item, size_t len)
{
    word32 idx = 0;
    word32 tbs = 0;
    int outer = 0;

    if (item == NULL || (size_t)(word32)len != len ||
            wolfcert_der_next(item, &idx, (word32)len, 0x30, &outer) != 0 ||
            (size_t)idx + (size_t)outer != len)
        return 0;
    return der_skip(item, &idx, (word32)len, 0x30, &tbs) &&
           der_tbs_is_cert(item + tbs, idx - tbs) &&
           der_skip(item, &idx, (word32)len, 0x30, NULL) &&
           der_skip(item, &idx, (word32)len, 0x03, NULL) && idx == len;
}

int wolfcert_cert_is_der(const uint8_t* buf, size_t len)
{
    return wolfcert_der_is_cert(buf, wolfcert_der_seq_len(buf, len));
}

int wolfcert_key_is_der(const uint8_t* buf, size_t len)
{
    word32 idx = 0;
    int part = 0;

    return buf != NULL && (size_t)(word32)len == len &&
           wolfcert_der_next(buf, &idx, (word32)len, 0x30, &part) == 0 &&
           wolfcert_der_next(buf, &idx, idx + (word32)part, 0x02, &part) == 0;
}

int wolfcert_enc_ok(WolfCertEncoding enc)
{
    return enc == WOLFCERT_ENCODING_PEM || enc == WOLFCERT_ENCODING_DER;
}

int wolfcert_pem_cert_to_der(const uint8_t* pem, size_t pem_len,
                              WolfCertBuffer* out_der, void* heap)
{
    if (pem == NULL || pem_len == 0 || out_der == NULL)
        return WOLFCERT_ERR_BAD_ARG;

    DerBuffer* der = NULL;
    int rc = wc_PemToDer(pem, (long)pem_len, CERT_TYPE, &der, heap, NULL, NULL);
    if (rc != 0 || der == NULL) {
        if (der != NULL)
            wc_FreeDer(&der);
        return rc == MEMORY_E ? WOLFCERT_ERR_MEMORY : WOLFCERT_ERR_PARSE;
    }

    uint8_t* buf = (uint8_t*)WOLFCERT_XMALLOC(der->length, heap);
    if (buf == NULL) {
        wc_FreeDer(&der);
        return WOLFCERT_ERR_MEMORY;
    }

    memcpy(buf, der->buffer, der->length);
    out_der->data = buf;
    out_der->len = der->length;
    out_der->heap = heap;

    wc_FreeDer(&der);
    return WOLFCERT_OK;
}

int wolfcert_first_cert_der(const uint8_t* cert, size_t cert_len,
                            WolfCertBuffer* hold, const uint8_t** der,
                            size_t* der_len, void* heap)
{
    int rc;

    *der = NULL;
    *der_len = 0;
    if (wolfcert_cert_is_der(cert, cert_len)) {
        *der = cert;
        *der_len = wolfcert_der_seq_len(cert, cert_len);
        return WOLFCERT_OK;
    }

    rc = wolfcert_pem_cert_to_der(cert, cert_len, hold, heap);
    if (rc == WOLFCERT_OK) {
        *der = hold->data;
        *der_len = hold->len;
    }
    return rc;
}

WOLFCERT_TEST_VIS int wolfcert_find_san(const DecodedCert* dc,
                                        const byte** san, word32* san_len)
{
    static const byte san_oid[] = { ASN_OBJECT_ID, 0x03, 0x55, 0x1D, 0x11 };
    const byte* ext = dc->extensions;
    int ext_sz = dc->extensionsSz;
    word32 idx = 0;
    word32 end = 0;
    word32 ext_end = 0;
    int len = 0;
    int rc = WOLFCERT_OK;
    byte tag = 0;

    *san = NULL;
    *san_len = 0;
    if (ext == NULL || ext_sz <= 0)
        return WOLFCERT_OK;

    if ((!dc->isCSR &&
             (GetASNTag(ext, &idx, &tag, (word32)ext_sz) < 0 ||
              tag != (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 3) ||
              GetLength(ext, &idx, &len, (word32)ext_sz) < 0)) ||
            GetASNTag(ext, &idx, &tag, (word32)ext_sz) < 0 ||
            tag != (ASN_SEQUENCE | ASN_CONSTRUCTED) ||
            GetLength(ext, &idx, &len, (word32)ext_sz) < 0)
        rc = WOLFCERT_ERR_PARSE;
    else
        end = idx + (word32)len;

    /* Extension ::= SEQUENCE { OID, critical BOOLEAN OPTIONAL, OCTET STRING } */
    while (rc == WOLFCERT_OK && *san == NULL && idx < end) {
        if (GetASNTag(ext, &idx, &tag, end) < 0 ||
                tag != (ASN_SEQUENCE | ASN_CONSTRUCTED) ||
                GetLength(ext, &idx, &len, end) < 0) {
            rc = WOLFCERT_ERR_PARSE;
        }
        else {
            ext_end = idx + (word32)len;
            if (ext_end - idx < sizeof(san_oid) ||
                    memcmp(ext + idx, san_oid, sizeof(san_oid)) != 0) {
                idx = ext_end;
            }
            else {
                idx += (word32)sizeof(san_oid);
                if (idx < ext_end && ext[idx] == ASN_BOOLEAN) {
                    if (GetASNTag(ext, &idx, &tag, ext_end) < 0 ||
                            GetLength(ext, &idx, &len, ext_end) < 0)
                        rc = WOLFCERT_ERR_PARSE;
                    else
                        idx += (word32)len;
                }
                if (rc == WOLFCERT_OK &&
                        (GetASNTag(ext, &idx, &tag, ext_end) < 0 ||
                         tag != ASN_OCTET_STRING ||
                         GetLength(ext, &idx, &len, ext_end) < 0))
                    rc = WOLFCERT_ERR_PARSE;
                if (rc == WOLFCERT_OK) {
                    *san = ext + idx;
                    *san_len = (word32)len;
                }
            }
        }
    }

    return rc;
}
