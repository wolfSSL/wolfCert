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

#ifndef WOLFCERT_TYPES_H
#define WOLFCERT_TYPES_H

/* Feature set from the generated <wolfcert/options.h>, or from the
 * integrator's user_settings.h when WOLFCERT_USER_SETTINGS is defined. */
#ifdef WOLFCERT_USER_SETTINGS
    #include "user_settings.h"
#else
    #include <wolfcert/options.h>
#endif
#include <wolfcert/check_config.h>

#include <stddef.h>
#include <stdint.h>
#include <wolfssl/wolfcrypt/types.h>
/* wolfSSL's random.h uses pid_t under HAVE_GETPID without declaring it. */
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    #include <sys/types.h>
#endif
#ifndef NO_RSA
    #include <wolfssl/wolfcrypt/rsa.h>
#endif

#include <wolfcert/api.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct WolfCertKey WolfCertKey;

typedef enum {
    WOLFCERT_PROTO_EST  = 1,
    WOLFCERT_PROTO_SCEP = 2
} WolfCertProtocol;

/* Encoding of certificate/key buffers. DER for several certificates is
 * their DER concatenated in the PEM order. A call that takes one returns
 * WOLFCERT_ERR_BAD_ARG for any other value before anything is sent. */
typedef enum {
    WOLFCERT_ENCODING_PEM = 0,
    WOLFCERT_ENCODING_DER = 1
} WolfCertEncoding;

/* Pluggable transport, carrying TLS records and plain HTTP alike.
 * Contract: docs/ARCHITECTURE.md 4.6. */
typedef struct WolfCertTransport {
    /* Return WOLFCERT_OK with the handle stored in *conn, else a negative
     * WOLFCERT_ERR_*. *conn is opaque and never NULL-tested, so 0 is valid. */
    int  (*connect)(void* ctx, const char* host, int port,
                    int timeout_ms, void** conn);
    /* Bytes moved, or a negative WOLFCERT_ERR_*; never 0 (orderly close is
     * CONN_CLOSED). */
    int  (*read)(void* ctx, void* conn, uint8_t* buf, size_t len,
                 int timeout_ms);
    int  (*write)(void* ctx, void* conn, const uint8_t* buf, size_t len,
                  int timeout_ms);
    /* Runs exactly once per successful connect, error paths included. */
    int  (*disconnect)(void* ctx, void* conn);
    void* ctx;   /* transport-wide, e.g. the stack instance */
} WolfCertTransport;

typedef enum {
    WOLFCERT_KEY_RSA     = 1,
    WOLFCERT_KEY_ECC     = 2,
    WOLFCERT_KEY_ED25519 = 3,
    WOLFCERT_KEY_ED448   = 4,
    WOLFCERT_KEY_MLDSA44 = 5,
    WOLFCERT_KEY_MLDSA65 = 6,
    WOLFCERT_KEY_MLDSA87 = 7
} WolfCertKeyType;

/* Defaults to wolfSSL's default ECC_MAX_ID_LEN / RSA_MAX_ID_LEN. */
#ifndef WOLFCERT_KEY_ID_MAX_LEN
#define WOLFCERT_KEY_ID_MAX_LEN 32
#endif

/* ECC param wolfCert uses when it picks the curve itself: the smallest of
 * P-256, P-384 and P-521 in the wolfSSL build, 0 with none. user_settings.h
 * may override it. */
#ifndef WOLFCERT_DEFAULT_ECC_PARAM
    #if !defined(HAVE_ECC) || defined(NO_ECC_SECP)
        #define WOLFCERT_DEFAULT_ECC_PARAM 0
    #elif (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 256
        #define WOLFCERT_DEFAULT_ECC_PARAM 256
    #elif (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 384
        #define WOLFCERT_DEFAULT_ECC_PARAM 384
    #elif (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 521
        #define WOLFCERT_DEFAULT_ECC_PARAM 521
    #else
        #define WOLFCERT_DEFAULT_ECC_PARAM 0
    #endif
#endif

/* RSA param wolfCert uses when it picks the size itself: the smallest of 2048,
 * 3072 and 4096 within wolfSSL's RSA_MIN_SIZE and RSA_MAX_SIZE, 0 with none.
 * user_settings.h may override it. */
#ifndef WOLFCERT_DEFAULT_RSA_PARAM
    #if defined(NO_RSA)
        #define WOLFCERT_DEFAULT_RSA_PARAM 0
    #elif RSA_MIN_SIZE <= 2048 && RSA_MAX_SIZE >= 2048
        #define WOLFCERT_DEFAULT_RSA_PARAM 2048
    #elif RSA_MIN_SIZE <= 3072 && RSA_MAX_SIZE >= 3072
        #define WOLFCERT_DEFAULT_RSA_PARAM 3072
    #elif RSA_MIN_SIZE <= 4096 && RSA_MAX_SIZE >= 4096
        #define WOLFCERT_DEFAULT_RSA_PARAM 4096
    #else
        #define WOLFCERT_DEFAULT_RSA_PARAM 0
    #endif
#endif

typedef struct {
    WolfCertKeyType type;
    /* RSA 2048/3072/4096 within wolfSSL's RSA_MIN_SIZE and RSA_MAX_SIZE, or
     * ECC 256/384/521 bits where the wolfSSL build has that curve. */
    int             param;
    int             dev_id;      /* devId as given; INVALID_DEVID = software */
    void*           heap;        /* optional heap hint; NULL = default */
    /* Backend key id, opaque to wolfCert; needs a devId. Up to
     * WOLFCERT_KEY_ID_MAX_LEN bytes. */
    const uint8_t*  key_id;
    size_t          key_id_len;
} WolfCertKeyCfg;

/* Start value of the default devId; user_settings.h may override it. */
#ifndef WOLFCERT_DEFAULT_DEVID
    #if defined(WC_USE_DEVID) && defined(WOLF_CRYPTO_CB)
        #define WOLFCERT_DEFAULT_DEVID WC_USE_DEVID
    #else
        #define WOLFCERT_DEFAULT_DEVID INVALID_DEVID
    #endif
#endif
#if !defined(WOLF_CRYPTO_CB) && WOLFCERT_DEFAULT_DEVID != INVALID_DEVID
    #error "WOLFCERT_DEFAULT_DEVID needs wolfSSL built with WOLF_CRYPTO_CB"
#endif

/* Registered devId for the TLS contexts and SCEP PKCS#7 objects wolfCert
 * creates; keys, their keygen and CSRs use their own. BAD_ARG for an
 * unregistered devId, UNSUPPORTED without WOLF_CRYPTO_CB. Set it before
 * threads use wolfCert. */
WOLFCERT_API int  wolfcert_set_default_dev_id(int dev_id);
WOLFCERT_API int  wolfcert_default_dev_id(void);

/* Called by wolfcert_csr_build() once the standard fields are set, with the
 * wolfSSL Cert* to add what wolfCert does not expose; any error aborts.
 * A renewal then overwrites Cert's subject and altNames from current_cert. */
typedef int (*WolfCertCsrCustomizeCb)(void* wolfssl_cert, void* ctx);

typedef struct {
    /* All pointers are caller-owned. NULL lists => none; a NULL list with a
     * non-zero length, or a NULL or empty entry, is WOLFCERT_ERR_BAD_ARG. */
    const char*        subject_dn;         /* e.g. "CN=device-123,O=Acme".
                                            * Values cannot hold ',';
                                            * customize can set one. A
                                            * CTC_NAME_SIZE-byte or longer
                                            * value, a C or serialNumber
                                            * that is not a PrintableString,
                                            * a non-ASCII emailAddress, or an
                                            * attribute given twice (an alias
                                            * such as commonName counts as
                                            * CN) is WOLFCERT_ERR_BAD_ARG. */
    const char* const* san_dns;            /* array of length san_dns_len */
    size_t             san_dns_len;
    const char* const* san_ip;             /* textual IPv4/IPv6 */
    size_t             san_ip_len;
    const char* const* san_uri;
    size_t             san_uri_len;
    const char* const* san_email;          /* rfc822Name (e.g. "dev@example.com") */
    size_t             san_email_len;
    const char*        key_usage;          /* comma-separated */
    const char*        extended_key_usage; /* comma-separated EKU names or OIDs */

    /* Optional PKCS#9 challengePassword CSR attribute, used by SCEP (RFC 8894
     * section 2.4); NULL emits none. At most CTC_NAME_SIZE - 1 chars. */
    const char*        challenge_password;

    /* Optional signature hash size in bits (256 / 384 / 512); 0 uses the key
     * type's default. A hash the wolfSSL build lacks is
     * WOLFCERT_ERR_UNSUPPORTED. Ed25519, Ed448 and ML-DSA ignore it. */
    int                preferred_hash;

    /* Optional: invoked after standard fields are set, before signing. */
    WolfCertCsrCustomizeCb customize;
    void*                  customize_ctx;
} WolfCertCertMeta;

/* SCEP transactionID derivation (WolfCertScepServerOpts.txid_mode). */
typedef enum {
    WOLFCERT_SCEP_TXID_RANDOM      = 0, /* random 16-byte value, hex-encoded (default) */
    WOLFCERT_SCEP_TXID_PUBKEY_HASH = 1  /* SHA-256 of the signer public key */
} WolfCertScepTxidMode;

/* SCEP request content cipher (WolfCertScepServerOpts.content_cipher). */
typedef enum {
    WOLFCERT_SCEP_CIPHER_AUTO   = 0, /* AES-128-CBC when the CA advertises AES, else 3DES */
    WOLFCERT_SCEP_CIPHER_AES128 = 1,
    WOLFCERT_SCEP_CIPHER_AES256 = 2,
    WOLFCERT_SCEP_CIPHER_DES3   = 3
} WolfCertScepContentCipher;

/* SCEP pkiMessage signature digest (WolfCertScepServerOpts.signing_hash). */
typedef enum {
    WOLFCERT_SCEP_HASH_AUTO   = 0,
    WOLFCERT_SCEP_HASH_SHA256 = 1,
    WOLFCERT_SCEP_HASH_SHA384 = 2,
    WOLFCERT_SCEP_HASH_SHA512 = 3
} WolfCertScepSigningHash;

/* messageType of a SCEP renewal (WolfCertScepServerOpts.renewal_msg_type).
 * Both are signed by the certificate being replaced; PKCS_REQ suits CAs that
 * predate RenewalReq. */
typedef enum {
    WOLFCERT_SCEP_RENEWAL_MSG_RENEWAL_REQ = 0, /* messageType 17 (default) */
    WOLFCERT_SCEP_RENEWAL_MSG_PKCS_REQ    = 1  /* messageType 19 */
} WolfCertScepRenewalMsgType;

/* EST-only knobs, reached through WolfCertServerCfg.proto_opts.est. */
typedef struct {
    /* Optional HTTP Basic credentials (RFC 7030 section 3.2.3), sent on every
     * request, session requests included. */
    const char* username;
    const char* password;

    /* TLS 1.3 post-handshake auth opt-in (RFC 8446 section 4.6.2) for every
     * EST call; WOLFCERT_ERR_UNSUPPORTED if wolfSSL lacks it. */
    int allow_post_handshake_auth;

    /* When set, wolfcert_client_enroll fetches /csrattrs and applies its
     * hints to copies of key_cfg and meta, filling only zero-valued fields.
     * An empty /csrattrs reply changes nothing. */
    int auto_csrattrs;
} WolfCertEstServerOpts;

/* SCEP-only knobs, reached through WolfCertServerCfg.proto_opts.scep. Zero
 * keeps the default for every field. */
typedef struct {
    /* CA identifier sent as the message query parameter on GetCACaps,
     * GetCACert and GetNextCACert; NULL omits it. */
    const char*               ca_id;

    /* How the enrollment pkiMessage transactionID is derived. RANDOM (default)
     * uses fresh RNG bytes; PUBKEY_HASH derives it from the signer public key
     * (RFC 8894 section 3.2.1) so retries of the same key reuse one ID. */
    WolfCertScepTxidMode      txid_mode;

    /* Content-encryption cipher for the request EnvelopedData. AUTO (default)
     * keeps the RFC 8894 caps-driven choice (AES-128-CBC, else 3DES); an
     * explicit value forces that cipher for a peer that requires it. */
    WolfCertScepContentCipher content_cipher;

    /* Read only by the renewal entry points. WolfCertScepCaps.renewal says
     * whether the CA advertises RenewalReq. */
    WolfCertScepRenewalMsgType renewal_msg_type;

    /* Digest for the pkiMessage signature. AUTO (default) picks the strongest
     * the CA advertises in GetCACaps and wolfSSL provides; an explicit value
     * forces it, or returns WOLFCERT_ERR_UNSUPPORTED if wolfSSL lacks it. */
    WolfCertScepSigningHash   signing_hash;
} WolfCertScepServerOpts;

typedef struct {
    WolfCertProtocol protocol;
    const char*      server_url;     /* e.g. https://ca.example/.well-known/est */
    /* Optional bootstrap trust for TLS: one or more certificates, PEM or
     * concatenated DER with only 0x00, 0xFF or whitespace between them. It
     * is DER when a certificate starts at the first byte, else PEM. A
     * DER certificate wolfSSL refuses is skipped, as in PEM. DER loading
     * stops at the first item that is not a certificate and ignores the
     * rest. WOLFCERT_ERR_TLS if no certificate loads. */
    const uint8_t*   trust_anchors;
    size_t           trust_anchors_len;
    int              verify_server;  /* must be 1 for EST and https:// SCEP */
    /* Bounds each connect, read and write wait of a blocking call. Every
     * call that connects requires > 0, else WOLFCERT_ERR_BAD_ARG. */
    int              timeout_ms;

    /* Optional mutual-TLS client identity (both set), PEM or DER. For EST, a
     * session's identity is the cert its /simplereenroll renews. client_cert
     * is the leaf, then up to wolfSSL's MAX_CHAIN_DEPTH intermediates, laid
     * out as trust_anchors except that filler between DER certificates fails
     * with WOLFCERT_ERR_TLS. An ML-DSA identity needs TLS 1.3: without it in
     * wolfSSL, https:// calls return WOLFCERT_ERR_UNSUPPORTED before
     * connecting. client_key is detected as in wolfcert_key_from_pem(). */
    const uint8_t*   client_cert;
    size_t           client_cert_len;
    const uint8_t*   client_key;
    size_t           client_key_len;

    /* Hard cap on a response body; 0 -> 64 KiB. */
    size_t           max_response_bytes;

    /* Options for the selected protocol; all zero keeps the defaults. Every
     * wolfcert_est_* and wolfcert_scep_* call returns WOLFCERT_ERR_BAD_ARG
     * when protocol does not match. */
    union {
        WolfCertEstServerOpts  est;
        WolfCertScepServerOpts scep;
    } proto_opts;

    /* Heap hint for internal allocations; NULL = default. */
    void*            heap;

    WolfCertTransport transport;

    /* Instead of client_key: the TLS client key as a key handle, borrowed
     * while an https:// connection opens; a key_id key signs in its device. */
    const WolfCertKey* client_key_obj;
} WolfCertServerCfg;

/* Caller-owned byte buffer filled by the library. wolfcert_buffer_free()
 * releases data but not the struct itself. */
typedef struct {
    uint8_t* data;
    size_t   len;
    void*    heap;    /* heap used for `data`; NULL = default */
} WolfCertBuffer;

WOLFCERT_API void wolfcert_buffer_free(WolfCertBuffer* buf);
/* wolfcert_buffer_free() after wiping data, for a buffer holding a key. */
WOLFCERT_API void wolfcert_buffer_free_secure(WolfCertBuffer* buf);

#ifdef __cplusplus
}
#endif

#endif /* WOLFCERT_TYPES_H */
