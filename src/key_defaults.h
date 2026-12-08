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

/* Key sizes and curves wolfCert picks itself. The configure and CMake probes
 * include it too, so it needs only wolfSSL headers. */

#ifndef WOLFCERT_KEY_DEFAULTS_H
#define WOLFCERT_KEY_DEFAULTS_H

#include <wolfssl/wolfcrypt/settings.h>
/* wolfSSL's random.h uses pid_t under HAVE_GETPID without declaring it. */
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    #include <sys/types.h>
#endif
#ifndef NO_RSA
    #include <wolfssl/wolfcrypt/rsa.h>
#endif

/* Smallest of P-256, P-384 and P-521 in the wolfSSL build, 0 with none. */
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

/* Smallest of 2048, 3072 and 4096 in RSA_MIN_SIZE..RSA_MAX_SIZE, else 0. */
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

#if defined(WOLFCERT_HAVE_RSA) && !defined(NO_RSA) && \
    WOLFCERT_DEFAULT_RSA_PARAM == 0
    #error "wolfSSL's RSA_MIN_SIZE..RSA_MAX_SIZE holds none of 2048, 3072 and 4096; drop WOLFCERT_HAVE_RSA (CONFIG_WOLFCERT_RSA on Zephyr) or rebuild wolfSSL with one in range."
#endif
#if defined(WOLFCERT_HAVE_ECC) && defined(HAVE_ECC) && \
    WOLFCERT_DEFAULT_ECC_PARAM == 0
    #error "wolfSSL has none of P-256, P-384 and P-521; drop WOLFCERT_HAVE_ECC (CONFIG_WOLFCERT_ECC on Zephyr) or rebuild wolfSSL with one of them."
#endif

#endif /* WOLFCERT_KEY_DEFAULTS_H */
