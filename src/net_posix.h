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

#ifndef WOLFCERT_NET_POSIX_H
#define WOLFCERT_NET_POSIX_H

#include <wolfcert/types.h>

#ifdef __cplusplus
extern "C" {
#endif

WOLFCERT_TEST_VIS extern const WolfCertTransport wolfcert_posix_transport;
/* Descriptor of a wolfcert_posix_transport connection, else -1. */
int  wolfcert_transport_fd(const WolfCertTransport* t, void* conn);

/* Blocking connect: a connected fd, or -1 with errno set. timeout_ms bounds
 * the connect but not getaddrinfo(); 0 or less leaves the stack's limit. */
WOLFCERT_TEST_VIS int wolfcert_posix_connect(const char* host, int port,
                                             int timeout_ms, void* ctx);

/* Best-effort SO_NOSIGPIPE; a no-op where unsupported or fd is not a socket. */
WOLFCERT_TEST_VIS void wolfcert_sock_nosigpipe(int fd);

WOLFCERT_TEST_VIS int64_t wolfcert_mono_ms(void);

#ifdef __cplusplus
}
#endif

#endif /* WOLFCERT_NET_POSIX_H */
