# wolfCert Release 1.0.0 (Dec 23, 2026)

NOTE:
* 1.0.0 is the first stable release. The public API is stable for the 1.x series: application code that uses the 1.0.0 API builds unchanged against any 1.x release. The API is the C API in the installed headers, including the `WOLFCERT_HAVE_*` macros in `wolfcert/options.h`, the `wolfcert` pkg-config module and the `wolfCert::wolfcert` CMake target. Build options, the macros a `user_settings.h` must define, the `wolfcert-client` and `wolfcert-server` flags and the wolfSSL requirements can change in a minor release, and its release notes list each change. A minor release may add functions, enum values, error codes and fields at the end of a public struct, so an application zero-initializes the structs it fills; a patch release only fixes. A release that grows a struct bumps the soname, now `libwolfcert.so.1`, and applications linked to the shared library rebuild.
* 1.0.0 breaks the 0.1.0 API in several places. "API Changes", "Behavioral Changes" and "Build System and Portability" below list every change an application has to make.
* wolfSSL 5.9.4 or newer is required.

PR stands for Pull Request, and PR <NUMBER> references a GitHub pull request number where the code change was added.

## New Features

* Added keep-alive and non-blocking SCEP sessions covering GetCACaps, GetCACert, GetNextCACert, PKCSReq, RenewalReq, GetCertInitial and GetCert. (PR 12, PR 62)
* Added SCEP GetCert, `wolfcert_scep_verify_ca_fingerprint` and `wolfcert_scep_select_ra_cert`. (PR 7, PR 30, PR 56)
* Added SCEP options for wolfSCEP deployments: CA identifier, public-key-hash transactionID, content cipher, signing hash and renewal message, with `docs/MIGRATING-FROM-WOLFSCEP.md`. (PR 14, PR 56)
* Added EST session reenroll and `/csrattrs`, and Retry-After in the session enroll results. (PR 42, PR 62)
* Added reenroll CSRs that copy the subject and SAN of the certificate being renewed, with `wolfcert_csr_build_ex`. (PR 44)
* Added TLS 1.3 post-handshake authentication without `OPENSSL_EXTRA`. (PR 38)
* Added keys generated and used in a CryptoCb backend (TPM, HSM, secure element) by key id, for CSRs, TLS client authentication and renewal: `WolfCertKeyCfg.key_id`, `wolfcert_key_from_id`, `wolfcert_key_id`, `WolfCertServerCfg.client_key_obj`, and `examples/enroll_tpm.c` for wolfTPM. (PR 64)
* Added `WOLFCERT_DEFAULT_DEVID`, `wolfcert_set_default_dev_id` and `wolfcert_default_dev_id`, which put the TLS context and PKCS#7 on a default CryptoCb device. (PR 64)
* Added `WolfCertTransport` for lwIP, NetX, FreeRTOS+TCP, wolfIP and other network stacks without BSD sockets. (PR 15)
* Added a Zephyr module with Kconfig, the EST client sample on `qemu_x86` and FRDM-MCXN947, and Zephyr 4.5 support. (PR 29, PR 41, PR 63)
* Added CycloneDX and SPDX SBOM generation from CMake, autoconf and Zephyr. (PR 57, PR 60, PR 61, PR 77)
* Added a split RA, GetCert, anonymous EST enrollment, renewal of issued certificates across restarts (`--ca-dir`) and per-request deadlines to the test server. (PR 30, PR 36, PR 45, PR 56, PR 64)
* Added SCEP GetCACert pinning to `wolfcert-client`. (PR 17)
* Added `wolfcert_buffer_free_secure`, which wipes a buffer holding a key before freeing it. (PR 65)
* Added conversion of indefinite-length PKCS#7 replies, as MTG CLM sends, to DER before verifying, when wolfSSL has `ASN_BER_TO_DER` (`--enable-indef`). (PR 87)
* Added `WOLFCERT_ERR_CONN_CLOSED`, `WOLFCERT_ERR_TLS_PEER_REJECTED` (a TLS 1.3 server refused the client certificate with a certificate alert), `WOLFCERT_ERR_TLS_UNTRUSTED` (the server certificate failed verification, or a trust anchor is not valid at the device time) and `WOLFCERT_ERR_TIMEOUT`. (PR 15, PR 75, PR 78)
* Added `WOLFCERT_VERSION_HEX` and `wolfcert_version_hex` for a numeric version check at build and run time. (PR 88)

## API Changes

* `WolfCertServerCfg`: `username`, `password`, `allow_post_handshake_auth` and `auto_csrattrs` moved into `proto_opts.est`, and SCEP options live in `proto_opts.scep`. `protocol` selects the arm and must be set on every config: each `wolfcert_est_*` and `wolfcert_scep_*` call returns `WOLFCERT_ERR_BAD_ARG` on a mismatch. HTTP Basic is EST-only: SCEP no longer sends `password`, so put a SCEP challenge in `WolfCertCertMeta.challenge_password`. (PR 14)
* `connect_cb` and `connect_ctx` are replaced by `transport`, a `WolfCertTransport` that owns connect, read, write and disconnect, TLS records included, in `WolfCertServerCfg`. `WolfCertConnectFn` is removed. Leave `transport` zeroed for the built-in POSIX transport. (PR 15)
* `WolfCertKeyCfg.key_label` is replaced by `key_id` and `key_id_len`, the wolfCrypt key id in the backend named by `dev_id`, and `heap` moves ahead of them. A 0.1.0 positional initializer may still compile but fills the wrong fields; use designated initializers. (PR 64)
* `WOLFCERT_DEVID_SOFTWARE` (-1) is removed. Use `INVALID_DEVID` (-2) for a software key; a literal -1 now names CryptoCb device -1. (PR 64)
* Every EST and SCEP enroll and CA fetch, and `wolfcert_client_enroll` / `_reenroll`, take a `WolfCertEncoding` right after the server config or session, as `wolfcert_client_get_ca` already did. Pass `WOLFCERT_ENCODING_PEM` for the 0.1.0 output, or `WOLFCERT_ENCODING_DER` for a SCEP CA bundle passed on as `ca_bundle`. (PR 62, PR 79)
* The `_ex` forms took the plain names: `wolfcert_est_simple_enroll`, `wolfcert_est_simple_reenroll`, `wolfcert_scep_pkcs_req` and `wolfcert_scep_renewal_req`, and the session calls `wolfcert_est_session_simple_enroll` and `_nb`, now fill a `WolfCertEstResult` or `WolfCertScepResult`. They return `WOLFCERT_OK` for PENDING, and for a SCEP CertRep with FAILURE, and put the outcome in `status`, so check `status` as well as the return code. Free a result with `wolfcert_est_result_free` or `wolfcert_scep_result_free`, which also release the fields it owns, such as the SCEP `transaction_id`. `wolfcert_est_simple_enroll_ex`, `wolfcert_est_simple_reenroll_ex`, `wolfcert_scep_pkcs_req_ex` and `wolfcert_scep_renewal_req_ex` are removed. (PR 42, PR 62)
* The result field `cert_pem` is renamed `cert`, and the client out parameter `out_cert_pem` is `out_cert`. (PR 79)
* `wolfcert_scep_pkcs_req`, `wolfcert_scep_renewal_req` and `wolfcert_scep_get_cert_initial` gain a `ca_bundle` argument, the GetCACert bundle as DER. Every certificate in it is trusted to sign the replies, so pass only certificates checked out of band: the CA certificate that matched `wolfcert_scep_verify_ca_fingerprint`, plus any RA certificate checked the same way. `wolfcert_scep_renewal_req` drops `new_key`: `current_key` signs and the CSR carries the new public key. `wolfcert_scep_get_next_ca_cert` gains the current CA certificates, as concatenated DER, to verify the reply. (PR 1, PR 7, PR 83)
* `wolfcert_est_session_open_async` is removed. A session from `wolfcert_est_session_open` or `wolfcert_scep_session_open` takes blocking and `_nb` calls; an `_nb` resume must match the request in flight. Session open blocks for DNS and the TCP connect. (PR 59, PR 62)
* `wolfcert/store.h` and every `wolfcert_store_*` call are removed. Applications persist the buffers the key and enroll calls return. (PR 65)
* `wolfcert_http_request` is removed. Use the EST or SCEP calls. (PR 59, PR 62, PR 71)
* `wolfcert/http.h` is no longer installed or included by `wolfcert/wolfcert.h`, and the `wolfcert_http_session_*` calls and `wolfcert_http_response_free` are no longer exported. Use the EST or SCEP calls. `wolfcert_posix_connect` is no longer public either, so a custom transport opens its own connection. (PR 88)
* The test server is no longer part of `libwolfcert`: `wolfcert/server.h` is not installed, the `wolfcert_server_*` calls are not exported, and `wolfcert/options.h` no longer defines `WOLFCERT_HAVE_SERVER`. Run `wolfcert-server` as a separate process instead. (PR 88)
* `WolfCertCertMeta.csr_attributes_der` and `csr_attributes_der_len`, which were never put in the CSR, are removed. (PR 50)

## Behavioral Changes

* `timeout_ms` must be above 0 on every call that connects; 0 returns `WOLFCERT_ERR_BAD_ARG`. It bounds each connect, read and write wait, and an expired wait returns `WOLFCERT_ERR_TIMEOUT`. (PR 78)
* Every EST call, and SCEP over `https://`, requires `verify_server`; 0 returns `WOLFCERT_ERR_TLS`. 0.1.0 skipped server verification when it was 0. (PR 3, PR 14)
* EST one-shot calls honour `proto_opts.est.allow_post_handshake_auth`; with it set, they return `WOLFCERT_ERR_UNSUPPORTED` when wolfSSL lacks post-handshake authentication. (PR 38)
* A `dev_id` with no registered CryptoCb device, including a zeroed one, returns `WOLFCERT_ERR_BAD_ARG` when wolfSSL lacks `WOLF_CRYPTO_CB_FIND`, or `WOLFCERT_ERR_UNSUPPORTED` without `WOLF_CRYPTO_CB`, instead of falling back to software. `wolfcert_key_dev_id(NULL)` returns `INVALID_DEVID` instead of 0. (PR 64)
* SCEP refuses key-id keys with `WOLFCERT_ERR_UNSUPPORTED`, since wolfSSL's PKCS#7 takes the private key as DER. (PR 64)
* An RSA size or ECC curve the wolfSSL build lacks returns `WOLFCERT_ERR_UNSUPPORTED` instead of `WOLFCERT_ERR_BAD_ARG` or a crypto error. Where wolfCert picks the size or curve itself, it takes `wolfcert_default_key_param()` instead of always RSA-2048 or P-256. (PR 85)
* The issued certificate comes first in every enroll result. A reply with no certificate for the CSR's key fails with `WOLFCERT_ERR_PROTOCOL`. (PR 72)
* On any failure, `WOLFCERT_ERR_PENDING` included, `wolfcert_client_enroll` and `wolfcert_client_reenroll` hand a key generated under a `key_id` back in `out_key`, so the caller can delete it from the backend. Other keys and the CSR are freed, as in 0.1.0. (PR 64)
* `wolfcert_client_reenroll` returns `WOLFCERT_ERR_BAD_ARG` when `meta` sets a subject or SAN: the renewal keeps those of the current certificate. (PR 44, PR 45)
* EST reenroll authenticates TLS with the certificate being renewed, also when `client_cert` is set. (PR 37)
* `wolfcert_est_session_open` no longer runs the TLS handshake: the first request does, so a server that fails verification fails that request. (PR 59)
* `wolfcert_est_get_csr_attrs` returns `WOLFCERT_OK` with an empty buffer on HTTP 404, 405 and 501 with a body, as on 204, instead of `WOLFCERT_ERR_HTTP`. Any other error status fails, also with an empty body, which 0.1.0 accepted, so `auto_csrattrs` enrollment can now stop there. (PR 3, PR 62)
* `wolfcert_scep_get_next_ca_cert` fails unless one of the current CA certificates with basicConstraints cA signed the reply, with `WOLFCERT_ERR_AUTH` when another signer did. 0.1.0 accepted an unsigned reply. (PR 83)
* Every EST call returns `WOLFCERT_ERR_AUTH` on HTTP 401 and 403. After a 401, an EST session closes its TLS connection and later calls return `WOLFCERT_ERR_CONN_CLOSED`. (PR 42, PR 84)
* Every call that fills a `WolfCertEstResult` or `WolfCertScepResult` initializes it first, so freeing it after any outcome is safe, except a session's in-flight result after `WOLFCERT_ERR_WANT_READ` or `_WANT_WRITE`, which the resume takes back. (PR 30, PR 62)
* A TLS 1.3 server's refusal of the client certificate with a certificate alert returns `WOLFCERT_ERR_TLS_PEER_REJECTED`, and a server certificate that fails verification returns `WOLFCERT_ERR_TLS_UNTRUSTED`. A TLS 1.2 refusal, or one the connection closes on before wolfSSL reads it, returns `WOLFCERT_ERR_TLS` or `WOLFCERT_ERR_IO`. (PR 75)
* An `https://` call with an ML-DSA client certificate returns `WOLFCERT_ERR_UNSUPPORTED` when wolfSSL lacks TLS 1.3. (PR 76)
* With `verify_server`, a host name wolfSSL refuses to check, such as a single-label `https://est-server/`, fails session open with `WOLFCERT_ERR_TLS`; 0.1.0 ignored the failed check. wolfSSL's `WOLFSSL_ALLOW_SINGLE_LABEL_HOSTNAME` allows a single label. (PR 68)
* SCEP requests are encrypted with AES-128-CBC when GetCACaps lists AES or SCEPStandard, else 3DES; 0.1.0 always used AES-256-CBC. Without 3DES in wolfSSL, a CA that lists neither gets `WOLFCERT_ERR_UNSUPPORTED`. `proto_opts.scep.content_cipher` forces a cipher. (PR 2, PR 14)
* `wolfcert-server`: an EST server with no client authentication starts only with `--est-allow-anonymous`. An EST server without `--tls-cert` and `--tls-key` fails to start, `--tls-client-ca` without them is refused, and `--basic` needs a non-empty user and password. `--listen` takes a numeric IPv4 address. (PR 25, PR 45, PR 46, PR 70)
* `wolfcert-client`: `reenroll` refuses `--subject` and `--san-*`, and under EST `--client-cert` and `--client-key`, since `--cert` and `--key` are the TLS identity. SCEP commands refuse `--user`, `--pass`, `--pha` and `--csrattrs-auto`; use `--challenge` for a SCEP challenge. EST and `https://` SCEP commands need `--trust`, since `verify_server` is now required. (PR 3, PR 14, PR 37, PR 44)

## Build System and Portability

* wolfSSL 5.9.4 or newer is required. A wolfSSL header that pulls in `<wolfssl/wolfcrypt/settings.h>`, included before `<wolfcert/wolfcert.h>` without `<wolfssl/options.h>` (or `WOLFSSL_USER_SETTINGS`, `WOLFSSL_CUSTOM_CONFIG`, `WOLFSSL_NO_OPTIONS_H`) is a build error. (PR 31, PR 43)
* `OPENSSL_EXTRA` and `WOLF_CRYPTO_CB` are no longer required. A shared libwolfssl needs `WOLFSSL_PUBLIC_ASN` (or one of the alternatives in `AGENTS.md`); without `WOLF_CRYPTO_CB` every key runs in software. (PR 38, PR 64)
* `HAVE_SNI` is required unless `WOLFCERT_NO_SNI` is defined. SCEP requires AES-128-CBC encrypt and decrypt. A wolfSSL built with `WOLFSSL_NO_CONST_CMP` or `WOLFSSL_NO_FORCE_ZERO` is refused, and ML-DSA needs `WOLFSSL_MLDSA_CHECK_KEY`. (PR 7, PR 15, PR 25, PR 46)
* `WOLFCERT_NO_THREAD_LOCAL` is removed. The last-error detail is per thread only when wolfSSL's `THREAD_LS_T` is thread-local, as `wolfcert/status.h` describes, and global otherwise. (PR 50)
* A `user_settings.h` build must define `WOLFCERT_HAVE_BUILTIN_TRANSPORT` or `WOLFCERT_NO_BUILTIN_TRANSPORT`. The CMake option `WOLFCERT_ENABLE_BUILTIN_TRANSPORT` and `--enable-builtin-transport` select it. (PR 15)
* wolfSSL's configuration is resolved through `settings.h`, with compile-time checks for every requirement. (PR 31, PR 43)
* ECC curves and RSA sizes follow what the wolfSSL build allows, with `wolfcert_default_key_param()` and the `user_settings.h` overrides `WOLFCERT_DEFAULT_ECC_PARAM` and `WOLFCERT_DEFAULT_RSA_PARAM`. configure and CMake drop RSA or ECC when no usable size or curve is left. (PR 85)
* `make dist` ships the certificates, test sources and examples. (PR 67)
* The autoconf build hides internal symbols as CMake does, and CI checks the exported symbol set. (PR 86)
* CMake 3.17 or newer is required, up from 3.16, so Ubuntu 20.04's CMake no longer builds wolfCert; use the autoconf build there. (PR 88)

## Bug Fixes

* RFC 8894 conformance and CA/RA trust fixes in the SCEP client and server. (PR 1, PR 7, PR 20, PR 21, PR 22, PR 23, PR 33, PR 34, PR 35, PR 39, PR 40, PR 54, PR 83)
* Hardened the host name check, SNI, URL parsing and HTTP framing, with one chunked-body parser. (PR 26, PR 32, PR 53, PR 59, PR 68)
* An interrupted connect is waited for rather than reissued. (PR 66)
* The TLS client certificate chain is sent, and every DER trust anchor loads. (PR 74)
* DER is told from PEM by the certificate or key layout, so PEM pasted after an `openssl s_client` line loads. (PR 58, PR 81)
* Validated SAN lists, empty bodies, GetCACert replies and repeated DN attributes. (PR 69, PR 84)
* The CSR output buffer is sized for custom extensions. (PR 82)
* CSRs are encoded as PKCS#10 version 0; the version 2 that 0.1.0 wrote is rejected by OpenSSL 3.5. (PR 73)
* Writes to a peer that has gone away no longer raise SIGPIPE. (PR 24)
* Fixed the locality key length in the subject DN table, the SCEP signer key buffer size and keyUsage on the self-signed SCEP enrollee certificate, and the test server carries givenName from the CSR into the issued certificate. (PR 16, PR 18, PR 19, PR 28)
* Fixes from automated Fenrir reviews across the client, server and HTTP layer, and follow-up cleanups. (PR 2, PR 3, PR 10, PR 25, PR 45, PR 46, PR 50, PR 51)

## Testing

* CI with sanitizers, valgrind, no-malloc and reduced-feature builds, OOM sweeps, and a nightly interop run against libest, GlobalSign est, step-ca, micromdm and wolfTPM's fwTPM. (PR 6, PR 8, PR 9, PR 11, PR 64, PR 73, PR 80)

# wolfCert Release 0.1.0 (Jun 26, 2026)

Initial release.
