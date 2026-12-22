# wolfCert

`wolfCert` is a C library for client-side **certificate lifecycle
management**, built on top of [wolfSSL](https://www.wolfssl.com/). It lets an
application or device:

- retrieve CA (trust chain) certificates from a PKI,
- enroll for a new end-entity certificate,
- re-enroll an existing certificate for a new validity period,
- generate the associated private key on the device (software or offloaded),
- build the CSR, submit it, and persist the issued certificate.

Two enrollment protocols are supported, both over HTTP(S):

- **EST** (RFC 7030) — all key types
- **SCEP** (RFC 8894) — RSA only, per the spec

Keys can be generated and used as software keys or via any backend registered
with wolfSSL's **CryptoCb** interface — the same mechanism wolfSSL uses to
offload to HSMs, TPMs, PKCS#11 tokens, or secure elements. wolfCert stays
backend-agnostic: the application registers a CryptoCb and passes the
resulting `devId` through the wolfCert API (see `examples/enroll_cryptocb.c`).

Certificate metadata is supplied by the caller. The subject-DN string parser
understands `CN`, `O`, `OU`, `C`, `ST`, `L`, `SN`, `GN`, `emailAddress`,
`serialNumber`, `UID`, `postalCode`, and `businessCategory`; SANs cover
`dNSName`, `iPAddress`, `URI`, and `rfc822Name`. Anything the string/struct
can't express is reachable via the `WolfCertCertMeta::customize` callback,
which hands you a `wolfSSL_Cert*` to mutate before signing.

## Building

wolfCert supports both **CMake** and **autoconf**, matching the conventions of
sibling wolfSSL projects.

### CMake

```sh
cmake -S . -B build \
    -DWOLFCERT_ENABLE_EST=ON \
    -DWOLFCERT_ENABLE_SCEP=ON \
    -DWOLFCERT_ENABLE_SERVER=ON \
    -DWOLFCERT_ENABLE_CLI=ON \
    -DWOLFCERT_ENABLE_TESTS=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### Autoconf

```sh
./autogen.sh
./configure --enable-est --enable-scep --enable-server --enable-cli
make -j
```

### wolfSSL prerequisite

wolfCert targets **wolfSSL >= 5.9.4** and must find it via `pkg-config`
(`wolfssl`). The configure-time probe hard-fails with a specific "rebuild
wolfSSL with --enable-X" diagnostic if a required wolfSSL feature is missing.
A canonical wolfSSL configure line that satisfies every requirement, plus the
optional key types wolfCert picks up when available:

```sh
./configure \
    --enable-pkcs7 --enable-certgen --enable-certreq --enable-certext \
    --enable-keygen --enable-ecc --enable-cryptocb --enable-base64encode \
    --enable-ed25519 --enable-ed448 --enable-mldsa \
    --enable-postauth --enable-ip-alt-name --enable-des3 --enable-sni \
    --enable-indef \
    CPPFLAGS="-DWOLFSSL_ALT_NAMES -DWOLFSSL_CERT_NAME_ALL -DKEEP_PEER_CERT \
              -DWOLFSSL_PUBLIC_ASN -DWOLFSSL_HAVE_TLS_UNIQUE"
```

`-DKEEP_PEER_CERT` and `-DWOLFSSL_HAVE_TLS_UNIQUE` are needed only by the test server. Its post-handshake-auth mode (`wolfcert-server --tls-post-handshake-auth`) needs both, and its `/simplereenroll` needs `KEEP_PEER_CERT` to compare the CSR with the certificate being renewed. Without them that mode returns `WOLFCERT_ERR_UNSUPPORTED`, an mTLS server answers `/simplereenroll` with 500, `est_pha_roundtrip` / `est_async_roundtrip` skip, and `est_mtls_roundtrip` skips its reenroll cases. `--enable-opensslextra` gives `KEEP_PEER_CERT` but not `WOLFSSL_HAVE_TLS_UNIQUE`.

Certs-only PKCS#7 responses (EST `/cacerts` and enrollment, SCEP GetCACert and CertRep) are read through wolfSSL's `MAX_PKCS7_CERTS`: 4 certificates by default, 15 with `OPENSSL_ALL`. If the CA can send more, for example an RFC 7030 `/cacerts` with rollover certificates, add `-DMAX_PKCS7_CERTS=<n>` to the `CPPFLAGS` above. See [`docs/EMBEDDED.md`](docs/EMBEDDED.md#wolfssl-max_pkcs7_certs).

Some CAs, MTG CLM among them, send these responses with indefinite-length BER encoding. wolfSSL fails to parse such a certificate set past its first certificate, so wolfCert converts a response whose outer length is indefinite to DER before reading it, which needs `--enable-indef` (`ASN_BER_TO_DER`). Without it, such a response with more than one certificate fails to parse.

### Header-based configuration (no build system)

Embedded toolchains that drive their own build can skip wolfCert's configure
step and supply the feature set as a header, like wolfSSL's `user_settings.h`:
build with `-DWOLFCERT_USER_SETTINGS` and put a `user_settings.h`
(copied from [`examples/user_settings.h.example`](examples/user_settings.h.example))
on the include path. See [`docs/EMBEDDED.md`](docs/EMBEDDED.md#configuring-wolfcert-without-its-build-system-user_settingsh).

### SBOM

`make sbom` and `cmake --build build --target sbom` write a CycloneDX and an
SPDX SBOM for the built library, and `west build -t wolfcert-sbom` does the
same for a Zephyr application. See [`docs/SBOM.md`](docs/SBOM.md).

## Quick start

Start the bundled test server (issues from an auto-generated local CA):

```sh
# EST is TLS-only (RFC 7030), so it needs a server identity for the
# listen address; SCEP authenticates at the pkiMessage layer instead.
# EST also needs --basic USER:PASS, --tls-client-ca PEM, or
# --est-allow-anonymous to issue to any client; /simplereenroll
# also needs --tls-client-ca or --tls-trust-issued (accept certificates
# this CA issued; --ca-dir DIR keeps the CA across restarts) and the
# KEEP_PEER_CERT build above. --tls-trust-issued with a --ca-dir that
# already holds the CA, and no other option, gives a server that only
# renews.
./wolfcert-server --proto est  --listen 127.0.0.1:8443 \
    --tls-cert server.crt --tls-key server.key --est-allow-anonymous
./wolfcert-server --proto scep --listen 127.0.0.1:8088
```

Enroll a certificate from the CLI:

```sh
# EST
./wolfcert-client enroll --proto est \
    --url https://127.0.0.1:8443/.well-known/est --trust server.crt \
    --key-type ecc:256 --subject "CN=device-1,O=Acme" \
    --san-dns device-1.local --out-key dev.key --out-cert dev.crt

# SCEP (RSA only)
./wolfcert-client enroll --proto scep --url http://127.0.0.1:8088/scep \
    --key-type rsa:2048 --subject "CN=device-2" \
    --out-key dev.key --out-cert dev.crt
```

The CLI also covers TLS / mutual TLS (`--trust`, `--client-cert`,
`--client-key`), TLS 1.3 post-handshake auth (`--pha`), SCEP polling
(`--poll-attempts`, `--poll-interval-ms`), `getnextca`, and `/csrattrs`
key-policy pinning (`--csrattrs-auto`). The SCEP-specific knobs are
`--ca-fingerprint` (see below), `--ca-id` (select one CA on a multi-CA
responder), `--txid-mode` (`random` or `pubkey`, the RFC 8894 §3.2.1
public-key derivation) and `--content-cipher` (`auto`, `aes128`, `aes256`,
`des3` - force one for a peer that requires it, since no GetCACaps keyword
advertises AES-256).
Options that belong to one protocol are rejected under the other rather
than silently ignored. Run `wolfcert-client --help` and
`wolfcert-server --help` for the full set.

EST mandates authenticating the server (RFC 7030), so an EST enroll needs
`--trust PEMFILE` (or a caller-supplied trust anchor). Without it the client
refuses rather than hand its credentials and CSR to an unverified server.

SCEP instead authenticates the CA by fingerprint. Whoever answers `GetCACert`
becomes both the recipient that decrypts your CSR (and its
`challengePassword`) and the trust anchor for the certificate you are handed
back, so pin it. Read the fingerprint once over a path you trust:

```sh
./wolfcert-client getcacerts --proto scep --url http://127.0.0.1:8088/scep \
    --out-cert ca.pem
# getcacerts: certificate 0 is sha256:3F:A1:...
```

then require it on every later run:

```sh
./wolfcert-client enroll --proto scep --url http://127.0.0.1:8088/scep \
    --ca-fingerprint sha256:3F:A1:... \
    --key-type rsa:2048 --subject "CN=device-2" \
    --out-key dev.key --out-cert dev.crt
```

Only the certificate matching the fingerprint is used, as the envelope
recipient and as the sole trust anchor for the reply; anything else the
server sends alongside it is ignored. A response with no match is refused.
Without the flag the client warns and trusts whatever it is served, which is
fine against a test server and not fine anywhere else. Against a CA with a
separate registration authority, pin the CA and name each RA certificate
with `--ra-fingerprint`: the pinned CA must have signed it directly, the
request is enveloped to the RA that may encipher keys, and a reply signed
by the CA or a named RA is accepted. Pinning a single RA certificate that
both decrypts and signs works too.
`getnextca` wants the CA's own fingerprint instead - RFC 8894 section
4.7.1 has the current CA sign the roll-over. `getcacerts` prints one line
per served certificate, so both values come out of one trusted read.

The pin covers `GetCACert` alone. `GetCACaps` travels the same
unauthenticated transport, so whoever controls the path can strip the
`AES` keyword and push content encryption down to 3DES: pass
`--content-cipher aes128` (or `aes256`) where the transport is not
trusted. The signature digest floors at SHA-256 and needs no such
override.

To call the library directly, see `examples/enroll_est.c`,
`examples/enroll_scep.c`, `examples/enroll_cryptocb.c` and
`examples/enroll_tpm.c`. CMake builds the TPM example as
`example_enroll_tpm` when it finds a wolfTPM with its CryptoCb (pass
`-Dwolftpm_DIR=<prefix>/lib/cmake/wolftpm`). See
[wolfTPM](https://github.com/wolfSSL/wolfTPM).

### Integrating with a wolfSSL static-memory pool

Every wolfCert allocation carries a heap hint that threads through to wolfSSL,
so a static-memory pool is honoured end to end, except for the scratch space
of `wc_BerToDer()` (`docs/EMBEDDED.md`):

```c
/* Application startup. The heap hint flows to every wolfCert allocation
 * and, in turn, to every wolfSSL call wolfCert makes. */
wolfcert_init(my_static_heap_hint);

/* Per-object override (here: force a specific pool for a device key): */
WolfCertKeyCfg cfg = { .type = WOLFCERT_KEY_ECC, .param = 256,
                       .dev_id = INVALID_DEVID,
                       .heap = slow_path_pool };
wolfcert_key_generate(&cfg, &key);
```

All `WolfCertBuffer` outputs remember which heap they came from, so the same
`wolfcert_buffer_free()` works for every combination.

## Capabilities & limitations

- **Key algorithms:** RSA-2048/3072/4096, ECC P-256/P-384/P-521, Ed25519,
  Ed448, and ML-DSA-44/65/87 (each RSA size, ECC curve and the last three
  conditional on the wolfSSL build). Keys run in software or through any
  wolfSSL CryptoCb backend.
- **SCEP is RSA-only** (per RFC 8894); use EST for the other key types.
- **EST endpoints:** `/cacerts`, `/simpleenroll`, `/simplereenroll`,
  `/csrattrs`. The RFC 7030 section 3.5 tls-unique binding is neither sent
  nor checked; TLS 1.3 does not define tls-unique.
- **SCEP operations:** `GetCACaps`, `GetCACert`, `GetNextCACert`, `PKCSReq`,
  `RenewalReq`, `GetCert`, plus `pkiStatus=PENDING` + `GetCertInitial` polling.
- **Transport:** HTTP/1.1 over wolfSSL TLS 1.3/1.2 (trust anchors, SNI,
  mutual TLS), keep-alive sessions that take blocking or non-blocking (`_nb`)
  calls for `poll`/`epoll`/`kqueue` event loops, and TLS 1.3 post-handshake
  auth. Every byte goes through the `WolfCertTransport` vtable, TLS records
  included, so a non-BSD-sockets stack (FreeRTOS+TCP, NetX, lwIP, wolfIP)
  needs one small glue file and no wolfCert change; the POSIX transport is the
  default instance and can be compiled out.
- **Storage is the application's:** keys export as PEM or DER
  (`wolfcert_key_to_pem` / `_to_der`) and certificates come back as buffers,
  to keep in a file, flash slot or secure element as the device requires.
- **Test servers + CLIs** for Linux/macOS (`wolfcert-server`,
  `wolfcert-client`). The servers are for development and interop testing,
  not production CA use, and live in `wolfcert-server` and the tests, not
  in `libwolfcert`.

## Interoperability

Beyond its own client↔server test suite, wolfCert is checked against
third-party EST and SCEP implementations by the scripts under
`tests/interop/` in the git repository, which the nightly `Interop`
workflow runs. All of them pass: Cisco libest, globalsign/est,
micromdm/scep in both directions, step-ca SCEP, and OpenSSL `cms`/`pkcs7`
cross-verification of wolfCert's PKCS#7 output. `docs/INTEROP.md` has the
details. A few caveats apply:

- micromdm content-encrypts with single DES, so it needs a wolfSSL built
  with `--enable-des3`.
- step-ca's SCEP needs an RSA CA chain in place of its default ECDSA one,
  since SCEP is RSA-only.
- Open-source step-ca has no EST endpoints, so only its SCEP is tested.
- When serving strict third-party SCEP *clients*, wolfCert's CertRep carries
  the full RFC 8894 signed-attribute set including `recipientNonce`. This
  works on any malloc-enabled wolfSSL (its PKCS#7 encoder grows the
  signed-attribute array on the heap); only a `WOLFSSL_NO_MALLOC` build needs
  wolfSSL rebuilt with `-DMAX_SIGNED_ATTRIBS_SZ>=9` to fit it.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — design overview, protocol
  flows, and the MCU / CryptoCb integration guide.
- [`docs/EMBEDDED.md`](docs/EMBEDDED.md) — tuning wolfCert's RAM footprint for
  constrained targets.
- [`zephyr/README.md`](zephyr/README.md) — using wolfCert as a Zephyr module.
- [`docs/CI.md`](https://github.com/wolfSSL/wolfCert/blob/main/docs/CI.md) -
  the GitHub Actions pipeline, the shared `scripts/ci/build-wolfssl.sh`
  helper, and how to reproduce a CI config locally.
- [`docs/MIGRATING-FROM-WOLFSCEP.md`](docs/MIGRATING-FROM-WOLFSCEP.md) — moving an
  existing wolfSCEP integration to wolfCert: call mapping, the behavioural
  differences, and a worked enrollment.
- [`ChangeLog.md`](ChangeLog.md) - release notes, and the changes an
  application makes to upgrade from 0.1.0.

## License

wolfCert is dual-licensed, like the rest of the wolfSSL product line:

- **Open source:** the **GNU General Public License v3.0 or later** — see
  [LICENSE](./LICENSE).
- **Commercial:** for users who cannot use wolfCert under the GPL, a
  commercial license is available. Contact wolfSSL at
  [licensing@wolfssl.com](mailto:licensing@wolfssl.com) or +1 425 245-8247,
  or visit [www.wolfssl.com](https://www.wolfssl.com).
