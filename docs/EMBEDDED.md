# Sizing wolfCert for embedded targets

wolfCert is designed to run on memory-constrained MCUs, but a few of the
data structures it borrows from wolfSSL are large under wolfSSL's default
desktop configuration. This document collects the knobs that control
wolfCert's RAM footprint - both the wolfSSL build-time settings that
dominate, and wolfCert's own tunables.

For the complementary topics - heap hints, static-memory pools, CryptoCb
offload - see [`ARCHITECTURE.md` section 4 (MCU / CryptoCb integration
guide)](ARCHITECTURE.md#4-mcu--cryptocb-integration-guide).

## Configuring wolfCert without its build system (`user_settings.h`)

By default wolfCert's feature set lives in a generated `wolfcert/options.h`,
produced when you run wolfCert's CMake or autoconf step. MCU toolchains that
drive their own build (and never run that step) can instead supply the config
as a header, exactly like wolfSSL's `WOLFSSL_USER_SETTINGS` / `user_settings.h`:

1. Copy [`examples/user_settings.h.example`](../examples/user_settings.h.example)
   to `user_settings.h` somewhere on your include path and edit which
   `WOLFCERT_HAVE_*` macros are defined.
2. Compile wolfCert (and your application) with `-DWOLFCERT_USER_SETTINGS`.
   `wolfcert/types.h` then reads it instead.

The macro set is small and closed - two protocol switches
(`WOLFCERT_HAVE_EST` / `_SCEP`), the transport choice
(`WOLFCERT_HAVE_BUILTIN_TRANSPORT` or `WOLFCERT_NO_BUILTIN_TRANSPORT`) and five
key algorithms (`WOLFCERT_HAVE_RSA` / `_ECC` / `_ED25519` / `_ED448` /
`_MLDSA`). **Enable a
feature by defining its macro; disable it by leaving the line commented out -
never `#define ... 0`, because the code tests presence with `#ifdef`.**

`wolfcert/check_config.h` (included automatically by `types.h`) validates the
result at compile time, so a contradictory or incomplete config fails with a
clear `#error` rather than a confusing downstream error. It enforces the same
rules the configure step does: at least one key algorithm, SCEP requires RSA
and AES-128-CBC (both RFC 8894, so `NO_AES_128`, `NO_AES_CBC` and
`NO_AES_DECRYPT` rule SCEP out), and the wolfSSL feature set wolfCert depends
on (PKCS#7, cert gen/req/ext, key gen, base64 encode, alt names,
`WOLFSSL_CERT_NAME_ALL`, AES, SHA-256, and TLS 1.2 or 1.3). CryptoCb is
optional and only needed for hardware keys. The header you copy documents the
matching wolfSSL configure flags.

The library build also rejects `WOLFCERT_HAVE_RSA` when wolfSSL's
`RSA_MIN_SIZE`..`RSA_MAX_SIZE` holds none of 2048, 3072 and 4096, and
`WOLFCERT_HAVE_ECC` when wolfSSL has none of P-256, P-384 and P-521. Where
wolfCert picks a key size or curve itself, it takes the smallest one wolfSSL
has; define `WOLFCERT_DEFAULT_RSA_PARAM` or `WOLFCERT_DEFAULT_ECC_PARAM` in
`user_settings.h` to pick another one wolfSSL has.

A **shared** libwolfssl must also export the ASN helpers wolfCert calls, which
takes `WOLFSSL_PUBLIC_ASN` (the lean choice) or the OpenSSL compatibility layer;
a static wolfSSL links them without it. `check_config.h` cannot test that, so a
missing export surfaces as an undefined `wc_SetDNSEntry` / `SetLength` at link
time. For what the EST test server's post-handshake-auth mode needs from
wolfSSL, see "Test server PHA mode" in `docs/ARCHITECTURE.md`.

An EST client using post-handshake auth cannot run on a wolfSSL built with
`WOLFSSL_BLIND_PRIVATE_KEY` and without `OPENSSL_EXTRA` or
`WOLFSSL_WPAS_SMALL`: wolfSSL then frees the connection's masked key copy
after the handshake, so the client cannot sign the post-handshake
CertificateVerify (`NO_PRIVATE_KEY`) and the server refuses the enrollment.

wolfCert reads that feature set through `<wolfssl/wolfcrypt/settings.h>`, so a
wolfSSL configured by its own `user_settings.h` is validated correctly and needs
nothing extra. Define `WOLFCERT_NO_WOLFSSL_FEATURE_CHECK` to skip the wolfSSL
half of the validation. wolfCert reaches for `<wolfssl/options.h>` only when
none of `WOLFSSL_USER_SETTINGS`, `WOLFSSL_NO_OPTIONS_H`,
`WOLFSSL_CUSTOM_CONFIG`, `ARDUINO`, `PLATFORMIO`, `USE_HAL_DRIVER`,
`NUCLEUS_PLUS_2_3` or `WOLFSSL_MX2_CONF_INCLUDE` is defined - the platform names
among those because `settings.h` picks a config for them itself, past the point
it would read `options.h`.

This makes include order matter for a build that takes its feature set from
`<wolfssl/options.h>` - the ordinary autoconf or CMake wolfSSL. `settings.h` is
header-guarded, so a wolfSSL header reaching it before any wolfCert header
leaves `options.h` unread, and wolfCert fails the build rather than compile
against wolfSSL's defaults. Include `<wolfcert/wolfcert.h>` first, or define
`WOLFSSL_USE_OPTIONS_H` before the wolfSSL header. A `WOLFSSL_USER_SETTINGS`
build is unaffected, since `settings.h` reads `user_settings.h` whichever
header reaches it first.

When you build wolfCert's own tree this way, the `WOLFCERT_ENABLE_EST` /
`_SCEP` options (CMake `-DWOLFCERT_USER_SETTINGS=ON
-DWOLFCERT_USER_SETTINGS_DIR=<dir>`, or autoconf
`--enable-user-settings --with-user-settings=<dir>`) still select which source
files compile - keep them in sync with the macros in your header. External
build systems just compile the file set they want directly.

### Sharing the file name with wolfSSL

The header is called `user_settings.h` on purpose: it is the same basename
wolfSSL looks for under `WOLFSSL_USER_SETTINGS`. That is deliberate and safe,
because the macro namespaces are disjoint - wolfCert reads only
`WOLFCERT_HAVE_*`, wolfSSL reads `HAVE_*` / `NO_*` / `WOLFSSL_*`. **The clean
pattern is therefore a single `user_settings.h` that carries both libraries'
config**, with `-DWOLFSSL_USER_SETTINGS -DWOLFCERT_USER_SETTINGS` so both read
it.

The one thing to know: both `<wolfssl/wolfcrypt/settings.h>` and
`<wolfcert/types.h>` reach the file via a *quoted* `#include "user_settings.h"`,
which searches the including header's own directory first and then the shared
`-I` path. So if you keep **two separate files both named `user_settings.h`**
on the include path, the first one found wins for *both* includes. Prefer one
combined file; if you must keep them apart, make sure wolfCert's directory is
the one its include resolves to. Either way a wrong pick fails loudly at compile
time - `check_config.h` will report a missing key algorithm rather than
miscompile.

## Where the memory goes

| Consumer | Where it lives | Default size | Dominated by |
|----------|----------------|--------------|--------------|
| wolfSSL `Cert` (CSR / cert build) | **heap** (`wc_CertNew`) | ~20+ KB | `altNames[16384]` |
| wolfSSL `DecodedCert` (cert parse) | **stack** or **heap**, transient | several KB | parse scratch |
| HTTP request handling | **stack** (EST test server, host only); **heap** (SCEP test server, client) | 2-3 KB stack | request read buffer |
| HTTP response (client) | **heap**, handed to the caller as `resp->body` | up to `max_response_bytes` + 8 KB | receive buffer; its allocation can exceed `body_len` |

The good news: wolfCert never stack-allocates a `Cert`. Every CSR/cert
build path (`src/csr.c`, `src/ca_issue.c`, `src/scep/scep_msg.c`) obtains
it from `wc_CertNew(heap)`, so its weight lands on your heap or static-
memory pool, not the call stack. The bad news: at wolfSSL defaults a single
`Cert` is ~20 KB, almost all of it the `altNames` array.

## 1. The big one: wolfSSL `Cert` / `CertName`

`Cert` embeds two `CertName` structures (issuer + subject), two raw copies
of them, and an alternate-names buffer. Two wolfSSL build-time macros set
the bulk of the size (defaults from `wolfssl/wolfcrypt/asn_public.h`):

| Macro | Default | Effect |
|-------|---------|--------|
| `WC_CTC_MAX_ALT_SIZE` | `16384` | size of `Cert.altNames[]` - the encoded SAN extension. **Single largest contributor.** |
| `WC_CTC_NAME_SIZE` | `64` | size of every `CertName` string field (CN, O, OU, ...). `CertName` carries ~23 such fields under the `WOLFSSL_CERT_NAME_ALL` + `WOLFSSL_CERT_EXT` config wolfCert requires, ×2 for issuer+subject, plus raw copies. |

These are **wolfSSL** settings, not wolfCert ones - set them when you build
wolfSSL (via `user_settings.h` or `CPPFLAGS`), and wolfCert picks up
whatever wolfSSL provides. For example, to drop a `Cert` from ~20 KB to
~5 KB:

```c
/* user_settings.h, when building wolfSSL */
#define WC_CTC_MAX_ALT_SIZE 1024   /* was 16384 */
#define WC_CTC_NAME_SIZE    32     /* was 64    */
```

Trade-offs:
- `WC_CTC_MAX_ALT_SIZE` bounds the **total encoded size of all SANs** on a
  certificate. 1024 bytes still holds a handful of DNS / IP / URI names;
  size it to your longest realistic SAN set.
- `WC_CTC_NAME_SIZE` bounds the length of each subject/issuer RDN value
  (CN, O, ...). wolfCert rejects an over-long value with
  `WOLFCERT_ERR_BAD_ARG` rather than truncating it - both when a client
  builds a CSR (`assign_rdn()` in `src/csr.c`) and when the test server
  issues from one (`wolfcert_copy_csr_subject()` in `src/ca_issue.c`) - so
  shrinking this caps how long a CN you can request. A renewal instead
  copies the certificate's subject whole, so there the limit is the total
  encoded name, `sizeof(CertName)` (about 800 bytes at 32), and a longer one
  fails with `WOLFCERT_ERR_UNSUPPORTED`.
- Disabling `WOLFSSL_CERT_NAME_ALL` and/or `WOLFSSL_CERT_EXT` in wolfSSL
  removes the less-common `CertName` fields entirely - but wolfCert's
  build requires both (see `AGENTS.md` / `CMakeLists.txt`), so prefer
  shrinking `WC_CTC_NAME_SIZE` over dropping these.

### wolfSSL `MAX_PKCS7_CERTS`

| Macro | Default | Effect |
|-------|---------|--------|
| `MAX_PKCS7_CERTS` | `4` (`15` with `OPENSSL_ALL`) | certificates read from one certs-only PKCS#7 response: EST `/cacerts` and enrollment, SCEP GetCACert and CertRep |

- wolfSSL drops the certificates past the limit without an error, so `n` has
  to cover the largest bundle the CA can send. An RFC 7030 `/cacerts` with a
  root, one intermediate and the three rollover certificates already holds 5.
- Each slot is a pointer and a length, so raising it costs little.
- The value changes the layout of `PKCS7`, so wolfCert has to be compiled
  with the same value as the wolfSSL library. A `-D` in wolfSSL's autoconf
  `CPPFLAGS` lands in `wolfssl/options.h` and covers that; a CMake or
  `user_settings.h` wolfSSL build has to make the value visible to wolfCert
  itself.

```sh
./configure ... CPPFLAGS="... -DMAX_PKCS7_CERTS=16"
```

### wolfSSL `ASN_BER_TO_DER`

A CA that sends these responses with an indefinite outer length, such as
MTG CLM, needs `ASN_BER_TO_DER` (`--enable-indef`) in wolfSSL; README.md
says why. wolfCert then converts the response to DER in a heap buffer about
the size of its body, held while it is parsed, so a static pool needs one
more block of that size. Under `WOLFSSL_SMALL_STACK` wolfSSL takes the
conversion's scratch space from the hint of `wolfSSL_SetGlobalHeapHint()`,
not from wolfCert's. Without the memory for either, wolfCert reads the
response as sent, and one with more than one certificate fails with
`WOLFCERT_ERR_MEMORY`. wolfSSL fails the conversion the same way for a
response with more than `INDEF_ITEMS_MAX` (20) indefinite lengths; raise
it in wolfSSL for such a CA. The macro adds fields to `PKCS7`, so, as with
`MAX_PKCS7_CERTS`, wolfCert has to be compiled with it when wolfSSL is.

## 2. wolfCert HTTP stack buffers

The HTTP client and the in-tree test server size a few request-handling
buffers with `#ifndef`-guarded macros, the client's in `src/internal.h` and
`src/http.c` and the test server's in `src/server.h`; override them via `-D`
or your `user_settings`-style config header. The test server runs on the host
only, so its buffers never count against a device. The client keeps its
Basic-auth line and the EST test server its request buffers on the stack;
the SCEP test server, whose GET `PKIOperation` read buffer is by far the
largest, allocates it on the **heap** (freed as soon as the request
completes).

| Macro | Default | Buffer |
|-------|---------|--------|
| `WOLFCERT_HTTP_REQ_BUF_SZ` | `2048` | server request-header read buffer. The SCEP server adds `WOLFCERT_HTTP_QUERY_SZ` to it (so a base64 GET `PKIOperation` fits) and allocates the result on the heap; the EST server keeps its `2048`-byte buffer on the stack (`est_server.c`, `scep_server.c`) |
| `WOLFCERT_HTTP_PATH_SZ` | `512` | EST server request `path` field (the SCEP server points `path`/`query` into its heap read buffer instead) |
| `WOLFCERT_HTTP_QUERY_SZ` | `8192` | sized to hold a base64 GET `PKIOperation` message; on the SCEP server it extends the heap read buffer (`REQ_BUF_SZ + QUERY_SZ`) that `query` points into |
| `WOLFCERT_HTTP_AUTH_BUF_SZ` | `512` | client Basic-auth header line (`http.c`) |
| `WOLFCERT_HTTP_MAX_PATH_LEN` | `8192` | client-side ceiling on a request URL's path+query (`http.c`) |
| `WOLFCERT_HTTP_HEADER_BUDGET` | `8192` | client limit on a response's status line plus header block; a longer block fails with `WOLFCERT_ERR_PROTOCOL`. The client's receive buffer holds at most `max_response_bytes + this` (`http.c`) |
| `WOLFCERT_SCEP_MAX_GET_URL` | `8192` | client cap on a GET `PKIOperation` URL; a larger message is refused with `WOLFCERT_ERR_UNSUPPORTED` so the caller POSTs (`internal.h`) |

On a device, `WOLFCERT_HTTP_AUTH_BUF_SZ` lowers the longest Basic-auth
credential the client can send. `WOLFCERT_HTTP_HEADER_BUDGET` sets the largest
response header block the client accepts, and with it the client's receive
buffer, so keep it above the headers your CA actually sends. A POST-only SCEP
client can trim `WOLFCERT_SCEP_MAX_GET_URL` and `WOLFCERT_HTTP_MAX_PATH_LEN`
back down. On the test server, `WOLFCERT_HTTP_REQ_BUF_SZ`,
`WOLFCERT_HTTP_PATH_SZ` and `WOLFCERT_HTTP_QUERY_SZ` cap the request header
block, path and query it accepts. Example for a device:

```c
#define WOLFCERT_HTTP_AUTH_BUF_SZ   128
#define WOLFCERT_HTTP_HEADER_BUDGET 4096
```

Two related buffers are intentionally **not** exposed as knobs:
- the ≤256-byte response-builder buffers (`hdr[256]`, `body[192]`, ...) -
  too small to matter for a stack budget;
- the SCEP `scratch[1024]` in `src/scep/scep_msg.c`, whose size is tied to
  PKCS#7 signed-attribute encoding; shrinking it risks breaking SCEP
  signing rather than saving meaningful RAM.

## 3. SCEP pkiMessage encode buffer

Encoding a SCEP SignedData pkiMessage allocates a one-shot heap buffer
sized `envelope + signer-cert + WOLFCERT_SCEP_PKI_SLACK`. The slack bounds
everything else in the message: the signed-attribute set (~2 KiB), the RSA
signature (<=1 KiB at RSA-8192), and the SignerInfo identifier plus ASN.1
framing (~1 KiB).

| Macro | Default | Bounds |
|-------|---------|--------|
| `WOLFCERT_SCEP_PKI_SLACK` | `8192` | signed-attribute set + signature + SignerInfo/ASN.1 framing on top of the envelope and signer cert |

A PENDING/FAILURE CertRep has no envelope, so its buffer is just
`signer-cert + WOLFCERT_SCEP_PKI_SLACK`. Override via `-D` or your
`user_settings`-style config header; ~4 KiB is the realistic floor for an
RSA-2048 signer (drop further only if you also bound the signer cert and
RSA key size). Example:

```c
#define WOLFCERT_SCEP_PKI_SLACK (6 * 1024)
```

On the decode side, `wolfcert_scep_self_signed_rsa` (the CSR) and
`wolfcert_scep_deenvelop` (the enveloped CertRep) each allocate a one-shot
buffer sized `body + 4 KiB`. `WOLFCERT_SCEP_MAX_MSG_SZ` caps the accepted
`body` so a malformed or hostile length cannot drive a huge allocation; an
over-large body is rejected with `WOLFCERT_ERR_BAD_ARG` before any `malloc`.

| Macro | Default | Bounds |
|-------|---------|--------|
| `WOLFCERT_SCEP_MAX_MSG_SZ` | `65536` | largest CSR / enveloped CertRep accepted by the SCEP PKCS#7 helpers |

In the normal client/server flow these bodies already arrive bounded by the
HTTP body cap (`WOLFCERT_HTTP_DEFAULT_MAX_BODY`, also 64 KiB), so this is a
last-resort limit for direct callers. Real CSRs are `< 4 KiB` and a typical
RSA cert chain is `< 16 KiB`, so this can be trimmed well below the default on
constrained targets. Example:

```c
#define WOLFCERT_SCEP_MAX_MSG_SZ (16 * 1024)
```

## 4. Heap / static-memory pools

Every wolfCert allocation carries a `heap` hint that threads through to
wolfSSL's `XMALLOC`. Build wolfSSL with `WOLFSSL_STATIC_MEMORY` and pass a
pool hint to bound total heap use; this is the primary mechanism for
keeping the large heap-allocated `Cert` off a general-purpose allocator.
See [`ARCHITECTURE.md` section 4.1](ARCHITECTURE.md#41-heap-hints--static-memory-pools)
for the three levels of hint granularity.

A pool realloc always copies, so a chunked or close-delimited HTTP response
first tries to take its whole receive buffer in one block of
`max_response_bytes + WOLFCERT_HTTP_HEADER_BUDGET`, 72 KB by default. If no
pool block is that large, the buffer doubles as bytes arrive, taking a new
block each time; with wolfSSL's default buckets it stops at 8192 bytes,
headers and read room included, and a response that needs more fails with
`WOLFCERT_ERR_MEMORY`. A `Content-Length` response takes one block of its
exact size. For larger responses, give the pool one block of that sum per
session receiving at the same time, or lower `max_response_bytes` (per
session at open) or `WOLFCERT_HTTP_HEADER_BUDGET` (at build time) until
their sum fits wolfSSL's largest bucket (`LARGEST_MEM_BUCKET`,
16128 bytes unless ML-DSA or `SESSION_CERTS` raises it): 7936 + 8192, for
example.

## 5. Threading

If your target is single-threaded, build wolfSSL with `SINGLE_THREADED`.
wolfCert holds no locks of its own (init/cleanup delegate refcounting to
`wolfSSL_Init`/`wolfSSL_Cleanup`), so there is nothing extra to configure.

The error state behind `wolfcert_last_error_message()` is per-thread only
when wolfSSL's `THREAD_LS_T` is thread-local, which takes `HAVE_THREAD_LS`
and is never the case on FreeRTOS or Zephyr. Otherwise, as in most RTOS and
`user_settings.h` builds, it is one global, so make the wolfCert calls whose
errors you read from one thread.

## 6. Algorithms & protocols

Strip unused key algorithms and protocols at configure time so their code
and tables drop out entirely - see the `WOLFCERT_HAVE_*` /
`WOLFCERT_ENABLE_*` options in `CMakeLists.txt` / `configure.ac` and the
gating discussion in `AGENTS.md`. SCEP is RSA-only; if you only need EST
with ECC or a PQC algorithm, disabling SCEP avoids pulling in RSA.

## 7. Targets without BSD sockets or a filesystem

The one platform piece, the socket transport, can be compiled out entirely,
so a target without a socket API does not link it. wolfCert never touches a
filesystem.

| Macro | Off means | Build flags | `user_settings.h` |
|---|---|---|---|
| `WOLFCERT_HAVE_BUILTIN_TRANSPORT` | `src/net_posix.c` is not compiled | `-DWOLFCERT_ENABLE_BUILTIN_TRANSPORT=OFF` / `--disable-builtin-transport` | `#define WOLFCERT_NO_BUILTIN_TRANSPORT` |

The pair is mandatory-one-of: `check_config.h` fails the build when a
config defines neither the `WOLFCERT_HAVE_*` nor the `WOLFCERT_NO_*` form,
so compiling the transport out is always an explicit decision. The configure
builds emit the right macro automatically; only a `user_settings.h` build
writes it by hand.

With the transport off, every config must carry a `WolfCertTransport`;
leaving it NULL is `WOLFCERT_ERR_BAD_ARG`. Writing one is a small glue file
in your own tree - `connect` / `read` / `write` / `disconnect` over your
stack, no TLS code - described in
[`ARCHITECTURE.md` section 4.6](ARCHITECTURE.md#46-pluggable-transport).

The CLI tools and the test server need real sockets, so both build systems
reject `--disable-builtin-transport` with the CLI, or with the tests and the
test server, enabled. The test server is built only for the CLI and the
tests, so the server option alone does not matter.

A wolfSSL built with `WOLFSSL_USER_IO` works: wolfCert installs its own CBIO
callbacks on every session, so wolfSSL's own socket I/O is never needed.

**wolfCert requires `HAVE_SNI`**, which a cross-compiled wolfSSL often lacks;
`check_config.h` fails the build with a message pointing at `--enable-sni`.

If your device only reaches endpoints that serve a single certificate, or
addresses them by IP, define `WOLFCERT_NO_SNI` to build without it: it
waives the `HAVE_SNI` requirement, and also keeps the extension out of the
handshake when wolfSSL does have SNI compiled in. Do not
take that opt-out for a hosted EST service: the server would return its
default certificate and `verify_server` would reject the handshake with
`WOLFCERT_ERR_TLS_UNTRUSTED`.

## 8. Zephyr

wolfCert ships a Zephyr module under `zephyr/`; see `zephyr/README.md` for
Kconfig, the west manifest and running the on-target tests. Three sizing
points belong here.

**The stack, not the heap, is what bites first.** `z_main_stack` grows down
into `z_idle_stacks`, so a main stack too small for RSA key generation
overwrites the idle thread and the image dies later in the interrupt handler
rather than reporting a stack overflow. Build with
`CONFIG_HW_STACK_PROTECTION=y` while tuning `CONFIG_MAIN_STACK_SIZE` so an
overflow names itself. The x86 default `CONFIG_ISR_STACK_SIZE` (2048) is also
thin once the networking stack is in the image.

**A clock is not optional.** Without a set wall clock every certificate looks
not-yet-valid and the failure surfaces as a trust-anchor error, not a clock
error. Targets with no RTC must set `CLOCK_REALTIME` (or supply an RTC, or
SNTP) before the first certificate is parsed.

**Repeated enrollments need more sockets.** Zephyr's default six network
contexts and 1500 ms TIME_WAIT leave none free for a third connection. A
device that renews or retries wants a larger `CONFIG_NET_MAX_CONTEXTS` and a
smaller `CONFIG_NET_TCP_TIME_WAIT_DELAY`; the failure is a connect error with
no hint at the cause.

## A worked "small footprint" wolfSSL config

```c
/* user_settings.h fragment for a constrained wolfCert target */
#define WC_CTC_MAX_ALT_SIZE 1024
#define WC_CTC_NAME_SIZE    32
#define WOLFSSL_STATIC_MEMORY
#define SINGLE_THREADED
```

```c
/* wolfCert side (compiler -D or your config header) */
#define WOLFCERT_HTTP_AUTH_BUF_SZ 128
#define WOLFCERT_SCEP_PKI_SLACK   (6 * 1024)
```

This drops the per-`Cert` heap cost by ~17 KB and the client's Basic-auth
stack buffer by 384 bytes, while still supporting realistic device-certificate
subjects and SAN sets. Validate against your own longest expected subject
DN and SAN list before committing to the smaller sizes.
