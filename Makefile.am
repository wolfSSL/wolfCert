## SPDX-License-Identifier: GPL-3.0-or-later

ACLOCAL_AMFLAGS = -I m4

# -I$(top_builddir) picks up the generated wolfcert/options.h.
AM_CPPFLAGS = -I$(top_builddir) -I$(top_srcdir) $(WOLFSSL_CFLAGS) \
              $(WOLFCERT_USER_SETTINGS_CPPFLAGS)
AM_CFLAGS   = -Wall -Wextra -Wshadow $(WOLFCERT_OPT_CFLAGS)

lib_LTLIBRARIES = libwolfcert.la
# The library code, shared by libwolfcert and the test server archive.
noinst_LTLIBRARIES = libwolfcert_core.la

libwolfcert_core_la_SOURCES = \
    src/wolfcert.c \
    src/version.c \
    src/errors.c \
    src/internal.c \
    src/internal.h \
    src/key_algs.c \
    src/key_algs.h \
    src/key_defaults.h \
    src/keygen.c \
    src/csr.c \
    src/http.c \
    src/http.h \
    src/net_posix.h \
    src/client.c

if WOLFCERT_HAVE_BUILTIN_TRANSPORT
libwolfcert_core_la_SOURCES += src/net_posix.c
endif

if WOLFCERT_BUILD_TESTS
AM_CPPFLAGS += -DWOLFCERT_BUILD_TESTING=1
endif

if WOLFCERT_HAVE_EST
libwolfcert_core_la_SOURCES += src/pkcs7_util.c src/est/est_client.c src/est/csr_attrs.c
endif

if WOLFCERT_HAVE_SCEP
libwolfcert_core_la_SOURCES += src/scep/scep_client.c src/scep/scep_msg.c
if !WOLFCERT_HAVE_EST
libwolfcert_core_la_SOURCES += src/pkcs7_util.c
endif
endif

libwolfcert_core_la_CFLAGS = $(AM_CFLAGS) $(CFLAG_VISIBILITY)

# Test server archive for wolfcert-server and the tests; never installed.
if WOLFCERT_BUILD_TESTSERVER
noinst_LTLIBRARIES += libwolfcert_testserver.la
libwolfcert_testserver_la_SOURCES = src/server.c src/server.h src/ca_issue.c
if WOLFCERT_HAVE_EST
libwolfcert_testserver_la_SOURCES += src/est/est_server.c
endif
if WOLFCERT_HAVE_SCEP
libwolfcert_testserver_la_SOURCES += src/scep/scep_server.c
endif
libwolfcert_testserver_la_CFLAGS = $(AM_CFLAGS) $(CFLAG_VISIBILITY)
libwolfcert_testserver_la_LIBADD = libwolfcert_core.la $(WOLFSSL_LIBS)
endif

libwolfcert_la_SOURCES =
libwolfcert_la_LIBADD  = libwolfcert_core.la $(WOLFSSL_LIBS)
# Shared library version; CONTRIBUTING.md says when to bump it.
libwolfcert_la_LDFLAGS = -version-info 1:0:0 -no-undefined

wolfcertincludedir = $(includedir)/wolfcert
wolfcertinclude_HEADERS = \
    wolfcert/wolfcert.h \
    wolfcert/api.h      \
    wolfcert/check_config.h \
    wolfcert/version.h  \
    wolfcert/errors.h   \
    wolfcert/status.h   \
    wolfcert/log.h      \
    wolfcert/memory.h   \
    wolfcert/types.h    \
    wolfcert/keygen.h   \
    wolfcert/csr.h      \
    wolfcert/est.h      \
    wolfcert/scep.h     \
    wolfcert/client.h
if !WOLFCERT_USER_SETTINGS
nodist_wolfcertinclude_HEADERS = wolfcert/options.h
endif

pkgconfigdir   = $(libdir)/pkgconfig
pkgconfig_DATA = wolfcert.pc

# CMake package-config files for find_package(wolfCert).
if CMAKE_INSTALL
cmakedir   = $(libdir)/cmake/wolfCert
cmake_DATA = cmake/wolfCertConfig.cmake \
             cmake/wolfCertConfigVersion.cmake \
             cmake/wolfCertTargets.cmake
endif

bin_PROGRAMS =

if WOLFCERT_BUILD_CLI
bin_PROGRAMS += wolfcert-client
wolfcert_client_SOURCES = cli/wolfcert_client.c
wolfcert_client_LDADD   = libwolfcert.la $(WOLFSSL_LIBS)

if WOLFCERT_ENABLE_SERVER
bin_PROGRAMS += wolfcert-server
wolfcert_server_SOURCES = cli/wolfcert_server.c
wolfcert_server_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
wolfcert_server_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS)
WOLFCERT_TEST_SERVER    = $(abs_builddir)/wolfcert-server
endif
endif

noinst_PROGRAMS =

if WOLFCERT_BUILD_EXAMPLES
if WOLFCERT_HAVE_EST
noinst_PROGRAMS += examples/enroll_est examples/enroll_cryptocb
endif
if WOLFCERT_HAVE_SCEP
noinst_PROGRAMS += examples/enroll_scep
endif
endif
examples_enroll_est_SOURCES      = examples/enroll_est.c
examples_enroll_est_LDADD        = libwolfcert.la $(WOLFSSL_LIBS)
examples_enroll_cryptocb_SOURCES = examples/enroll_cryptocb.c
examples_enroll_cryptocb_LDADD   = libwolfcert.la $(WOLFSSL_LIBS)
examples_enroll_scep_SOURCES     = examples/enroll_scep.c
examples_enroll_scep_LDADD       = libwolfcert.la $(WOLFSSL_LIBS)

if WOLFCERT_BUILD_TESTS
check_PROGRAMS = \
    test_smoke test_keygen test_csr test_http test_transport \
    test_parse_negative test_tls_http
if WOLFCERT_HAVE_BUILTIN_TRANSPORT
check_PROGRAMS     += test_net
endif

test_smoke_SOURCES  = tests/unit/test_smoke.c
test_smoke_LDADD    = libwolfcert.la $(WOLFSSL_LIBS) -lpthread
test_keygen_SOURCES = tests/unit/test_keygen.c
test_keygen_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_keygen_LDADD   = libwolfcert.la $(WOLFSSL_LIBS)
test_csr_SOURCES    = tests/unit/test_csr.c
test_csr_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_csr_LDADD      = libwolfcert.la $(WOLFSSL_LIBS)
test_transport_SOURCES = tests/unit/test_transport.c
test_transport_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_transport_LDADD   = libwolfcert.la $(WOLFSSL_LIBS) -lpthread

test_net_SOURCES    = tests/unit/test_net.c
test_net_CPPFLAGS   = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_net_LDADD      = libwolfcert.la $(WOLFSSL_LIBS)
test_http_SOURCES   = tests/unit/test_http.c
test_http_CPPFLAGS  = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_http_LDADD     = libwolfcert.la $(WOLFSSL_LIBS) -lpthread

test_parse_negative_SOURCES  = tests/unit/test_parse_negative.c
test_parse_negative_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_parse_negative_LDADD    = libwolfcert.la $(WOLFSSL_LIBS)

test_tls_http_SOURCES = tests/integration/test_tls_http.c
test_tls_http_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_tls_http_LDADD   = libwolfcert.la $(WOLFSSL_LIBS) -lpthread

if WOLFCERT_HAVE_EST
check_PROGRAMS += test_est test_csr_attrs
test_est_SOURCES  = tests/unit/test_est.c
test_est_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_LDADD    = libwolfcert.la $(WOLFSSL_LIBS) -lpthread
test_csr_attrs_SOURCES = tests/unit/test_csr_attrs.c
test_csr_attrs_LDADD   = libwolfcert.la $(WOLFSSL_LIBS)
if WOLFCERT_ENABLE_SERVER
check_PROGRAMS += test_est_roundtrip test_est_tls_roundtrip test_est_mtls_roundtrip \
                  test_est_chain_roundtrip \
                  test_est_pha_roundtrip test_est_async_roundtrip \
                  test_est_csr_attrs_roundtrip test_est_csr_attrs_apply_roundtrip \
                  test_est_csr_attrs_enforce test_est_chunked_robustness \
                  test_est_pending_roundtrip test_est_mldsa_roundtrip \
                  test_est_devid_roundtrip
test_est_roundtrip_SOURCES = tests/integration/test_est_roundtrip.c
test_est_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_tls_roundtrip_SOURCES = tests/integration/test_est_tls_roundtrip.c
test_est_tls_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_tls_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_mtls_roundtrip_SOURCES = tests/integration/test_est_mtls_roundtrip.c
test_est_mtls_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_mtls_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_chain_roundtrip_SOURCES = tests/integration/test_est_chain_roundtrip.c
test_est_chain_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_chain_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_mldsa_roundtrip_SOURCES = tests/integration/test_est_mldsa_roundtrip.c
test_est_mldsa_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_mldsa_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_devid_roundtrip_SOURCES = tests/integration/test_est_devid_roundtrip.c
test_est_devid_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_devid_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_pha_roundtrip_SOURCES = tests/integration/test_est_pha_roundtrip.c
test_est_pha_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_pha_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_async_roundtrip_SOURCES = tests/integration/test_est_async_roundtrip.c
test_est_async_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_async_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_csr_attrs_roundtrip_SOURCES = tests/integration/test_est_csr_attrs_roundtrip.c
test_est_csr_attrs_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_csr_attrs_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_csr_attrs_apply_roundtrip_SOURCES = tests/integration/test_est_csr_attrs_apply_roundtrip.c
test_est_csr_attrs_apply_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_csr_attrs_apply_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_csr_attrs_enforce_SOURCES = tests/integration/test_est_csr_attrs_enforce.c
test_est_csr_attrs_enforce_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_csr_attrs_enforce_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_chunked_robustness_SOURCES = tests/integration/test_est_chunked_robustness.c
test_est_chunked_robustness_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_chunked_robustness_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_est_pending_roundtrip_SOURCES = tests/integration/test_est_pending_roundtrip.c
test_est_pending_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_est_pending_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
endif
endif

if WOLFCERT_HAVE_SCEP
check_PROGRAMS += test_scep_msg
test_scep_msg_SOURCES  = tests/unit/test_scep_msg.c
test_scep_msg_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_scep_msg_LDADD    = libwolfcert.la $(WOLFSSL_LIBS) -lpthread
if WOLFCERT_ENABLE_SERVER
check_PROGRAMS += test_scep_roundtrip test_scep_poll_roundtrip test_scep_async_roundtrip \
                 test_scep_get_cert
test_scep_roundtrip_SOURCES = tests/integration/test_scep_roundtrip.c
test_scep_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_scep_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_scep_poll_roundtrip_SOURCES = tests/integration/test_scep_poll_roundtrip.c
test_scep_poll_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_scep_poll_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_scep_async_roundtrip_SOURCES = tests/integration/test_scep_async_roundtrip.c
test_scep_async_roundtrip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_scep_async_roundtrip_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_scep_get_cert_SOURCES = tests/integration/test_scep_get_cert.c
test_scep_get_cert_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_scep_get_cert_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
endif
endif

# Protocol-agnostic server tests.
if WOLFCERT_ENABLE_SERVER
check_PROGRAMS += test_server_stop_idle test_server_ca test_server
test_server_stop_idle_SOURCES = tests/integration/test_server_stop_idle.c
test_server_stop_idle_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_server_stop_idle_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_server_ca_SOURCES = tests/unit/test_server_ca.c
test_server_ca_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_server_ca_LDADD   = libwolfcert_testserver.la $(WOLFSSL_LIBS) -lpthread
test_server_SOURCES  = tests/unit/test_server.c
test_server_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src
test_server_LDADD    = libwolfcert_testserver.la $(WOLFSSL_LIBS)
endif

TESTS = $(check_PROGRAMS)

if WOLFCERT_BUILD_CLI
if WOLFCERT_HAVE_EST
if WOLFCERT_HAVE_SCEP
TESTS += tests/integration/cli_proto_scoping.sh
endif
endif
endif
endif

# Must sit outside any conditional.
TEST_EXTENSIONS = .sh
SH_LOG_COMPILER = $(SHELL)
AM_TESTS_ENVIRONMENT = WOLFCERT_CLI=$(abs_builddir)/wolfcert-client; \
                       export WOLFCERT_CLI; \
                       WOLFCERT_SERVER=$(WOLFCERT_TEST_SERVER); \
                       export WOLFCERT_SERVER;

EXTRA_DIST = \
    README.md           \
    AGENTS.md           \
    ChangeLog.md        \
    CONTRIBUTING.md     \
    LICENSE             \
    LICENSING           \
    docs/ARCHITECTURE.md \
    docs/EMBEDDED.md    \
    docs/INTEROP.md     \
    docs/MIGRATING-FROM-WOLFSCEP.md \
    docs/SBOM.md        \
    autogen.sh          \
    CMakeLists.txt      \
    wolfcert/options.h.in \
    examples/user_settings.h.example \
    examples/CMakeLists.txt \
    examples/enroll_tpm.c \
    examples/certs/README.md \
    examples/certs/gen-certs.sh \
    examples/certs/gen-server-cert.sh \
    examples/certs/ecc/ca-cert.pem \
    examples/certs/ecc/ca-key.pem \
    examples/certs/ecc/client-cert.pem \
    examples/certs/ecc/client-key.pem \
    examples/certs/ecc/server-cert.pem \
    examples/certs/ecc/server-key.pem \
    examples/certs/mldsa/ca-cert.pem \
    examples/certs/mldsa/ca-key.pem \
    examples/certs/mldsa/client-cert.pem \
    examples/certs/mldsa/client-key.pem \
    examples/certs/mldsa/server-cert.pem \
    examples/certs/mldsa/server-key.pem \
    cmake/wolfCertConfig.cmake.in \
    cmake/Config.cmake.in \
    cmake/wolfCertConfigVersion.cmake.in \
    cmake/wolfCertTargets.cmake.in \
    cmake/wolfcert.pc.in \
    tests/CMakeLists.txt \
    tests/test_certs.h \
    tests/test_static_mem.h \
    tests/test_oom.h \
    tests/test_timeout.h \
    tests/http_test_util.h \
    tests/net_test_util.h \
    tests/integration/tls_test_util.h \
    tests/integration/est_client_cases.h \
    tests/integration/cli_proto_scoping.sh

AM_DISTCHECK_CONFIGURE_FLAGS = --enable-tests --enable-examples

# Zephyr module port
include zephyr/include.am

# SBOM generation, vendored from wolfssl-compliance-tooling
CLEANFILES =
SBOM_PKGNAME          = wolfcert
SBOM_LICENSE_FILE     = $(srcdir)/LICENSING
SBOM_DEP_WOLFSSL      = yes
SBOM_WOLFSSL_VERSION  = $(WOLFCERT_WOLFSSL_VERSION)
if WOLFCERT_USER_SETTINGS
SBOM_OPTIONS_H        = $(abs_builddir)/sbom-options.h
SBOM_PREREQS          = sbom-options.h
CLEANFILES           += sbom-options.h
sbom-options.h:
	$(AM_V_GEN)$(PYTHON3) $(srcdir)/scripts/sbom-user-settings.py $@ $(COMPILE)
else
SBOM_OPTIONS_H        = $(abs_builddir)/wolfcert/options.h
SBOM_PREREQS          =
endif
include tools/sbom/sbom.am
sbom-wolfssl-version:
	@test -n "$(SBOM_WOLFSSL_VERSION)" || { \
	    echo "ERROR: configure could not read the wolfSSL version."; \
	    echo "       Run make sbom SBOM_WOLFSSL_VERSION=X.Y.Z"; \
	    exit 1; }
.PHONY: sbom-options.h sbom-wolfssl-version
sbom: sbom-wolfssl-version $(SBOM_PREREQS)

EXTRA_DIST += \
    scripts/sbom-user-settings.py \
    tools/sbom/.wolfssl-compliance-tooling-rev \
    tools/sbom/VERSION \
    tools/sbom/README.md \
    tools/sbom/gen-sbom \
    tools/sbom/sbom-driver \
    tools/sbom/sbom-driver.py \
    tools/sbom/sbom.am \
    tools/sbom/validate_sbom.py \
    tools/sbom/build/install-sbom.cmake \
    tools/sbom/build/sbom-fail.cmake \
    tools/sbom/build/sbom-paths.cmake \
    tools/sbom/build/sbom-validate.cmake \
    tools/sbom/build/sbom-with-sde.cmake \
    tools/sbom/build/sbom.cmake \
    tools/sbom/build/sbom.mk \
    tools/sbom/build/uninstall-sbom.cmake \
    tools/sbom/frontends/compdb_sbom.py \
    tools/sbom/frontends/iar_sbom.py \
    tools/sbom/frontends/included_sources.py \
    tools/sbom/frontends/zephyr_sbom.py
