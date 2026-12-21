#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Fail on library, test server or test source drift between CMake and
# autoconf, Zephyr module sources that differ from the library set, vendored
# tools/sbom files missing from EXTRA_DIST, or a version or shared library
# version mismatch.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

indent() {
    while IFS= read -r line; do printf '  %s\n' "$line"; done
}

# extract_lib <build-file>: sorted-unique src/*.c references.
extract_lib() {
    grep -oE 'src/[A-Za-z0-9_/]+\.c' "$1" | sort -u
}

# extract_var <build-file> <variable>: src/*.c the variable is set or appended
# to, as set()/list(APPEND) in CMake or =/+= in automake.
extract_var() {
    awk -v n="$2" '
        $0 ~ "^ *(set\\(|list\\(APPEND )" n "([ )]|$)" {
            blk = "cmake"
        }
        $0 ~ "^" n " *[+]?=" { blk = "am" }
        blk { print }
        blk == "cmake" && /\)/ { blk = "" }
        blk == "am" && !/\\$/ { blk = "" }
    ' "$1" | grep -oE 'src/[A-Za-z0-9_/]+\.c' | sort -u || true
}

# extract_tests_am <Makefile.am>: test sources with the tests/ prefix stripped.
extract_tests_am() {
    grep -oE 'tests/(unit|integration)/[A-Za-z0-9_]+\.c' "$1" \
        | sed 's|^tests/||' | sort -u
}

# extract_tests_cmake <tests/CMakeLists.txt>: test sources, same form.
extract_tests_cmake() {
    grep -oE '(unit|integration)/[A-Za-z0-9_]+\.c' "$1" | sort -u
}

status=0

# compare <what> <set-a> <name-a> <set-b> <name-b>: report either-side drift.
compare() {
    local what="$1" a="$2" na="$3" b="$4" nb="$5"
    local only_a only_b
    only_a="$(comm -23 <(printf '%s\n' "$a") <(printf '%s\n' "$b"))"
    only_b="$(comm -13 <(printf '%s\n' "$a") <(printf '%s\n' "$b"))"
    if [ -n "$only_a" ]; then
        echo "ERROR: $what in $na but MISSING from $nb:"
        printf '%s\n' "$only_a" | indent
        status=1
    fi
    if [ -n "$only_b" ]; then
        echo "ERROR: $what in $nb but MISSING from $na:"
        printf '%s\n' "$only_b" | indent
        status=1
    fi
}

# check_var <file> <variable> <set>: fail when a source list is not found.
check_var() {
    if [ -z "$3" ]; then
        echo "ERROR: no src/*.c found in $2 in $1"
        status=1
    fi
}

cmake_srcs="$(extract_var "$ROOT/CMakeLists.txt" WOLFCERT_SOURCES)"
am_srcs="$(extract_var "$ROOT/Makefile.am" libwolfcert_core_la_SOURCES)"
check_var CMakeLists.txt WOLFCERT_SOURCES "$cmake_srcs"
check_var Makefile.am libwolfcert_core_la_SOURCES "$am_srcs"
compare "library sources" \
    "$cmake_srcs" CMakeLists.txt "$am_srcs" Makefile.am

cmake_server="$(extract_var "$ROOT/CMakeLists.txt" WOLFCERT_SERVER_SOURCES)"
am_server="$(extract_var "$ROOT/Makefile.am" libwolfcert_testserver_la_SOURCES)"
check_var CMakeLists.txt WOLFCERT_SERVER_SOURCES "$cmake_server"
check_var Makefile.am libwolfcert_testserver_la_SOURCES "$am_server"
compare "test server sources" \
    "$cmake_server" CMakeLists.txt "$am_server" Makefile.am

zephyr_srcs="$(extract_lib "$ROOT/zephyr/CMakeLists.txt")"
compare "library sources" \
    "$cmake_srcs" CMakeLists.txt "$zephyr_srcs" zephyr/CMakeLists.txt

cmake_tests="$(extract_tests_cmake "$ROOT/tests/CMakeLists.txt")"
am_tests="$(extract_tests_am "$ROOT/Makefile.am")"
compare "test sources" \
    "$cmake_tests" tests/CMakeLists.txt "$am_tests" Makefile.am

if [ -e "$ROOT/.git" ]; then
    sbom_git="$(git -C "$ROOT" ls-files tools/sbom | sort -u)"
    sbom_dist="$(grep -oE 'tools/sbom/[A-Za-z0-9_./-]+' "$ROOT/Makefile.am" \
        | sort -u)"
    compare "vendored files" \
        "$sbom_git" "git ls-files tools/sbom" "$sbom_dist" Makefile.am
fi

# The SBOM takes the version from AC_INIT, project() or version.h.
am_ver="$(sed -n 's/^AC_INIT(\[wolfCert\], *\[\([^]]*\)\].*/\1/p' "$ROOT/configure.ac")"
cmake_ver="$(sed -n '/^project(wolfCert/,/)/s/^ *VERSION \([0-9.]*\).*/\1/p' \
    "$ROOT/CMakeLists.txt")"
hdr_ver="$(sed -n 's/^#define WOLFCERT_VERSION_STRING "\(.*\)"/\1/p' \
    "$ROOT/wolfcert/version.h")"
if [ -z "$am_ver" ] || [ "$am_ver" != "$cmake_ver" ] || \
   [ "$am_ver" != "$hdr_ver" ]; then
    echo "ERROR: version mismatch: configure.ac '$am_ver'," \
         "CMakeLists.txt '$cmake_ver', wolfcert/version.h '$hdr_ver'"
    status=1
fi

hex="$(sed -n 's/^#define WOLFCERT_VERSION_HEX \(0x[0-9A-Fa-f]*\)$/\1/p' \
    "$ROOT/wolfcert/version.h")"
if [[ "$hdr_ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    IFS=. read -r v_maj v_min v_pat <<<"$hdr_ver"
    hex_want="$(printf '0x%02d%03d%03d' "$((10#$v_maj))" "$((10#$v_min))" \
        "$((10#$v_pat))")"
else
    hex_want="not MAJOR.MINOR.PATCH"
fi
if [ "$hex" != "$hex_want" ]; then
    echo "ERROR: wolfcert/version.h WOLFCERT_VERSION_HEX ${hex:-?} does not"\
         "match WOLFCERT_VERSION_STRING '$hdr_ver' ($hex_want)"
    status=1
fi

hdr_parts=""
for part in MAJOR MINOR PATCH; do
    hdr_parts="$hdr_parts.$(sed -n "s/^#define WOLFCERT_VERSION_$part \([0-9]*\)$/\1/p" \
        "$ROOT/wolfcert/version.h")"
done
hdr_parts="${hdr_parts#.}"
if [ "$hdr_parts" != "$hdr_ver" ]; then
    echo "ERROR: wolfcert/version.h MAJOR.MINOR.PATCH $hdr_parts does not"\
         "match WOLFCERT_VERSION_STRING '$hdr_ver'"
    status=1
fi

# Libtool's -version-info C:R:A installs libwolfcert.so.<C-A>.<A>.<R>.
lt="$(sed -n 's/.*-version-info \([0-9]*:[0-9]*:[0-9]*\).*/\1/p' "$ROOT/Makefile.am")"
IFS=: read -r lt_c lt_r lt_a <<<"$lt"
lt_so=$((lt_c - lt_a))
lt_ver="$lt_so.$lt_a.$lt_r"
props="$(sed -n '/^set_target_properties(wolfcert PROPERTIES/,/)/p' \
    "$ROOT/CMakeLists.txt")"
cm_ver="$(sed -n 's/^ *VERSION *\([^ ]*\)$/\1/p' <<<"$props")"
cm_so="$(sed -n 's/^ *SOVERSION *\([^ ]*\)$/\1/p' <<<"$props")"
if [ -z "$lt" ] || [ "$cm_ver" != "$lt_ver" ] || [ "$cm_so" != "$lt_so" ]; then
    echo "ERROR: CMakeLists.txt VERSION ${cm_ver:-?} SOVERSION ${cm_so:-?} does"\
         "not match Makefile.am -version-info ${lt:-?}"
    status=1
fi

# On macOS libtool sets compatibility_version C+1 and current_version C+1.R.
cm_compat="$(sed -n 's/^ *MACHO_COMPATIBILITY_VERSION *\([^ ]*\)$/\1/p' <<<"$props")"
cm_cur="$(sed -n 's/^ *MACHO_CURRENT_VERSION *\([^ ]*\)$/\1/p' <<<"$props")"
if [ "$cm_compat" != "$((lt_c + 1))" ] || \
   [ "$cm_cur" != "$((lt_c + 1)).$lt_r" ]; then
    echo "ERROR: CMakeLists.txt MACHO_COMPATIBILITY_VERSION ${cm_compat:-?}"\
         "MACHO_CURRENT_VERSION ${cm_cur:-?} do not match Makefile.am"\
         "-version-info ${lt:-?}"
    status=1
fi

if [ "$status" -eq 0 ]; then
    n_lib="$(echo "$cmake_srcs" | wc -l | tr -d ' ')"
    n_srv="$(echo "$cmake_server" | wc -l | tr -d ' ')"
    n_test="$(echo "$cmake_tests" | wc -l | tr -d ' ')"
    echo "build-system parity OK: $n_lib library sources, also in the Zephyr"\
         "module, $n_srv test server sources, $n_test test sources, the"\
         "version ($am_ver) and the library version $lt_ver match."
fi
exit "$status"
