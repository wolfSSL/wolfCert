#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Check the symbols a shared libwolfcert exports against its declarations.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

usage() {
    cat >&2 <<USAGE
usage: $0 [--exact] <dir>

<dir> holds libwolfcert.so or libwolfcert.dylib. Fails on an export that no
WOLFCERT_API or WOLFCERT_TEST_VIS declaration names, or no wolfcert_init.

--exact is for a tests-off build with every wolfCert and wolfSSL feature on
(wolfSSL's full config): the exports must be exactly the wolfcert_*
functions wolfcert/*.h declares, all WOLFCERT_API.
USAGE
    exit 2
}

exact=0
if [ "${1:-}" = "--exact" ]; then
    exact=1
    shift
fi
[ $# -eq 1 ] || usage

# GNU ld's own symbols, x86_64 and Arm.
ld_syms='_init|_fini|_edata|_end|__end__|__bss_start(__)?|_?_bss_end__'

if [ -f "$1/libwolfcert.so" ]; then
    exported="$(nm -D --defined-only "$1/libwolfcert.so" \
        | awk 'NF == 3 {print $3}' | { grep -vxE "$ld_syms" || true; } \
        | sort -u)"
elif [ -f "$1/libwolfcert.dylib" ]; then
    exported="$(nm -gU "$1/libwolfcert.dylib" | awk 'NF == 3 {print $3}' \
        | sed 's/^_//' | sort -u)"
else
    echo "no libwolfcert.so or libwolfcert.dylib in $1" >&2
    exit 1
fi

# code <dir>: <dir>'s C files on one line, minus comments and # lines.
code() {
    find "$ROOT/$1" -name '*.[ch]' -exec cat {} + \
        | perl -0pe 's{/\*.*?\*/}{}gs; s{\\\n}{ }g' \
        | { grep -v '^[[:space:]]*#' || true; } | tr '\n' ' '
}

# names <regex>: the last identifier of each match on stdin.
names() {
    { grep -oE "$1" || true; } \
        | sed -E 's/[[:space:]]*[;(]$//; s/.*[^A-Za-z0-9_]//' | sort -u
}

api="$(code wolfcert | names 'WOLFCERT_API[^;{(]*[;(]')"
if [ "$exact" -eq 1 ]; then
    allowed="$api"
    expected="$(printf '%s\n%s\n' "$api" \
        "$(code wolfcert | names 'wolfcert_[A-Za-z0-9_]+[[:space:]]*\(')" \
        | sort -u)"
else
    allowed="$(printf '%s\n%s\n' "$api" \
        "$(code src | names 'WOLFCERT_TEST_VIS[^;{(]*[;(]')" | sort -u)"
fi

if ! grep -qx 'wolfcert_init' <<<"$exported"; then
    echo "libwolfcert does not export wolfcert_init" >&2
    exit 1
fi

rc=0
extra="$(comm -23 <(echo "$exported") <(echo "$allowed"))"
if [ -n "$extra" ]; then
    echo "libwolfcert exports undeclared symbols:" >&2
    sed 's/^/  /' <<<"$extra" >&2
    rc=1
fi
if [ "$exact" -eq 1 ]; then
    missing="$(comm -13 <(echo "$exported") <(echo "$expected"))"
    if [ -n "$missing" ]; then
        echo "libwolfcert does not export these public functions:" >&2
        sed 's/^/  /' <<<"$missing" >&2
        rc=1
    fi
fi
if [ "$rc" -eq 0 ]; then
    count="$(wc -l <<<"$exported" | tr -d ' ')"
    echo "OK: $count exported symbols, all declared"
fi
exit "$rc"
