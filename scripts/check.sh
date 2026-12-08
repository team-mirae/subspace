#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Repository policy checks (docs/spec.md §0a, §1):
#   1. go.mod has no require / replace lines (zero dependencies)
#   2. every non-stdlib import is inside this module
#   3. dependency direction: core imports no component, and the components
#      (client, master, relay, midway, and server, zeropoint until they are
#      removed) never import each other
#   4. only core/crypto names public-key algorithms in the new components
#      (master, midway, core/crypto/suite callers): they use core/crypto/suite
#   5. every .go file starts with the SPDX header
#   6. gofmt clean
set -eu
cd "$(dirname "$0")/.."
MOD=github.com/team-mirae/subspace
fail=0
err() { echo "FAIL: $*" >&2; fail=1; }

go list ./... >/dev/null || { echo "FAIL: packages do not load (see go list error above)" >&2; exit 1; }

if grep -Eq '^[[:space:]]*(require|replace)([[:space:]]|\()' go.mod; then
	err "go.mod must have no require or replace lines"
fi

ext=$(go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./... | grep -v "^$MOD\(/\|\$\)" || true)
[ -z "$ext" ] || err "third-party imports found:
$ext"

check_layer() { # $1 = folder, $2.. = forbidden folders
	src=$1; shift
	pkgs=$(go list "./$src/..." 2>/dev/null || true)
	[ -n "$pkgs" ] || return 0
	deps=$(go list -deps -f '{{.ImportPath}}' $pkgs)
	for bad in "$@"; do
		hit=$(echo "$deps" | grep "^$MOD/$bad\(/\|\$\)" || true)
		[ -z "$hit" ] || err "$src must not import $bad:
$hit"
	done
}
COMPONENTS="client master relay midway server zeropoint"
check_layer core $COMPONENTS
for c in $COMPONENTS; do
	check_layer "$c" $(echo "$COMPONENTS" | tr ' ' '\n' | grep -vx "$c")
done

# New components reach public-key crypto only through core/crypto/suite.
# ALGO_OK lists the packages that may still name algorithms: those that speak
# external formats (X.509 for TLS and ACME, OpenSSH certificates, WebAuthn)
# and code carried over from server/ that is still being moved to the suite.
# Shrink it; never grow it without a format reason.
ALGOS='crypto/(mlkem|mldsa|ecdh|ecdsa|ed25519|rsa|elliptic|hpke|dsa)'
ALGO_OK='master/auth master/ca master/coord'
for c in master midway; do
	pkgs=$(go list "./$c/..." 2>/dev/null || true)
	[ -n "$pkgs" ] || continue
	for ok in $ALGO_OK; do pkgs=$(echo "$pkgs" | grep -vx "$MOD/$ok" || true); done
	[ -n "$pkgs" ] || continue
	hit=$(go list -f '{{.ImportPath}}: {{join .Imports " "}}' $pkgs | grep -E " $ALGOS( |\$)" || true)
	[ -z "$hit" ] || err "$c must use core/crypto/suite, not algorithm packages:
$hit"
done

for f in $(git ls-files --cached --others --exclude-standard '*.go'); do
	head -n 1 "$f" | grep -qx '// SPDX-License-Identifier: BSD-2-Clause' || err "missing SPDX header: $f"
done

unformatted=$(gofmt -l $(git ls-files --cached --others --exclude-standard '*.go'))
[ -z "$unformatted" ] || err "gofmt needed:
$unformatted"

[ "$fail" -eq 0 ] && echo "policy checks: ok"
exit "$fail"
