#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Repository policy checks (docs/spec.md §0a, §1):
#   1. go.mod has no require / replace lines (zero dependencies)
#   2. every non-stdlib import is inside this module
#   3. dependency direction: core imports no component, and the components
#      (client, master, relay, midway, and server until it is
#      removed) never import each other
#   4. only core/crypto names public-key algorithms in the new components
#      (master, midway, core/crypto/suite callers): they use core/crypto/suite
#   5. every .go file starts with the SPDX header
#   6. gofmt clean
#   7. code that ships (not _test.go) keeps TLS verification on, sets a TLS
#      MinVersion of 1.3 (1.2 where it must), leaves TLS's key exchange to Go
#      and imports unsafe only where listed
#   8. there is assembly only where listed, and what only tests may import
#      (the plain ciphers they compare with, the look at the registers) is in
#      no binary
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
COMPONENTS="client master relay midway server"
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

# Guard-rails for code that ships; tests may skip verification or poke at
# internals. Every tls.Config literal names its MinVersion: TLS 1.3, or 1.2
# in TLS12_OK (browsers, arbitrary upstreams). Only SKIPVERIFY_OK turns
# standard certificate verification off (and must verify in VerifyConnection
# instead), and only UNSAFE_OK imports unsafe (syscall structures, the alias
# check, the monotonic clock, the timer that tells of the wall clock's jumps).
# core/udpio/mmsg_linux.go is recvmmsg and sendmmsg, which package syscall
# has no functions for: message headers, and addresses in the kernel's form.
# Shrink these lists; grow them only with a reason in the file.
TLS12_OK='midway/cmd/midway/main.go midway/gate/proxy.go'
SKIPVERIFY_OK='midway/gate/proxy.go'
UNSAFE_OK='client/daemon/peercred_darwin.go client/datapath/clockset_linux.go client/tun/tun_darwin.go client/tun/tun_linux.go
core/crypto/internal/alias/alias.go core/udpio/mmsg_linux.go core/wireguard/clock_linux.go master/hostctl/peercred_darwin.go'
listed() { # $1 = file, $2 = list
	for ok in $2; do [ "$1" = "$ok" ] && return 0; done
	return 1
}
for f in $(git ls-files --cached --others --exclude-standard '*.go' | grep -v '_test\.go$'); do
	if grep -q 'InsecureSkipVerify' "$f" && ! listed "$f" "$SKIPVERIFY_OK"; then
		err "$f: InsecureSkipVerify outside SKIPVERIFY_OK"
	fi
	if grep -Eq '^[[:space:]]*(import[[:space:]]+)?(_[[:space:]]+)?"unsafe"' "$f" && ! listed "$f" "$UNSAFE_OK"; then
		err "$f: imports unsafe outside UNSAFE_OK"
	fi
	if grep -Eq 'tls\.Version(SSL30|TLS10|TLS11)\b' "$f"; then
		err "$f: a TLS version below 1.2"
	fi
	if grep -q 'tls\.VersionTLS12' "$f" && ! listed "$f" "$TLS12_OK"; then
		err "$f: TLS 1.2 outside TLS12_OK"
	fi
	# A tls.Config literal, followed to its closing brace, must set MinVersion.
	nomin=$(awk '
		!inlit && (i = index($0, "tls.Config{")) {
			inlit = 1; depth = 0; body = ""; at = FNR; $0 = substr($0, i + length("tls.Config"))
		}
		inlit {
			for (j = 1; j <= length($0); j++) {
				ch = substr($0, j, 1); body = body ch
				if (ch == "{") depth++
				else if (ch == "}" && --depth == 0) {
					if (body !~ /MinVersion/) print at
					inlit = 0; break
				}
			}
		}' "$f")
	for at in $nomin; do err "$f:$at: tls.Config without MinVersion"; done
done

# Which key exchanges TLS offers is left to Go, which puts the hybrid with
# ML-KEM-768 first: what somebody records today stays closed to a quantum
# computer later. A list of our own would miss what Go adds, and the settings
# below take the hybrids away (in go.mod, in a //go:debug line, or as GODEBUG
# in a unit, a script or an image). So does an older Go's default as a whole
# (godebug default=go1.23), so there is no such line at all.
hit=$(git ls-files --cached --others --exclude-standard | grep -v -e '_test\.go$' -e '\.md$' -e '^scripts/check\.sh$' |
	xargs grep -lE 'CurvePreferences|tls(secp)?mlkem|^godebug|^//go:debug' || true)
[ -z "$hit" ] || err "TLS key exchanges named or turned off in:
$hit"

# Assembly is outside what the compiler, the race detector and most reviewers
# can check, so each file is listed here: only functions on fixed-size arrays
# with no branch on data, that a Go implementation computes too (build tag
# purego) and tests compare with it. The two in internal/registers are in no
# binary: with them a test sees that the others leave no key in the registers
# or on the stack. No objects and no C.
ASM_OK='core/crypto/chacha20/wide_arm64.s core/crypto/chacha20/wide_amd64.s
core/crypto/internal/registers/read_arm64.s core/crypto/internal/registers/read_amd64.s'
for f in $(git ls-files --cached --others --exclude-standard '*.s' '*.S' '*.c' '*.h' '*.syso' '*.a' '*.o'); do
	listed "$f" "$ASM_OK" || err "$f: assembly, C or an object outside ASM_OK"
	head -n 1 "$f" | grep -qx '// SPDX-License-Identifier: BSD-2-Clause' || err "missing SPDX header: $f"
done
for p in reference registers; do
	hit=$(go list -f '{{.ImportPath}}: {{join .Imports " "}}' ./... | grep " $MOD/core/crypto/internal/$p\( \|\$\)" || true)
	[ -z "$hit" ] || err "core/crypto/internal/$p is for tests only:
$hit"
done

unformatted=$(gofmt -l $(git ls-files --cached --others --exclude-standard '*.go'))
[ -z "$unformatted" ] || err "gofmt needed:
$unformatted"

[ "$fail" -eq 0 ] && echo "policy checks: ok"
exit "$fail"
