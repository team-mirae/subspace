#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Local test runner (replaces automatic CI for now).
#
#   scripts/test.sh quick    policy checks, vet, unit tests (root + core/xref)
#   scripts/test.sh full     quick + race detector (in Docker too, for the
#                            code only Linux builds), short fuzzing of every
#                            target, kernel WireGuard interop (Docker), OpenSSH
#                            certificate interop (Docker), mesh and NAT/relay
#                            end to end (Docker), browser e2e
#
# Environment: FUZZTIME (default 20s per target).
set -eu
cd "$(dirname "$0")/.."
MODE=${1:-quick}
FUZZTIME=${FUZZTIME:-20s}
export CGO_ENABLED=0

log() { printf '\n=== %s\n' "$*"; }
pass=""
note() { pass="$pass\n  ok  $*"; }
# filtered PATTERN CMD...: run CMD, show only the lines matching PATTERN, and
# fail the whole run if CMD fails (sh has no pipefail, so no plain pipes).
filtered() {
	pat=$1; shift
	out_f=$(mktemp)
	if "$@" >"$out_f" 2>&1; then
		grep -E "$pat" "$out_f" || true; rm -f "$out_f"
	else
		grep -E "$pat" "$out_f" || true; echo "--- last 40 lines"; tail -40 "$out_f"; rm -f "$out_f"
		echo "FAIL: $*"; exit 1
	fi
}

quick() {
	log "policy checks"
	./scripts/check.sh
	log "vet"
	go vet ./...
	(cd core/xref && go vet ./...)
	log "unit tests"
	go test -count=1 ./...
	log "ciphers: the Go code that assembly stands in for, and the amd64 assembly"
	go test -count=1 -tags purego ./core/crypto/chacha20 ./core/crypto/chacha20poly1305
	GOARCH=amd64 go vet ./core/crypto/chacha20 ./core/crypto/internal/registers
	GOARCH=arm64 go vet ./core/crypto/chacha20 ./core/crypto/internal/registers
	# An Apple silicon Mac runs amd64 test binaries under Rosetta, where it is installed.
	if [ "$(uname -s)/$(uname -m)" = Darwin/arm64 ] && arch -x86_64 /usr/bin/true 2>/dev/null; then
		GOARCH=amd64 go test -count=1 ./core/crypto/chacha20 ./core/crypto/chacha20poly1305 ./core/crypto/poly1305
	fi
	log "core/xref (wireguard-go interop, fuzz seeds)"
	(cd core/xref && go test -count=1 ./...)
	note "quick: policy, vet, unit tests, wireguard-go interop"
}

fuzz() {
	log "fuzzing every target for $FUZZTIME (in parallel)"
	tmp=$(mktemp -d)
	pids=""
	# Without -fuzzminimizetime 0, go test spends up to a minute on making each
	# input that reaches new code smaller, and that counts as fuzzing time: a
	# short run would try little else.
	run() { # dir target pkg
		name=$(echo "$2_${3#github.com/team-mirae/subspace/}" | tr '/.' '__')
		(cd "$1" && go test -run '^$' -fuzz "^$2\$" -fuzztime "$FUZZTIME" -fuzzminimizetime 0 -parallel 2 "$3" >"$tmp/$name.log" 2>&1 \
			&& echo ok >"$tmp/$name.ok") &
		pids="$pids $!"
	}
	# Every Fuzz function in both modules: go test -list prints a package's
	# matching names, then "ok <import path> <time>".
	found() { # dir
		list_f=$(mktemp)
		(cd "$1" && go test -list '^Fuzz' ./...) >"$list_f" 2>&1 || { cat "$list_f" >&2; rm -f "$list_f"; echo "FAIL: go test -list in $1" >&2; exit 1; }
		awk -v d="$1" '/^Fuzz/ { n[++c] = $1; next } /^ok/ { for (i = 1; i <= c; i++) print d, n[i], $2; c = 0 }' "$list_f"
		rm -f "$list_f"
	}
	targets=$(found .; found core/xref)
	count=$(printf '%s\n' "$targets" | grep -c .)
	# A Fuzz function the list missed (a build tag, a package that failed to
	# list) would silently never run.
	declared=$(git ls-files '*_test.go' | xargs grep -h '^func Fuzz' | wc -l | tr -d ' ')
	[ "$count" -eq "$declared" ] || { echo "FAIL: $declared Fuzz functions declared, $count found by go test -list"; exit 1; }
	while read -r dir target pkg; do
		run "$dir" "$target" "$pkg"
	done <<EOF
$targets
EOF
	for p in $pids; do wait "$p" || true; done
	failed=0
	for f in "$tmp"/*.log; do
		n=$(basename "$f" .log)
		if [ -f "$tmp/$n.ok" ]; then
			printf '  %-45s %s\n' "$n" "$(grep -o 'execs: [0-9]*' "$f" | tail -1)"
		else
			echo "  FAIL $n"; tail -20 "$f"; failed=1
		fi
	done
	rm -rf "$tmp"
	[ $failed -eq 0 ] || exit 1
	note "fuzz: $count targets x $FUZZTIME"
}

full() {
	quick
	log "race detector"
	# Every package gets 20 minutes, not go test's 10: client/pq computes for
	# several under the race detector, more on a slow or busy machine.
	CGO_ENABLED=1 go test -count=1 -race -timeout 20m ./...
	note "race detector"
	log "race detector for the code that only Linux builds (Docker)"
	filtered '^(race:|--- FAIL|FAIL|ok|WARNING: DATA RACE)' test/race/run.sh
	note "race detector, Linux code (Docker)"
	fuzz
	log "kernel WireGuard interop (Docker, $(docker info --format '{{.KernelVersion}}' 2>/dev/null))"
	filtered '^==|PASS|FAIL|kernel interop' core/xref/interop/docker.sh
	note "kernel WireGuard interop (Docker)"
	log "OpenSSH certificate interop (ssh-keygen + sshd in Docker)"
	filtered 'PASS|FAIL|interop' core/sshcert/testdata/interop.sh
	note "OpenSSH certificate interop (Docker)"
	log "ACME against Pebble (Docker)"
	filtered '^(--- |ok|FAIL)' core/acme/testdata/pebble.sh
	note "ACME issuance against Pebble (TLS-ALPN-01, HTTP-01)"
	log "netlink + nftables (privileged Docker)"
	filtered '^(--- FAIL|FAIL|ok|PASS)' client/netlink/testdata/docker.sh
	note "netlink/nftables integration"
	log "nftables tables watched (privileged Docker)"
	filtered '^(--- FAIL|FAIL|ok|PASS)' client/datapath/testdata/docker.sh
	note "nftables tables put back when the ruleset is flushed"
	log "mesh: coordinator + 3 nodes (kernel and userspace) in Docker"
	filtered '^(ok |FAIL|mesh:)' test/mesh/run.sh
	note "mesh end to end: enrollment, PQ PSKs, tranche ceiling, quarantine"
	log "NAT traversal + relays: routers with real NATs, two relays, 7 nodes in Docker"
	filtered '^(ok |FAIL|nat:)' test/nat/run.sh
	note "NAT/relay end to end: direct, relayed (UDP and TLS), cap failover, tickets, denylist, relay -> direct upgrade"
	log "routes and their order: five nodes on a LAN and a cable, one on v0.6.0 (Docker)"
	filtered '^(ok |FAIL|paths:)' test/paths/run.sh
	note "routes end to end: listed, tested, ordered; a cut cable; an older peer"
	log "browser e2e (headless Chromium, virtual authenticator)"
	master/web/e2e/run.sh
	note "browser e2e"
}

case $MODE in
quick) quick ;;
full) full ;;
*) echo "usage: $0 quick|full" >&2; exit 2 ;;
esac
printf "\nAll passed:$pass\n"
