#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Local test runner (replaces automatic CI for now).
#
#   scripts/test.sh quick    policy checks, vet, unit tests (root + core/xref)
#   scripts/test.sh full     quick + race detector, short fuzzing of every
#                            target, kernel WireGuard interop (Docker), OpenSSH
#                            certificate interop (Docker), mesh and NAT/relay
#                            end to end (Docker), browser e2e
#   scripts/test.sh remote   cross-compiled test binaries on the other hosts:
#                            mini-companion (Amazon Linux 2023 arm64: unit tests
#                            + native kernel WireGuard interop) and public
#                            (Rocky Linux x86_64: unit tests)
#   scripts/test.sh all      full + remote
#
# Environment: FUZZTIME (default 20s per target), COMPANION (ssh host,
# default mini-companion), PUBLIC (ssh host, default public).
#
# Everything is built on this machine; remote hosts only receive binaries
# and test data in a directory made there by mktemp -d, private to the user
# that runs them, and removed afterwards.
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
MODE=${1:-quick}
FUZZTIME=${FUZZTIME:-20s}
COMPANION=${COMPANION:-mini-companion}
PUBLIC=${PUBLIC:-public}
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
	run() { # dir target pkg
		name=$(echo "$2_${3#github.com/team-mirae/subspace/}" | tr '/.' '__')
		(cd "$1" && go test -run '^$' -fuzz "^$2\$" -fuzztime "$FUZZTIME" -parallel 2 "$3" >"$tmp/$name.log" 2>&1 \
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
	log "browser e2e (headless Chromium, virtual authenticator)"
	master/web/e2e/run.sh
	note "browser e2e"
}

# build_tests GOARCH OUTDIR: test binaries for every root package with tests,
# placed next to a copy of the sources they read (testdata), plus wgpeer.
build_tests() {
	arch=$1 out=$2
	mkdir -p "$out/src"
	git ls-files -z | grep -zv "^master/web/e2e/" | COPYFILE_DISABLE=1 xargs -0 tar --no-xattrs -cf - | tar -xf - -C "$out/src"
	for pkg in $(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.Dir}}{{end}}' ./...); do
		rel=${pkg#"$ROOT"/}
		GOOS=linux GOARCH=$arch go test -c -o "$out/src/$rel/pkg.test" "./$rel"
	done
	(cd core/xref && GOOS=linux GOARCH=$arch go build -o "$out/wgpeer" ./cmd/wgpeer)
	cp core/xref/interop/kernel.sh "$out/"
}

# remote_unpack is what the remote host runs to receive the tests (a tarball
# on standard input): it makes the work directory with mktemp -d and prints
# its name. The directory used to be /tmp/subspace-test-<pid of this script>,
# made with mkdir -p: a name another user of that host could create first
# and so own, along with the files that sudo then runs from it (findings
# round 3, #77).
remote_unpack='umask 077 && d=$(mktemp -d /tmp/subspace-test.XXXXXXXXXX) && tar -xzf - -C "$d" && echo "$d"'

# remote_dir_ok NAME: NAME, which came back from the remote host and goes
# into the commands sent there next, is what mktemp made of the template in
# remote_unpack and nothing else.
remote_dir_ok() {
	case $1 in
	/tmp/subspace-test.*[!A-Za-z0-9]*) return 1 ;;
	/tmp/subspace-test.??????????) return 0 ;;
	esac
	return 1
}

# remote_run DIR EXTRA prints what the remote host runs in work directory
# DIR: a check that the directory is this user's alone, before anything in
# it is run (by sudo least of all); every test binary; EXTRA; and the
# removal of the directory, whatever happened.
remote_run() {
	cat <<EOF
set -e
trap 'rm -rf $1' EXIT
if [ ! -d $1 ] || [ -L $1 ] || [ ! -O $1 ] || [ "\$(stat -c %a $1)" != 700 ]; then
	echo "remote: $1 is not a private directory of \$(id -un); nothing was run" >&2
	trap - EXIT
	exit 1
fi
cd $1/src; uname -srm
fail=0
for t in \$(find . -name pkg.test | sort); do
	d=\$(dirname \$t)
	if (cd \$d && ./pkg.test -test.count=1 >$1/test.out 2>&1); then
		echo "  ok    \${d#./}"
	else
		echo "  FAIL  \${d#./}"; tail -30 $1/test.out; fail=1
	fi
done
$2
exit \$fail
EOF
}

# run_remote HOST GOARCH EXTRA: copy, run every test binary, run EXTRA (where
# @DIR@ is the remote work directory), clean up.
run_remote() {
	host=$1 arch=$2 extra=$3
	log "remote: $host (linux/$arch)"
	out=$(mktemp -d)
	build_tests "$arch" "$out"
	dir=$(COPYFILE_DISABLE=1 tar --no-xattrs -C "$out" -czf - . | ssh -o BatchMode=yes "$host" "$remote_unpack")
	rm -rf "$out"
	remote_dir_ok "$dir" || { echo "FAIL: $host returned an unexpected work directory: '$dir'"; exit 1; }
	extra=$(printf '%s' "$extra" | sed "s|@DIR@|$dir|g")
	ssh -o BatchMode=yes "$host" "$(remote_run "$dir" "$extra")"
	note "remote $host (linux/$arch): unit tests${extra:+ + extra}"
}

remote() {
	# Native kernel WireGuard on Amazon Linux 2023 needs wg(8) for the kernel
	# side of the test; it is installed once if missing (dnf, small package).
	run_remote "$COMPANION" arm64 "
		command -v wg >/dev/null || sudo dnf install -y -q wireguard-tools >/dev/null
		echo '  kernel WireGuard interop (native):'
		sudo @DIR@/kernel.sh @DIR@/wgpeer 2>&1 | grep -E '^==|PASS: |kernel interop' | sed 's/^/    /'"
	run_remote "$PUBLIC" amd64 ""
}

case $MODE in
quick) quick ;;
full) full ;;
remote) remote ;;
all) full; remote ;;
*) echo "usage: $0 quick|full|remote|all" >&2; exit 2 ;;
esac
printf "\nAll passed:$pass\n"
