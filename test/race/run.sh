#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# The race detector for the code that only Linux builds: batches of datagrams
# (core/udpio), netlink, the kernel datapath, the TUN device, clocks. On a Mac
# "go test -race ./..." never compiles it. Tested are the packages with such
# files, and those that do their network I/O through core/udpio, or the ones
# given.
#
# Usage: test/race/run.sh [PACKAGE...]   (Docker; nothing to do on Linux,
# where the race run of scripts/test.sh has this code)
#
# On Linux the race detector needs cgo, and cgo a C compiler. Both stay in the
# container: gcc is installed there, unless RACE_IMAGE (default debian:13-slim)
# has one. The Go toolchain in it is this machine's, built for Linux from its
# own source. The tests run as nobody, not as root.
set -eu
cd "$(dirname "$0")/../.."
if [ "$(go env GOHOSTOS)" = linux ]; then
	echo "race: nothing to do on Linux: the race run of scripts/test.sh has this code"
	exit 0
fi
image=${RACE_IMAGE:-debian:13-slim}
arch=$(docker info --format '{{.Architecture}}')
case $arch in aarch64|arm64) goarch=arm64 ;; x86_64|amd64) goarch=amd64 ;; *) echo "unsupported $arch"; exit 1 ;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ $# -eq 0 ]; then
	files='{{.ImportPath}} {{.GoFiles}} {{.TestGoFiles}} {{.XTestGoFiles}}'
	go list -f "$files" ./... >"$work/here"
	GOOS=linux go list -f "$files" ./... >"$work/linux"
	GOOS=linux go list -f '{{.ImportPath}} {{range .Imports}}{{.}} {{end}}' ./... >"$work/imports"
	# shellcheck disable=SC2046
	set -- $({
		grep -Fvx -f "$work/here" "$work/linux" | cut -d ' ' -f 1
		grep ' [^ ]*/core/udpio ' "$work/imports" | cut -d ' ' -f 1
	} | sort -u)
	[ $# -gt 0 ] || { echo "FAIL: no package has files that only Linux builds" >&2; exit 1; }
fi

echo "race: $# packages, linux/$goarch, $(go env GOVERSION), $image"
goroot=$(go env GOROOT)
mkdir -p "$work/go/bin" "$work/go/pkg/tool/linux_$goarch"
tar -C "$goroot" -cf - VERSION go.env lib src pkg/include | tar -C "$work/go" -xf -
(
	cd "$goroot/src"
	export GOOS=linux GOARCH=$goarch CGO_ENABLED=0
	go build -trimpath -o "$work/go/bin/go" cmd/go
	go build -trimpath -o "$work/go/pkg/tool/linux_$goarch/" cmd/asm cmd/cgo cmd/compile cmd/link cmd/vet
)

docker run --rm -v "$PWD:/src:ro" -v "$work/go:/go-linux:ro" -w /src "$image" sh -c '
	if ! command -v gcc >/dev/null; then
		apt-get update -qq >/dev/null &&
		apt-get install -y -qq --no-install-recommends gcc libc6-dev >/dev/null 2>&1 || { echo "FAIL: no gcc"; exit 1; }
	fi
	exec setpriv --reuid 65534 --regid 65534 --clear-groups env -i PATH=/go-linux/bin:/usr/bin:/bin HOME=/tmp \
		GOROOT=/go-linux GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-buildvcs=false GOCACHE=/tmp/cache CGO_ENABLED=1 \
		go test -count=1 -race -timeout 20m "$@"' sh "$@"
