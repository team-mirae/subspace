#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Runs the client/datapath tests that need the Linux kernel in a privileged
# Debian container, like client/netlink/testdata/docker.sh: the tables are
# put back when nft(8) flushes the ruleset, the guard follows the host's
# bridges, and a jump of the wall clock is seen (one of a nanosecond,
# forward).
#
# Usage: client/datapath/testdata/docker.sh [test binary flags]
#
# The test binary is cross-compiled here; the container is removed
# afterwards (--rm) and all test objects live in its own network namespace.
set -eu
cd "$(dirname "$0")/.."
arch=$(docker info --format '{{.Architecture}}')
case $arch in aarch64|arm64) goarch=arm64 ;; x86_64|amd64) goarch=amd64 ;; *) echo "unsupported $arch"; exit 1 ;; esac
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go test -c -o "$out/datapath.test" .
echo "== kernel $(docker info --format '{{.KernelVersion}}') linux/$goarch"
docker run --rm --privileged -v "$out:/w:ro" debian:13-slim sh -c '
	apt-get update -qq >/dev/null &&
	apt-get install -y -qq nftables iproute2 >/dev/null 2>&1 &&
	cd /tmp && DATAPATH_ROOT=1 /w/datapath.test -test.v -test.count=1 -test.run=TestRoot "$@"' sh "$@"
