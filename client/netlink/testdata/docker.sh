#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Runs the client/netlink kernel integration tests in a privileged Debian
# container (Docker Desktop's VM kernel provides wireguard, nf_tables and
# nf_conntrack). ip(8), wg(8) and nft(8) are installed only to cross-check
# what the library configured; the library itself never runs them.
#
# Usage: client/netlink/testdata/docker.sh [test binary flags]
#   e.g. client/netlink/testdata/docker.sh -test.run=NFTables
#
# The test binary is cross-compiled here; the container is removed
# afterwards (--rm) and all test objects live in its own network namespace.
set -eu
cd "$(dirname "$0")/.."
arch=$(docker info --format '{{.Architecture}}')
case $arch in aarch64|arm64) goarch=arm64 ;; x86_64|amd64) goarch=amd64 ;; *) echo "unsupported $arch"; exit 1 ;; esac
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go test -c -o "$out/netlink.test" .
echo "== kernel $(docker info --format '{{.KernelVersion}}') linux/$goarch"
docker run --rm --privileged -v "$out:/w:ro" debian:13-slim sh -c '
	apt-get update -qq >/dev/null &&
	apt-get install -y -qq iproute2 wireguard-tools nftables iputils-ping >/dev/null 2>&1 &&
	echo "== $(nft --version), $(wg --version | cut -d" " -f1-2), $(ip -V)" &&
	cd /tmp && NETLINK_ROOT=1 /w/netlink.test -test.v -test.count=1 "$@"' sh "$@"
