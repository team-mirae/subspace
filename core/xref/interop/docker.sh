#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Runs kernel.sh in a privileged Debian container (the Docker VM's kernel
# provides the wireguard module). Usage: core/xref/interop/docker.sh
set -eu
cd "$(dirname "$0")/.."
arch=$(docker info --format '{{.Architecture}}')
case $arch in aarch64|arm64) goarch=arm64 ;; x86_64|amd64) goarch=amd64 ;; *) echo "unsupported $arch"; exit 1 ;; esac
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -o "$out/wgpeer" ./cmd/wgpeer
cp interop/kernel.sh "$out/"
docker run --rm --privileged -v "$out:/w:ro" debian:13-slim sh -c '
	apt-get update -qq >/dev/null &&
	apt-get install -y -qq iproute2 wireguard-tools iputils-ping >/dev/null 2>&1 &&
	/w/kernel.sh /w/wgpeer'
