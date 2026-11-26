#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Builds release binaries (static, CGO_ENABLED=0, reproducible -trimpath)
# into dist/ with SHA256SUMS. macOS binaries are unsigned here; signing and
# notarization happen on the owner's Mac (spec §1a, scripts/release-macos.sh).
# Usage: scripts/release.sh [version]
set -eu
cd "$(dirname "$0")/.."
version=${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
rm -rf dist && mkdir -p dist
for target in linux/amd64 linux/arm64 darwin/arm64; do
	os=${target%/*} arch=${target#*/}
	out=dist/${os}_${arch}
	mkdir -p "$out"
	for cmd in client/cmd/subspace server/cmd/hyperspace relay/cmd/relay zeropoint/cmd/zeropoint; do
		# coordinator, relay and gate are Linux-only
		[ "$os" = darwin ] && [ "$cmd" != client/cmd/subspace ] && continue
		CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
			-ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=$version" \
			-o "$out/$(basename $cmd)" "./$cmd"
	done
done
(cd dist && find . -type f ! -name SHA256SUMS | sort | xargs shasum -a 256 > SHA256SUMS)
echo "built $version:"
cat dist/SHA256SUMS
