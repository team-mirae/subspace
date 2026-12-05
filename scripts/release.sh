#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Builds release binaries (static, CGO_ENABLED=0, reproducible -trimpath)
# into dist/ with SHA256SUMS. macOS binaries are unsigned here; signing and
# notarization happen on the owner's Mac (spec §1a, scripts/release-macos.sh).
# Usage: scripts/release.sh [version]
#
# The build sees the committed tree and nothing else from this machine's Go setup: it
# runs in an emptied environment with GOFLAGS empty (no -overlay, -toolexec or -mod from
# there), GOENV=off (no settings from `go env -w`), GOWORK=off (no go.work) and
# GOTOOLCHAIN=local (no toolchain download), and checks with `go env` that this is so
# before building.
set -eu
if [ "${SUBSPACE_RELEASE_ENV:-}" != clean ]; then
	exec env -i SUBSPACE_RELEASE_ENV=clean PATH="$PATH" HOME="$HOME" ${TMPDIR:+TMPDIR="$TMPDIR"} \
		GOFLAGS= GOENV=off GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 \
		/bin/sh "$0" "$@"
fi
cd "$(dirname "$0")/.."
for v in GOFLAGS GOENV GOWORK GOTOOLCHAIN CGO_ENABLED; do
	have=$(go env "$v")
	case $v in
	GOFLAGS) want="" ;;
	GOENV | GOWORK) want=off ;; # both may also print empty when off
	GOTOOLCHAIN) want=local ;;
	CGO_ENABLED) want=0 ;;
	esac
	[ "$have" = "$want" ] || { [ "$want" = off ] && [ -z "$have" ]; } ||
		{ echo "release: go env $v is '$have', want '$want'; not building" >&2; exit 1; }
done
[ "${1:-}" != --check-env ] || { echo "release: build environment is clean"; exit 0; }
version=${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
rm -rf dist && mkdir -p dist
for target in linux/amd64 linux/arm64 darwin/arm64; do
	os=${target%/*} arch=${target#*/}
	out=dist/${os}_${arch}
	mkdir -p "$out"
	for cmd in client/cmd/subspace server/cmd/hyperspace relay/cmd/relay zeropoint/cmd/zeropoint; do
		# coordinator, relay and gate are Linux-only
		[ "$os" = darwin ] && [ "$cmd" != client/cmd/subspace ] && continue
		GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
			-ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=$version" \
			-o "$out/$(basename $cmd)" "./$cmd"
	done
done
(cd dist && find . -type f ! -name SHA256SUMS | sort | xargs shasum -a 256 > SHA256SUMS)
echo "built $version:"
cat dist/SHA256SUMS
