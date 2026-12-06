#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Builds release binaries (static, CGO_ENABLED=0, reproducible -trimpath)
# into dist/ with SHA256SUMS. macOS binaries are unsigned here; signing and
# notarization happen on the owner's Mac (spec §1a, scripts/release-macos.sh).
# Usage: scripts/release.sh [version]
#        scripts/release.sh --check-env           check the build environment and stop
#        scripts/release.sh --releasetool ARGS... run scripts/releasetool the same way
#                                                  (scripts/publish.sh does)
#
# The build sees the committed tree and nothing else from this machine's Go setup: it
# runs in an emptied environment with GOFLAGS empty (no -overlay, -toolexec or -mod from
# there), GOENV=off (no settings from `go env -w`), GOWORK=off (no go.work),
# GOTOOLCHAIN=local (no toolchain download) and GOPROXY=off, and checks with `go env` that
# this is so before building.
#
# Nor does it trust what the user's own account can rewrite:
#   - the build cache is a new empty directory for every run, removed afterwards (a cached
#     compile is trusted by its key, so a planted entry in ~/Library/Caches/go-build or
#     ~/.cache/go-build would end up in the binary);
#   - the Go toolchain is the one named by SUBSPACE_RELEASE_GO (default
#     /usr/local/go/bin/go, where the go.dev installers put it), never the first `go` on
#     $PATH, and every file of it and every directory above it must belong to root and be
#     writable by nobody else. Homebrew's Go belongs to the user and is refused: install
#     the go.dev package, or name another root-owned toolchain. SUBSPACE_RELEASE_GO_OWNER=self
#     accepts a toolchain the user owns, with a warning; then the build is only as safe as
#     that account;
#   - every other tool (mktemp, rm, find, shasum, git...) comes from the system's own
#     directories, never from $PATH: a mktemp or rm planted in a directory the account can
#     write (~/.local/bin, Homebrew's) could hand the build a cache prepared in advance, or a
#     find could fake the ownership check.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
# The variables the emptied environment holds; anything else means it isn't one.
clean_env='SUBSPACE_RELEASE_ENV PATH HOME TMPDIR SUBSPACE_RELEASE_GO SUBSPACE_RELEASE_GO_OWNER GOFLAGS GOENV GOWORK GOTOOLCHAIN GOPROXY CGO_ENABLED PWD OLDPWD SHLVL _'
if [ "${SUBSPACE_RELEASE_ENV:-}" != clean ]; then
	exec /usr/bin/env -i SUBSPACE_RELEASE_ENV=clean PATH="$PATH" HOME="$HOME" ${TMPDIR:+TMPDIR="$TMPDIR"} \
		SUBSPACE_RELEASE_GO="${SUBSPACE_RELEASE_GO:-/usr/local/go/bin/go}" \
		SUBSPACE_RELEASE_GO_OWNER="${SUBSPACE_RELEASE_GO_OWNER:-root}" \
		GOFLAGS= GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 \
		/bin/sh "$0" "$@"
fi
cd "$(dirname "$0")/.."
die() { echo "release: $*" >&2; exit 1; }
# SUBSPACE_RELEASE_ENV=clean set from outside would skip emptying the environment.
for v in $(env | sed -n 's/=.*//p'); do
	case " $clean_env " in *" $v "*) ;; *) die "$v is set: run scripts/release.sh without SUBSPACE_RELEASE_ENV" ;; esac
done

# The toolchain: an absolute path to a go binary inside its own GOROOT.
GO=$SUBSPACE_RELEASE_GO
case $GO in /*) ;; *) die "SUBSPACE_RELEASE_GO must be an absolute path, not '$GO'" ;; esac
[ ! -L "$GO" ] || die "$GO is a symbolic link; name the toolchain itself ($(cd "$(dirname "$GO")" && cd "$(dirname "$(readlink "$GO")")" 2>/dev/null && pwd -P)/go?)"
[ -f "$GO" ] && [ -x "$GO" ] || die "no Go toolchain at $GO: install Go from go.dev (it goes to /usr/local/go) or set SUBSPACE_RELEASE_GO"
goroot=$(cd "$(dirname "$GO")/.." && pwd -P)
[ "$(cd "$(dirname "$GO")" && pwd -P)/$(basename "$GO")" = "$goroot/bin/go" ] ||
	die "$GO is not GOROOT/bin/go of a Go installation"
[ -d "$goroot/src/runtime" ] && [ -d "$goroot/pkg/tool" ] || die "$goroot is not a Go installation"
case $SUBSPACE_RELEASE_GO_OWNER in
root)
	# Every file of the toolchain (symlinks only by their owner), then every directory
	# above it: owned by root, and writable by no group and no one else. A sticky
	# directory (/tmp) may be writable by others, but it must still belong to root: its
	# owner could move the toolchain away and put another in its place.
	bad=$(find "$goroot" \( ! -user 0 -o \( ! -type l \( -perm -020 -o -perm -002 \) \) \) -print 2>&1 | head -n 1)
	d=$goroot
	while [ -z "$bad" ] && [ "$d" != / ]; do
		d=$(dirname "$d")
		bad=$(find "$d" -maxdepth 0 \( ! -user 0 -o \( \( -perm -020 -o -perm -002 \) ! -perm -1000 \) \) -print 2>&1)
	done
	[ -z "$bad" ] || die "the Go toolchain at $goroot can be changed by someone other than root ($bad);
release: install Go from go.dev, set SUBSPACE_RELEASE_GO to a root-owned toolchain, or set
release: SUBSPACE_RELEASE_GO_OWNER=self to build with it anyway"
	;;
self)
	echo "release: WARNING: building with $GO, which this account can change (SUBSPACE_RELEASE_GO_OWNER=self)" >&2
	;;
*) die "SUBSPACE_RELEASE_GO_OWNER is root or self, not '$SUBSPACE_RELEASE_GO_OWNER'" ;;
esac

# A fresh, private cache (and module cache: there are no dependencies to fetch). It is
# checked, not assumed: a new, empty directory of this user's that only this user may use.
cache=$(mktemp -d "${TMPDIR:-/tmp}/subspace-release.XXXXXXXX")
trap 'chmod -R u+w "$cache" 2>/dev/null; rm -rf "$cache"' EXIT
[ -d "$cache" ] && [ ! -L "$cache" ] && [ -z "$(ls -A "$cache")" ] &&
	[ -n "$(find "$cache" -maxdepth 0 -user "$(id -u)" ! -perm -010 ! -perm -001 ! -perm -020 ! -perm -002 -print)" ] ||
	die "mktemp gave '$cache', which is not a new private directory"
GOCACHE=$cache/build GOMODCACHE=$cache/mod GOPATH=$cache/gopath
export GOCACHE GOMODCACHE GOPATH

for v in GOFLAGS GOENV GOWORK GOTOOLCHAIN GOPROXY CGO_ENABLED GOCACHE GOROOT; do
	have=$("$GO" env "$v")
	case $v in
	GOFLAGS) want="" ;;
	GOENV | GOWORK | GOPROXY) want=off ;; # GOENV and GOWORK may also print empty when off
	GOTOOLCHAIN) want=local ;;
	CGO_ENABLED) want=0 ;;
	GOCACHE) want=$GOCACHE ;;
	GOROOT) want=$goroot ;;
	esac
	[ "$have" = "$want" ] || { [ "$want" = off ] && [ "$v" != GOPROXY ] && [ -z "$have" ]; } ||
		die "go env $v is '$have', want '$want'; not building"
done
case ${1:-} in
--check-env)
	echo "release: build environment is clean ($("$GO" version), GOROOT $goroot, fresh GOCACHE, tools from $PATH)"
	exit 0
	;;
--releasetool)
	shift
	"$GO" run ./scripts/releasetool "$@"
	exit $?
	;;
esac
version=${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
rm -rf dist && mkdir -p dist
for target in linux/amd64 linux/arm64 darwin/arm64; do
	os=${target%/*} arch=${target#*/}
	out=dist/${os}_${arch}
	mkdir -p "$out"
	for cmd in client/cmd/subspace server/cmd/hyperspace relay/cmd/relay zeropoint/cmd/zeropoint; do
		# coordinator, relay and gate are Linux-only
		[ "$os" = darwin ] && [ "$cmd" != client/cmd/subspace ] && continue
		GOOS=$os GOARCH=$arch "$GO" build -trimpath -buildvcs=false \
			-ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=$version" \
			-o "$out/$(basename $cmd)" "./$cmd"
	done
done
(cd dist && find . -type f ! -name SHA256SUMS | sort | xargs shasum -a 256 > SHA256SUMS)
echo "built $version:"
cat dist/SHA256SUMS
