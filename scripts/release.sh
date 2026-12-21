#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Builds release binaries (static, CGO_ENABLED=0, reproducible -trimpath)
# into dist/ with SHA256SUMS, twice, and refuses to leave them there unless
# both builds gave the same bytes. macOS binaries are unsigned here; signing and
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
#     find could fake the ownership check;
#   - nor does a shell function from the environment reach the build. macOS's /bin/sh is
#     bash, which defines a function for every exported one it finds in its environment
#     (BASH_FUNC_name%%), and a function named find, mktemp or [ runs in place of the tool
#     or builtin even with PATH fixed. So the first thing the script does, before any
#     command a function could stand in for, is to start itself again through
#     /usr/bin/env -i, and the restarted script refuses an environment holding anything but
#     its own variables before it runs anything else (which also refuses
#     SUBSPACE_RELEASE_ENV=clean set from outside to skip the restart).
# Start it as scripts/release.sh from a shell you trust, not through `bash`: no script can
# defend against a caller that sets the variables a shell acts on before the script's
# first line (bash's SHELLOPTS and PS4, for one), and bash started as bash rather than sh
# lets a function stand in even for exec.
set -eu
IFS='
'
# A reserved word (case) and a special builtin (exec), which no function replaces, and env
# by its full path, which no function can have.
case ${SUBSPACE_RELEASE_ENV-} in
clean) ;;
*)
	exec /usr/bin/env -i SUBSPACE_RELEASE_ENV=clean PATH=/usr/bin:/bin:/usr/sbin:/sbin \
		"HOME=$HOME" ${TMPDIR:+"TMPDIR=$TMPDIR"} \
		"SUBSPACE_RELEASE_GO=${SUBSPACE_RELEASE_GO:-/usr/local/go/bin/go}" \
		"SUBSPACE_RELEASE_GO_OWNER=${SUBSPACE_RELEASE_GO_OWNER:-root}" \
		${SUBSPACE_RELEASE_DIST:+"SUBSPACE_RELEASE_DIST=$SUBSPACE_RELEASE_DIST"} \
		GOFLAGS= GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 \
		/bin/sh "$0" "$@"
	;;
esac
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
# The variables the emptied environment holds. Anything else means it isn't that one:
# SUBSPACE_RELEASE_ENV=clean came from outside, and perhaps exported functions with it
# (BASH_FUNC_...). Until this check has passed, only full paths, reserved words, special
# builtins and the shell's own expansions run: /usr/bin/env (found at that path on macOS
# and Linux alike, unlike sed and grep) lists the environment, one line per variable, and
# each line's name is checked; a line that is not NAME=value (a value spanning lines) is
# refused too, and so is a list without our own marker in it (no env to read).
clean_env='SUBSPACE_RELEASE_ENV PATH HOME TMPDIR SUBSPACE_RELEASE_GO SUBSPACE_RELEASE_GO_OWNER SUBSPACE_RELEASE_DIST GOFLAGS GOENV GOWORK GOTOOLCHAIN GOPROXY CGO_ENABLED PWD OLDPWD SHLVL _'
seen=
set -f
IFS='
'
for v in $(/usr/bin/env); do
	v=${v%%=*}
	case $v in
	'' | *[!A-Za-z0-9_]*) ;;
	SUBSPACE_RELEASE_ENV)
		seen=1
		continue
		;;
	*) case " $clean_env " in *" $v "*) continue ;; esac ;;
	esac
	/bin/echo "release: $v is set: run scripts/release.sh without SUBSPACE_RELEASE_ENV, from a shell without exported functions" >&2
	exit 1
done
IFS='
'
set +f
case $seen in 1) ;; *)
	/bin/echo "release: can't read the environment with /usr/bin/env" >&2
	exit 1
	;;
esac
cd "$(dirname "$0")/.."
die() { echo "release: $*" >&2; exit 1; }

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
# And it is at least the release go.mod asks for (its go line is the oldest toolchain a
# release may be built with: the one whose standard library has the fixes this code relies
# on). With GOTOOLCHAIN=local an older one is not replaced by a download; it refuses.
"$GO" list -m > /dev/null 2>&1 ||
	die "$GO is $("$GO" env GOVERSION), and go.mod asks for at least go $(sed -n 's/^go //p' go.mod); install that release from go.dev (none is downloaded: GOTOOLCHAIN=local)"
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
# Where the build goes: dist, or the directory under it that SUBSPACE_RELEASE_DIST names
# (scripts/deploy-next.sh builds into dist/next/<version>). It is emptied first.
dist=${SUBSPACE_RELEASE_DIST:-dist}
case $dist in
dist | dist/*) ;;
*) die "SUBSPACE_RELEASE_DIST must be dist or a directory under it, not '$dist'" ;;
esac
case $dist/ in */../* | *//* | */./*) die "SUBSPACE_RELEASE_DIST must be a plain path under dist, not '$dist'" ;; esac
# build DIR: every binary into DIR, and their hashes into DIR/SHA256SUMS.
build() {
	for target in linux/amd64 linux/arm64 darwin/arm64; do
		os=${target%/*} arch=${target#*/}
		out=$1/${os}_${arch}
		mkdir -p "$out"
		for cmd in client/cmd/subspace master/cmd/master relay/cmd/relay midway/cmd/midway; do
			# coordinator, relay and gate are Linux-only
			[ "$os" = darwin ] && [ "$cmd" != client/cmd/subspace ] && continue
			GOOS=$os GOARCH=$arch "$GO" build -trimpath -buildvcs=false \
				-ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=$version" \
				-o "$out/$(basename $cmd)" "./$cmd"
		done
	done
	(cd "$1" && find . -type f ! -name SHA256SUMS | sort | xargs shasum -a 256 > SHA256SUMS)
}
rm -rf "$dist" && mkdir -p "$dist"
build "$dist"
# The same again, from nothing: into another directory, with another empty build cache.
# The build is meant to give the same bytes every time (-trimpath, no VCS stamp, no cgo),
# which is what lets anyone check a release by building its commit (the manifest names it,
# and the toolchain). If two builds here already differ, something in this build is not
# the tree and the toolchain, and nothing is released from it.
GOCACHE=$cache/build2
export GOCACHE
mkdir "$cache/second"
build "$cache/second"
cmp -s "$dist/SHA256SUMS" "$cache/second/SHA256SUMS" || {
	diff "$dist/SHA256SUMS" "$cache/second/SHA256SUMS" >&2 || :
	rm -rf "$dist"
	die "two builds of the same tree gave different binaries (above); nothing is left in $dist"
}
echo "built $version, twice with the same result:"
cat "$dist/SHA256SUMS"
