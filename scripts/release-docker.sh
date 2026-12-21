#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# The release build (scripts/release.sh, unchanged) in a container, so that it gives the
# same bytes on any machine, whatever Go that machine has. The image
# (deploy/build/Dockerfile) holds busybox and the Go toolchain from go.dev, both pinned by
# hash; the build gets one commit's tree and nothing else from this machine.
#
# Usage: scripts/release-docker.sh [-r COMMIT] [-o DIR] [-c SHA256SUMS] [version]
#        scripts/release-docker.sh --image          build the image if it is not there, and stop
#        scripts/release-docker.sh --compare A B    compare two SHA256SUMS files, and stop
#
#   -r COMMIT      the commit to build (a tag, a branch, a hash); default HEAD
#   -o DIR         where the binaries go: a new directory under dist, named from the
#                  repository root; default dist/docker/<version>
#   -c SHA256SUMS  compare the result with this list, from a build made elsewhere
#   version        default: git describe --tags --always of the commit
#
# What it does:
#   - builds the image from deploy/build/Dockerfile, the one next to this script, unless an
#     image of that very file is already there (the tag carries the file's hash). Only this
#     step uses the network: Docker Hub for the base, go.dev for the toolchain;
#   - exports the commit with git archive and passes it to the container as a tar stream.
#     No directory of this machine is mounted, and the container has no network
#     (--network none), no capabilities and is not root: uncommitted and untracked files,
#     the Go on this machine and its settings and caches cannot reach the build;
#   - runs scripts/release.sh of that commit there, with the checks it always makes (its
#     toolchain is root's, its cache is new, two builds give the same bytes), and takes its
#     dist back as a tar stream;
#   - checks every file against the SHA256SUMS that came with it, and only then puts the
#     result in the output directory.
#
# It removes nothing but its own temporary directory. scripts/release.sh empties the
# directory it builds into; here that is a directory inside the container. The output
# directory must be new (or empty): one that is already there is refused, never replaced.
#
# --compare A B, and -c B with A the list just built: every file listed in A must be in B
# with the same hash; if not, the lines that differ are shown and the exit status is 1. A
# name is compared without its leading ./ and with <os>-<arch>/ read as <os>_<arch>/, the
# way scripts/deploy-next.sh names the directories. Files only B lists are named but are
# not a difference (a deploy directory lists its install scripts as well).
#
# SUBSPACE_BUILD_PLATFORM (linux/amd64 or linux/arm64) builds and runs the image for a
# platform other than the Docker host's own, where Docker can emulate it: slower, and a
# way to see that both toolchains give the same binaries.
set -eu
start=$PWD
cd "$(dirname "$0")/.."
say() { echo "release-docker: $*" >&2; }
die() { say "$*"; exit 1; }
usage() {
	sed -n '/^# Usage:/,/^#$/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//' >&2
	exit 2
}
# A file the caller named, from where the caller stood.
from_start() { case $1 in /*) echo "$1" ;; *) echo "$start/$1" ;; esac; }

# compare A B: see the header.
compare() {
	for f in "$1" "$2"; do
		[ -f "$f" ] && [ -r "$f" ] || die "can't read $f"
		[ -s "$f" ] || die "$f is empty"
	done
	awk '
	function name(line,    s) {
		s = substr(line, 67)
		sub(/^\.\//, "", s)
		if (s ~ /^[a-z0-9]+-[a-z0-9]+\//) sub(/-/, "_", s)
		return s
	}
	FNR == 1 { file++ }
	length($1) != 64 || $1 ~ /[^0-9a-f]/ || substr($0, 65, 1) != " " || length($0) < 67 {
		printf "release-docker: %s line %d is not a SHA256SUMS line\n", FILENAME, FNR > "/dev/stderr"
		bad = 1
		exit
	}
	file == 1 { theirs[name($0)] = $1; next }
	{
		n = name($0); total++; seen[n] = 1
		if (!(n in theirs)) { differ++; printf "MISSING    %s  %s  (not in %s)\n", $1, n, B }
		else if (theirs[n] != $1) { differ++; printf "DIFFERENT  %s  %s\n           %s  in %s\n", $1, n, theirs[n], B }
		else printf "same       %s  %s\n", $1, n
	}
	END {
		if (bad) exit 2
		if (!total) { print "release-docker: no files listed in " A > "/dev/stderr"; exit 2 }
		for (n in theirs) if (!(n in seen)) printf "only there %s  %s\n", theirs[n], n
		if (differ) { printf "%d of %d files differ between %s and %s\n", differ, total, A, B; exit 1 }
		printf "all %d files of %s have the same SHA-256 in %s\n", total, A, B
	}' A="$1" B="$2" "$2" "$1"
}

ref=HEAD out='' other='' image_only=''
while [ $# -gt 0 ]; do
	case $1 in
	-r | -o | -c)
		[ $# -ge 2 ] || usage
		case $1 in -r) ref=$2 ;; -o) out=$2 ;; -c) other=$(from_start "$2") ;; esac
		shift 2
		;;
	--image)
		image_only=1
		shift
		;;
	--compare)
		[ $# -eq 3 ] || usage
		compare "$(from_start "$2")" "$(from_start "$3")"
		exit $?
		;;
	-*) usage ;;
	*) break ;;
	esac
done
[ $# -le 1 ] || usage
version=${1:-}

# The checks that need neither git nor Docker come first.
case $out in
'' | dist/*) ;;
*) die "the output directory must be under dist (dist/docker/<version> when none is named), not '$out'" ;;
esac
case $out/ in */../* | *//* | */./*) die "the output directory must be a plain path under dist, not '$out'" ;; esac
# The version goes into a directory name and into the linker's flags.
check_version() {
	case $1 in
	'' | [!A-Za-z0-9]* | *[!A-Za-z0-9._+-]*) die "version '$1': letters, digits, '.', '_', '+' and '-' only, starting with a letter or digit" ;;
	esac
}
[ -z "$version" ] || check_version "$version"
case $ref in -*) die "'$ref' is not a commit" ;; esac
platform=${SUBSPACE_BUILD_PLATFORM:-}
case $platform in
'' | linux/amd64 | linux/arm64) ;;
*) die "SUBSPACE_BUILD_PLATFORM is linux/amd64 or linux/arm64, not '$platform'" ;;
esac

for tool in git docker tar awk; do
	command -v "$tool" >/dev/null 2>&1 || die "no $tool on this machine"
done
dockerfile=deploy/build/Dockerfile
[ -f "$dockerfile" ] || die "no $dockerfile next to this script"
image=subspace-build:$(git hash-object "$dockerfile" | cut -c 1-12)${platform:+-${platform#linux/}}
[ "${#image}" -ge 27 ] || die "can't hash $dockerfile"

if [ -z "$image_only" ]; then
	commit=$(git rev-parse --verify --quiet "$ref^{commit}") || die "'$ref' is not a commit of this repository"
	if [ -z "$version" ]; then
		version=$(git describe --tags --always "$commit")
		check_version "$version"
	fi
	out=${out:-dist/docker/$version}
	# Never replaced: what is there may be the only copy of a build.
	if [ -e "$out" ] || [ -L "$out" ]; then
		[ -d "$out" ] && [ ! -L "$out" ] && [ -z "$(ls -A "$out")" ] ||
			die "$out is already there; remove it yourself or name another directory with -o"
	fi
	[ -z "$other" ] || [ -f "$other" ] || die "no file $other to compare with"
fi

docker info >/dev/null 2>&1 || die "the Docker daemon does not answer"
if docker image inspect "$image" >/dev/null 2>&1; then
	say "image $image is there"
else
	say "building image $image from $dockerfile"
	# The Dockerfile alone, on standard input: no file of this machine is in the build.
	docker build ${platform:+--platform "$platform"} --tag "$image" - < "$dockerfile" >&2 ||
		die "the image did not build"
fi
run() { docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges \
	${platform:+--platform "$platform"} "$@"; }
goversion=$(run "$image" /usr/local/go/bin/go env GOVERSION) || die "image $image does not run"
if [ -n "$image_only" ]; then
	echo "$image ($goversion)"
	exit 0
fi

[ -z "$(git status --porcelain)" ] ||
	say "note: this checkout has uncommitted changes or untracked files; they are not in the build"
say "building $version from commit $commit with $goversion in $image"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/subspace-release-docker.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
# To a file first, not through a pipe: a pipe would hide a git archive that failed.
git archive --format=tar -o "$tmp/src.tar" "$commit" || die "git archive $commit failed"
files=$(git ls-tree -r "$commit" | wc -l | tr -d ' ')
# What the container runs: the tree from standard input into a new directory (and all of
# it: the count is of files and links), the release build of that tree, and its dist to
# standard output. The build's own list of hashes goes nowhere; ours is printed below.
inside='set -eu
umask 022
mkdir src
cd src
tar -xf -
n=$(find . ! -type d | wc -l)
[ "$n" -eq "$2" ] || { echo "release-docker: $n files arrived in the container, not $2" >&2; exit 1; }
scripts/release.sh "$1" >/dev/null
cd dist
tar -cf - .'
run -i "$image" /bin/sh -c "$inside" release-docker "$version" "$files" < "$tmp/src.tar" > "$tmp/out.tar" ||
	die "the build failed; nothing was written to $out"

mkdir "$tmp/out"
tar -xof "$tmp/out.tar" -C "$tmp/out" || die "can't unpack what the container built"
(
	cd "$tmp/out" || exit 1
	[ -s SHA256SUMS ] || die "the build came without SHA256SUMS"
	if command -v shasum >/dev/null 2>&1; then shasum -a 256 -c SHA256SUMS; else sha256sum -c SHA256SUMS; fi >/dev/null ||
		die "a file from the container does not match its line in SHA256SUMS"
	[ "$(cut -c 67- SHA256SUMS | LC_ALL=C sort)" = "$(find . -type f ! -name SHA256SUMS | LC_ALL=C sort)" ] ||
		die "the files from the container are not the ones SHA256SUMS lists"
) || exit 1
mkdir -p "$(dirname "$out")"
# A second look, now that minutes have passed; rmdir removes only an empty directory.
[ ! -d "$out" ] || [ -L "$out" ] || rmdir "$out" 2>/dev/null || :
[ ! -e "$out" ] && [ ! -L "$out" ] || die "$out appeared during the build; nothing was written to it"
mv "$tmp/out" "$out"

echo "built $version (commit $commit, $goversion) in $out:"
cat "$out/SHA256SUMS"
[ -z "$other" ] || compare "$out/SHA256SUMS" "$other"
