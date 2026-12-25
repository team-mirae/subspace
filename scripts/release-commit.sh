#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Is a commit part of the public history? scripts/publish.sh asks before it builds a
# release, and scripts/deploy-next.sh before it builds what the hosts run: what they build
# is then what everybody can read, and what went through a pull request and its check.
#
# Usage: scripts/release-commit.sh COMMIT [vX.Y.Z]
#
# It refuses, saying why (exit status 1), unless
#   - COMMIT is on the main branch of the remote "origin", and
#   - with a version, the tag of that name is an annotated and signed tag, is COMMIT's, and
#     is the one origin has.
#
# What it compares with. It fetches origin's main first (into refs/remotes/origin/main, as
# git fetch does) and asks origin for the tag. When origin can't be reached it says so and
# goes by what this repository fetched last: main only grows, so a commit that was on it
# still is, and one that came later is refused until origin answers. Whether origin has the
# tag can't be known then; that is said too.
#
# The tag's signature. That there is one is always checked. Whose it is, git can tell only
# from a list of the keys you take (gpg.ssh.allowedSignersFile, see ssh-keygen(1), "ALLOWED
# SIGNERS"): with one configured, git verify-tag has to pass; without one, or for a
# signature that is not an SSH key's, this script says that nobody checked it and goes on.
#
# SUBSPACE_RELEASE_ANY_COMMIT=1 turns every refusal into a warning.
#
# Like the scripts that call it, it works with the system's own tools.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
cd "$(dirname "$0")/.."
# Replacement refs and a file of grafts show other history than the objects hold. (A
# graft file that can't be there: for one that is there, if empty, git prints a hint.)
GIT_NO_REPLACE_OBJECTS=1
GIT_GRAFT_FILE=/dev/null/none
GIT_TERMINAL_PROMPT=0
export GIT_NO_REPLACE_OBJECTS GIT_GRAFT_FILE GIT_TERMINAL_PROMPT
say() { echo "release-commit: $*" >&2; }

[ $# -ge 1 ] && [ $# -le 2 ] || { say "usage: scripts/release-commit.sh COMMIT [vX.Y.Z]"; exit 2; }
commit=$(git rev-parse --verify --quiet "$1^{commit}") || { say "'$1' is not a commit of this repository"; exit 2; }
version=${2:-}
main=refs/remotes/origin/main
refused=no
refuse() { say "REFUSED: $*"; refused=yes; }

online=yes
if ! err=$(git fetch --quiet --no-tags origin "+refs/heads/main:$main" 2>&1); then
	online=no
	say "can't fetch from origin: $(printf '%s\n' "$err" | sed -e q)"
	if git rev-parse --verify --quiet "$main^{commit}" >/dev/null; then
		say "going by origin/main as it was fetched last: $(git log -1 --format='%h of %cd' --date=short "$main")"
	fi
fi
if ! git rev-parse --verify --quiet "$main^{commit}" >/dev/null; then
	refuse "this repository knows no origin/main to compare commit $commit with"
elif ! git -c core.commitGraph=false merge-base --is-ancestor "$commit" "$main"; then # by the commits, not by git's cache of their parents
	refuse "commit $commit is not on origin/main ($(git log -1 --format=%h "$main")): merge it there first"
fi

# check_signature looks at the text of the tag object in $body.
check_signature() {
	case $body in
	*"
-----BEGIN SSH SIGNATURE-----
"*) ;;
	*"
-----BEGIN PGP SIGNATURE-----
"* | *"
-----BEGIN SIGNED MESSAGE-----
"*)
		say "tag $version is signed, but not with an SSH key: who signed it was NOT checked (git verify-tag $version)"
		return
		;;
	*)
		refuse "tag $version is not signed (git tag -s)"
		return
		;;
	esac
	signers=$(git config --type=path gpg.ssh.allowedSignersFile || true)
	if [ -z "$signers" ] || [ ! -f "$signers" ]; then
		say "tag $version is signed, but who signed it was NOT checked: this git has no list of the keys to take (gpg.ssh.allowedSignersFile${signers:+ names $signers, which is not there})"
	elif ! err=$(git verify-tag "$version" 2>&1); then
		refuse "the signature of tag $version doesn't pass git verify-tag with the keys in $signers: $(printf '%s\n' "$err" | sed -e q)"
	fi
}

if [ -n "$version" ]; then
	tag=refs/tags/$version
	id=$(git rev-parse --verify --quiet "$tag" || true)
	if [ -z "$id" ]; then
		refuse "there is no tag $version here. Tag the commit (git tag -s $version $commit && git push origin $version), or fetch the tag (git fetch origin tag $version)"
	elif [ "$(git cat-file -t "$id")" != tag ]; then
		refuse "tag $version is a plain name for a commit: it holds no signature (git tag -s makes one that does)"
	else
		body=$(git cat-file tag "$id")
		tagged=$(git rev-parse --verify --quiet "$tag^{commit}" || true)
		[ "$tagged" = "$commit" ] || refuse "tag $version is another commit (${tagged:-none}), not $commit"
		# The object says its own name: another version's tag under this name is found here.
		[ "$(printf '%s\n' "$body" | sed -n -e '/^$/q' -e 's/^tag //p')" = "$version" ] ||
			refuse "what $tag names is the tag of another version"
		check_signature
	fi
	if [ -n "$id" ] && [ $online = yes ]; then
		if ! theirs=$(git ls-remote origin "$tag" 2>/dev/null); then
			say "can't ask origin for tag $version: whether it is there was NOT checked"
		elif [ -z "$theirs" ]; then
			refuse "origin has no tag $version: push it (git push origin $version)"
		elif [ "${theirs%%[!0-9a-f]*}" != "$id" ]; then
			refuse "origin's tag $version is another one than the tag here"
		fi
	elif [ -n "$id" ]; then
		say "whether origin has the tag $version was NOT checked"
	fi
fi

[ $refused = yes ] || exit 0
if [ "${SUBSPACE_RELEASE_ANY_COMMIT:-}" = 1 ]; then
	say "WARNING: SUBSPACE_RELEASE_ANY_COMMIT=1, so this goes on all the same. What it gives up: nobody else can tell from the public history what is running, or that it passed through a pull request and its check; this machine's word is all there is"
	exit 0
fi
say "SUBSPACE_RELEASE_ANY_COMMIT=1 goes on without this check: what is built is then tied to nothing that others can see"
exit 1
