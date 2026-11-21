#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Repository policy checks (docs/spec.md §0a, §1):
#   1. go.mod has no require / replace lines (zero dependencies)
#   2. every non-stdlib import is inside this module
#   3. dependency direction: core imports none of client/server/zeropoint/relay,
#      and client, server, zeropoint, relay never import each other
#   4. every .go file starts with the SPDX header
#   5. gofmt clean
set -eu
cd "$(dirname "$0")/.."
MOD=github.com/team-mirae/subspace
fail=0
err() { echo "FAIL: $*" >&2; fail=1; }

go list ./... >/dev/null || { echo "FAIL: packages do not load (see go list error above)" >&2; exit 1; }

if grep -Eq '^[[:space:]]*(require|replace)([[:space:]]|\()' go.mod; then
	err "go.mod must have no require or replace lines"
fi

ext=$(go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./... | grep -v "^$MOD\(/\|\$\)" || true)
[ -z "$ext" ] || err "third-party imports found:
$ext"

check_layer() { # $1 = folder, $2.. = forbidden folders
	src=$1; shift
	pkgs=$(go list "./$src/..." 2>/dev/null || true)
	[ -n "$pkgs" ] || return 0
	deps=$(go list -deps -f '{{.ImportPath}}' $pkgs)
	for bad in "$@"; do
		hit=$(echo "$deps" | grep "^$MOD/$bad\(/\|\$\)" || true)
		[ -z "$hit" ] || err "$src must not import $bad:
$hit"
	done
}
check_layer core client server zeropoint relay
check_layer client server zeropoint relay
check_layer server client zeropoint relay
check_layer zeropoint client server relay
check_layer relay client server zeropoint

for f in $(git ls-files --cached --others --exclude-standard '*.go'); do
	head -n 1 "$f" | grep -qx '// SPDX-License-Identifier: BSD-2-Clause' || err "missing SPDX header: $f"
done

unformatted=$(gofmt -l $(git ls-files --cached --others --exclude-standard '*.go'))
[ -z "$unformatted" ] || err "gofmt needed:
$unformatted"

[ "$fail" -eq 0 ] && echo "policy checks: ok"
exit "$fail"
