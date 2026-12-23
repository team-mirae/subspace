#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Builds master, initializes a throwaway store, runs `serve --dev`, and
# drives the sign-in pages in headless Chromium with a virtual authenticator.
#
# Usage: master/web/e2e/run.sh   (needs Go, Node and Playwright's Chromium)
#
# The version of Playwright is the one package.json names, and npm ci installs
# it here if it isn't. Each version drives a Chromium build of its own, which
# is not installed by itself: without it, this says how to and stops.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
work=$(mktemp -d)
port=${HS_PORT:-18443}
cleanup() { if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; fi; rm -rf "$work"; }
trap cleanup EXIT

cd "$here"
want=$(node -p 'require("./package.json").devDependencies.playwright')
have=$(node -p 'require("./node_modules/playwright/package.json").version' 2>/dev/null) || have=none
if [ "$have" != "$want" ]; then
	echo "e2e: installing Playwright $want here (npm ci; now: $have)"
	npm ci --silent --no-audit --no-fund
fi
if ! node -e 'import("playwright").then(async p => (await p.chromium.launch()).close()).catch(e => { console.error(String(e.message).split("\n")[0]); process.exit(1) })'; then
	cat >&2 <<EOF
FAIL: the headless Chromium of Playwright $want doesn't start (above). If it
is not installed, install it into Playwright's cache in your home directory:

	cd master/web/e2e && npx playwright install chromium

(with --with-deps on Linux, for the system's libraries), then run this again.
EOF
	exit 1
fi

(cd "$root" && go build -o "$work/master" ./master/cmd/master && go build -o "$work/meshtool" ./test/mesh/meshtool)
printf 'MASTER_KEK_FILE=%s/kek\n' "$work" > "$work/hs.env"
"$work/master" init -data "$work/data" -env "$work/hs.env" -control-host hyperspace.test -mesh-domain subspace.test -gate-domain midway.test -admin admin -mesh-cidr 10.192.0.0/12 -hardware-keys warn >/dev/null
"$work/master" serve -data "$work/data" -env "$work/hs.env" -dev "127.0.0.1:$port" 2>"$work/serve.log" &
pid=$!
for _ in $(seq 50); do curl -fs "http://127.0.0.1:$port/healthz" >/dev/null 2>&1 && break; sleep 0.1; done
link=$("$work/master" user register-link admin -data "$work/data" -env "$work/hs.env" | grep -o 'http://[^ ]*')
# A device waiting for approval (device page step).
"$work/master" tranche add core -level 0 -data "$work/data" -env "$work/hs.env" >/dev/null
"$work/master" user tranches admin +core -data "$work/data" -env "$work/hs.env" >/dev/null
code=$("$work/meshtool" enroll-start "http://127.0.0.1:$port" box-1 core)
HS_BASE="http://localhost:$port" HS_LINK="$link" HS_CODE="$code" node e2e.mjs || { echo "--- serve log"; cat "$work/serve.log"; exit 1; }
