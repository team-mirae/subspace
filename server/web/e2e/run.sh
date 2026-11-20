#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Builds hyperspace, initializes a throwaway store, runs `serve --dev`, and
# drives the sign-in pages in headless Chromium with a virtual authenticator.
# Usage: server/web/e2e/run.sh   (needs Go, Node and `npx playwright install chromium`)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
work=$(mktemp -d)
port=${HS_PORT:-18443}
cleanup() { [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null; rm -rf "$work"; }
trap cleanup EXIT

(cd "$root" && go build -o "$work/hyperspace" ./server/cmd/hyperspace)
"$work/hyperspace" init -data "$work/data" -env "$work/none.env" -admin admin -mesh-cidr 10.96.0.0/12 >/dev/null
"$work/hyperspace" serve -data "$work/data" -env "$work/none.env" -dev "127.0.0.1:$port" 2>"$work/serve.log" &
pid=$!
for _ in $(seq 50); do curl -fs "http://127.0.0.1:$port/healthz" >/dev/null 2>&1 && break; sleep 0.1; done
link=$("$work/hyperspace" user register-link admin -data "$work/data" -env "$work/none.env" | grep -o 'http://[^ ]*')
cd "$here"
[ -d node_modules ] || npm install --silent --no-audit --no-fund
HS_BASE="http://localhost:$port" HS_LINK="$link" node e2e.mjs || { echo "--- serve log"; cat "$work/serve.log"; exit 1; }
