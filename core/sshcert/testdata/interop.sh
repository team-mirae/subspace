#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Real-OpenSSH interop for core/sshcert (docs/spec.md §7):
#   1. ssh-keygen interop (ssh-keygen -L on our certs, ssh-keygen -s certs in
#      our verifier, our private key file in ssh-keygen -y / -s)
#   2. a login test against sshd in Docker (debian:13-slim): our user CA in
#      TrustedUserCAKeys, our host cert, the local ssh client with our user
#      cert and an @cert-authority known_hosts line, StrictHostKeyChecking=yes.
#      Principals are bound to the target (login@fqdn, AuthorizedPrincipalsCommand).
#      Expired, not-yet-valid, wrong-principal, other-host, plain-login,
#      wrong-source-address and other-CA user certs, a host
#      cert from another CA and a host-name mismatch must all fail.
#
# Needs Docker and the ssh / ssh-keygen client on this machine. The container
# is removed on exit; the image (subspace-sshcert-interop) is kept as a cache.
set -eu
cd "$(dirname "$0")/.."
export CGO_ENABLED=0
export SUBSPACE_SSHCERT_DOCKER=1
export SUBSPACE_SSHCERT_CONTAINER="subspace-sshcert-interop-$$"
log=$(mktemp)
trap 'docker rm -f "$SUBSPACE_SSHCERT_CONTAINER" >/dev/null 2>&1 || true; rm -f "$log"' EXIT INT TERM
echo "== OpenSSH client: $(ssh -V 2>&1)"
status=0
go test -count=1 -v -run '^(TestKeygen.*|TestDockerLogin)$' . >"$log" 2>&1 || status=$?
if [ "$status" -eq 0 ]; then
	grep -E -e '--- |PASS |sshd: |Type:|Signing CA|Valid:|Principals|Extensions' "$log"
	echo "sshcert interop: ok"
else
	cat "$log"
	echo "sshcert interop: FAIL"
	exit 1
fi
