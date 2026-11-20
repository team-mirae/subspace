#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# End-to-end test of core/acme against Pebble (Let's Encrypt's test CA) in
# Docker. Starts pebble-challtestsrv (DNS: every name resolves to the Docker
# host) and Pebble on a private Docker network, runs the ACME_PEBBLE tests on
# this machine, and removes the containers and network afterwards.
#
# Pebble validates real challenges: it connects back through
# host.docker.internal to the test's listeners on ports 5401 (TLS-ALPN-01)
# and 5402 (HTTP-01), see pebble-config.json. Nothing is stubbed and
# PEBBLE_VA_ALWAYS_VALID is not used.
#
#   core/acme/testdata/pebble.sh [extra go test flags]
#
# Environment: HOST_IP overrides the Docker host address the test names
# resolve to (default: host.docker.internal as seen from a container).
set -eu
cd "$(dirname "$0")/../../.."
PEBBLE_IMAGE=${PEBBLE_IMAGE:-ghcr.io/letsencrypt/pebble:latest}
DNS_IMAGE=${DNS_IMAGE:-ghcr.io/letsencrypt/pebble-challtestsrv:latest}
NAME=subspace-acme-$$
tmp=$(mktemp -d)

cleanup() {
	docker rm -f "$NAME-pebble" "$NAME-dns" >/dev/null 2>&1 || true
	docker network rm "$NAME" >/dev/null 2>&1 || true
	rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

if [ -z "${HOST_IP:-}" ]; then
	HOST_IP=$(docker run --rm alpine getent hosts host.docker.internal | awk '{print $1; exit}')
fi
[ -n "$HOST_IP" ] || { echo "cannot resolve host.docker.internal; set HOST_IP" >&2; exit 1; }
echo "== test names resolve to the Docker host at $HOST_IP"

docker network create "$NAME" >/dev/null
docker run -d --name "$NAME-dns" --network "$NAME" "$DNS_IMAGE" \
	-defaultIPv4 "$HOST_IP" -defaultIPv6 "" \
	-http01 "" -https01 "" -tlsalpn01 "" -doh "" >/dev/null
DNS_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NAME\").IPAddress}}" "$NAME-dns")

# PEBBLE_VA_NOSLEEP skips Pebble's random validation delay. Pebble's default
# 5% nonce rejection stays on, so the badNonce retry path is exercised.
docker run -d --name "$NAME-pebble" --network "$NAME" \
	-p 127.0.0.1:14000:14000 -p 127.0.0.1:15000:15000 \
	-e PEBBLE_VA_NOSLEEP=1 \
	-v "$(pwd)/core/acme/testdata/pebble-config.json:/test/config/subspace.json:ro" \
	"$PEBBLE_IMAGE" -config /test/config/subspace.json -dnsserver "$DNS_IP:8053" >/dev/null
docker cp -q "$NAME-pebble:/test/certs/pebble.minica.pem" "$tmp/ca.pem"

i=0
until curl -fsS --cacert "$tmp/ca.pem" https://localhost:14000/dir >/dev/null 2>&1; do
	i=$((i + 1))
	[ $i -lt 50 ] || { echo "Pebble did not come up" >&2; docker logs "$NAME-pebble" >&2; exit 1; }
	sleep 0.2
done
echo "== Pebble is up"

status=0
ACME_PEBBLE=1 ACME_PEBBLE_CA="$tmp/ca.pem" CGO_ENABLED=0 \
	go test -count=1 -v -run 'Pebble' "$@" ./core/acme/ || status=$?
docker logs "$NAME-pebble" >"$tmp/pebble.log" 2>&1 || true
if [ $status -ne 0 ]; then
	echo "== Pebble log (tail)"
	tail -40 "$tmp/pebble.log"
else
	echo "== Pebble: $(grep -c 'Pulled a task' "$tmp/pebble.log") challenge validations," \
		"$(grep -c 'Attempting to validate w/ HTTP' "$tmp/pebble.log") HTTP-01 fetches from validation perspectives"
fi
exit $status
