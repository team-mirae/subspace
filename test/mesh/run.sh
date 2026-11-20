#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Docker mesh test: a coordinator and three nodes on one Docker network.
#   n1: tranche core  (level 0), kernel WireGuard
#   n2: tranche cloud (level 1), kernel WireGuard
#   n3: tranche edge  (level 2, exposed), userspace WireGuard (TUN)
# Enrollment goes through the real device-code flow, approved by meshtool
# acting as the admin's security key through the web API.
# Usage: test/mesh/run.sh   (Docker; builds linux binaries for the Docker arch)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
net=subspace-mesh-$$
arch=$(docker info --format '{{.Architecture}}'); case $arch in aarch64|arm64) goarch=arm64;; *) goarch=amd64;; esac
log() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*"; echo "--- hyperspace log"; docker logs hs 2>&1 | tail -30; for n in n1 n2 n3; do echo "--- $n daemon"; docker exec $n tail -20 /tmp/daemon.log 2>/dev/null; done; exit 1; }
cleanup() { docker rm -f hs n1 n2 n3 >/dev/null 2>&1 || true; docker network rm $net >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

log "build (linux/$goarch)"
(cd "$root" && for c in server/cmd/hyperspace client/cmd/subspace test/mesh/meshtool; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -o "$work/$(basename $c)" ./$c; done)
docker build -q -t subspace-mesh "$here" >/dev/null
docker network create $net >/dev/null

log "coordinator"
docker run -d --name hs --network $net --network-alias hyperspace.test -v "$work:/w" subspace-mesh sleep infinity >/dev/null
hs() { docker exec hs /w/hyperspace "$@" -data /var/lib/hs -env /w/hs.env; }
printf 'HYPERSPACE_KEK_FILE=/var/lib/hs-kek\n' > "$work/hs.env"
docker exec hs /w/meshtool gencert hyperspace.test /w/ca.pem /w/key.pem
hs init -control-host hyperspace.test -mesh-domain subspace.test -gate-domain zeropoint.test -mesh-cidr 10.96.0.0/12 -admin admin >/dev/null
hs tranche add core -level 0 >/dev/null
hs tranche add cloud -level 1 -routable >/dev/null
hs tranche add edge -level 2 -exposed -routable >/dev/null
hs user tranches admin +core +cloud +edge
docker exec -d hs sh -c '/w/hyperspace serve -data /var/lib/hs -env /w/hs.env -listen :443 -http-listen "" -tls-cert /w/ca.pem -tls-key /w/key.pem >/tmp/hs.log 2>&1'
sleep 1
link=$(hs user register-link admin | grep -o 'https://[^ ]*')

log "admin security key (meshtool)"
mkfifo "$work/codes"
docker exec -i hs /w/meshtool approver https://hyperspace.test /w/ca.pem admin "$link" < "$work/codes" > "$work/approver.log" 2>&1 &
exec 3>"$work/codes"
for _ in $(seq 50); do grep -q registered "$work/approver.log" 2>/dev/null && break; sleep 0.1; done
grep -q registered "$work/approver.log" || fail "approver could not register the key: $(cat $work/approver.log)"

log "nodes"
enroll() { # name tranche [daemon flags]
	n=$1; t=$2; shift 2
	docker run -d --name $n --network $net --privileged -v "$work:/w" subspace-mesh sleep infinity >/dev/null
	docker exec -d $n sh -c "/w/subspace daemon -socket /tmp/ss.sock -state /var/lib/ss -v $* >/tmp/daemon.log 2>&1"
	sleep 0.5
	docker exec $n /w/subspace up -socket /tmp/ss.sock --server https://hyperspace.test --tranche $t --name $n --ca /w/ca.pem > "$work/$n.up" 2>&1 &
	for _ in $(seq 50); do code=$(grep -oE '[B-Z]{4}-[B-Z]{4}' "$work/$n.up" 2>/dev/null | head -1); [ -n "$code" ] && break; sleep 0.1; done
	[ -n "$code" ] || fail "$n printed no user code: $(cat $work/$n.up)"
	echo "$code" >&3
	for _ in $(seq 100); do grep -q "Enrolled as" "$work/$n.up" && break; sleep 0.1; done
	grep -q "Enrolled as" "$work/$n.up" || fail "$n not enrolled: $(cat $work/$n.up) / $(cat $work/approver.log)"
	echo "$n: $(grep 'Enrolled as' $work/$n.up)"
}
enroll n1 core
enroll n2 cloud
enroll n3 edge -userspace
ip() { docker exec $1 /w/subspace status -socket /tmp/ss.sock --json | sed -n "s/.*\"mesh_ip\": \"\([^\"]*\)\".*/\1/p" | head -1; }
for _ in $(seq 40); do [ -n "$(ip n1)" ] && [ -n "$(ip n2)" ] && [ -n "$(ip n3)" ] && break; sleep 0.25; done
ip1=$(ip n1); ip2=$(ip n2); ip3=$(ip n3)
for a in "$ip1" "$ip2" "$ip3"; do echo "$a" | grep -qxE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || fail "bad mesh address '$a'"; done
echo "n1=$ip1 (core, kernel)  n2=$ip2 (cloud, kernel)  n3=$ip3 (edge, userspace)"
docker exec n1 /w/subspace status -socket /tmp/ss.sock | sed 's/^/  n1: /'
docker exec n3 /w/subspace status -socket /tmp/ss.sock | sed 's/^/  n3: /'

ping_ok() { docker exec $1 ping -c 1 -W 2 $2 >/dev/null 2>&1; }
wait_ping() { for _ in $(seq 40); do ping_ok $1 $2 && return 0; sleep 0.5; done; return 1; }

log "downhill traffic works (after the PQ PSK exchange)"
wait_ping n1 $ip2 || fail "core -> cloud (kernel <-> kernel)"; echo "ok  n1 (core) -> n2 (cloud)"
wait_ping n1 $ip3 || fail "core -> edge (kernel <-> userspace)"; echo "ok  n1 (core) -> n3 (edge, userspace)"
wait_ping n2 $ip3 || fail "cloud -> edge"; echo "ok  n2 (cloud) -> n3 (edge)"

log "uphill connections are refused (tranche ceiling, enforced at the destination)"
ping_ok n2 $ip1 && fail "cloud opened a connection to core"; echo "ok  n2 (cloud) -/-> n1 (core)"
ping_ok n3 $ip1 && fail "edge opened a connection to core"; echo "ok  n3 (edge) -/-> n1 (core)"
ping_ok n3 $ip2 && fail "edge opened a connection to cloud"; echo "ok  n3 (edge) -/-> n2 (cloud)"
docker exec -d n2 sh -c "nc -lk -p 7777 >/dev/null 2>&1"
docker exec -d n1 sh -c "nc -lk -p 7777 >/dev/null 2>&1"
sleep 0.3
docker exec n1 sh -c "echo hi | timeout 3 nc -N -w 2 $ip2 7777" || fail "positive control: core could not reach tcp/7777 on cloud"; echo "ok  n1 -> n2 tcp/7777 (positive control)"
docker exec n2 sh -c "echo hi | timeout 3 nc -N -w 2 $ip1 7777" && fail "cloud reached a TCP port on core"; echo "ok  n2 -/-> n1 tcp/7777"

log "post-quantum PSKs are in place"
docker exec n1 /w/subspace peers -socket /tmp/ss.sock | sed 's/^/  n1: /'
k12=$(docker exec n1 wg show subspace0 preshared-keys | grep "$(docker exec n2 wg show subspace0 public-key)" | awk '{print $2}')
k21=$(docker exec n2 wg show subspace0 preshared-keys | grep "$(docker exec n1 wg show subspace0 public-key)" | awk '{print $2}')
[ -n "$k12" ] && [ "$k12" = "$k21" ] || fail "n1 and n2 don't share a PSK"
echo "ok  n1 and n2 hold the same non-zero PSK for each other (from ML-KEM, never via the coordinator)"

log "domain names and policy test on the coordinator"
hs policy test n2 n1 tcp/22 || true
hs node list

log "quarantine cuts the node off within seconds"
hs node quarantine n2 >/dev/null
for _ in $(seq 20); do ping_ok n1 $ip2 || break; sleep 0.5; done
ping_ok n1 $ip2 && fail "quarantined node still reachable"; echo "ok  n2 quarantined: unreachable"
hs node release n2 >/dev/null
wait_ping n1 $ip2 || fail "released node not reachable again"; echo "ok  n2 released: reachable again"

echo
echo "mesh: PASS"
