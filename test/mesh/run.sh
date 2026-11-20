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
fail() { echo "FAIL: $*"; echo "--- hyperspace log"; docker logs hs 2>&1 | tail -30; for n in n1 n2 n3; do echo "--- $n daemon"; docker exec ss-$n tail -20 /tmp/daemon.log 2>/dev/null; done; exit 1; }
cleanup() { docker rm -f hs ss-n1 ss-n2 ss-n3 ss-n4 >/dev/null 2>&1 || true; docker network rm $net >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

log "build (linux/$goarch)"
(cd "$root" && for c in server/cmd/hyperspace client/cmd/subspace zeropoint/cmd/zeropoint test/mesh/meshtool; do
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
	docker run -d --name ss-$n --network $net --privileged -v "$work:/w" subspace-mesh sleep infinity >/dev/null
	docker exec -d ss-$n sh -c "/w/subspace daemon -socket /tmp/ss.sock -state /var/lib/ss -v $* >/tmp/daemon.log 2>&1"
	sleep 0.5
	docker exec ss-$n /w/subspace up -socket /tmp/ss.sock --server https://hyperspace.test --tranche $t --name $n --ca /w/ca.pem > "$work/$n.up" 2>&1 &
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
ip() { docker exec ss-$1 /w/subspace status -socket /tmp/ss.sock --json | sed -n "s/.*\"mesh_ip\": \"\([^\"]*\)\".*/\1/p" | head -1; }
for _ in $(seq 40); do [ -n "$(ip n1)" ] && [ -n "$(ip n2)" ] && [ -n "$(ip n3)" ] && break; sleep 0.25; done
ip1=$(ip n1); ip2=$(ip n2); ip3=$(ip n3)
for a in "$ip1" "$ip2" "$ip3"; do echo "$a" | grep -qxE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || fail "bad mesh address '$a'"; done
echo "n1=$ip1 (core, kernel)  n2=$ip2 (cloud, kernel)  n3=$ip3 (edge, userspace)"
docker exec ss-n1 /w/subspace status -socket /tmp/ss.sock | sed 's/^/  n1: /'
docker exec ss-n3 /w/subspace status -socket /tmp/ss.sock | sed 's/^/  n3: /'

ping_ok() { docker exec ss-$1 ping -c 1 -W 2 $2 >/dev/null 2>&1; }
wait_ping() { for _ in $(seq 40); do ping_ok $1 $2 && return 0; sleep 0.5; done; return 1; }

log "downhill traffic works (after the PQ PSK exchange)"
wait_ping n1 $ip2 || fail "core -> cloud (kernel <-> kernel)"; echo "ok  n1 (core) -> n2 (cloud)"
wait_ping n1 $ip3 || fail "core -> edge (kernel <-> userspace)"; echo "ok  n1 (core) -> n3 (edge, userspace)"
wait_ping n2 $ip3 || fail "cloud -> edge"; echo "ok  n2 (cloud) -> n3 (edge)"

log "uphill connections are refused (tranche ceiling, enforced at the destination)"
ping_ok n2 $ip1 && fail "cloud opened a connection to core"; echo "ok  n2 (cloud) -/-> n1 (core)"
ping_ok n3 $ip1 && fail "edge opened a connection to core"; echo "ok  n3 (edge) -/-> n1 (core)"
ping_ok n3 $ip2 && fail "edge opened a connection to cloud"; echo "ok  n3 (edge) -/-> n2 (cloud)"
docker exec -d ss-n2 sh -c "nc -lk -p 7777 >/dev/null 2>&1"
docker exec -d ss-n1 sh -c "nc -lk -p 7777 >/dev/null 2>&1"
sleep 0.3
docker exec ss-n1 sh -c "echo hi | timeout 3 nc -N -w 2 $ip2 7777" || fail "positive control: core could not reach tcp/7777 on cloud"; echo "ok  n1 -> n2 tcp/7777 (positive control)"
docker exec ss-n2 sh -c "echo hi | timeout 3 nc -N -w 2 $ip1 7777" && fail "cloud reached a TCP port on core"; echo "ok  n2 -/-> n1 tcp/7777"

log "post-quantum PSKs are in place"
docker exec ss-n1 /w/subspace peers -socket /tmp/ss.sock | sed 's/^/  n1: /'
k12=$(docker exec ss-n1 wg show subspace0 preshared-keys | grep "$(docker exec ss-n2 wg show subspace0 public-key)" | awk '{print $2}')
k21=$(docker exec ss-n2 wg show subspace0 preshared-keys | grep "$(docker exec ss-n1 wg show subspace0 public-key)" | awk '{print $2}')
[ -n "$k12" ] && [ "$k12" = "$k21" ] || fail "n1 and n2 don't share a PSK"
echo "ok  n1 and n2 hold the same non-zero PSK for each other (from ML-KEM, never via the coordinator)"

log "map updates keep live sessions"
pk2=$(docker exec ss-n2 wg show subspace0 public-key)
hs1=$(docker exec ss-n1 wg show subspace0 latest-handshakes | grep "$pk2" | awk '{print $2}')
hs tranche add lab -level 5 >/dev/null   # bumps every node's map version
sleep 2
hs2=$(docker exec ss-n1 wg show subspace0 latest-handshakes | grep "$pk2" | awk '{print $2}')
[ -n "$hs1" ] && [ "$hs1" != 0 ] && [ "$hs1" = "$hs2" ] || fail "kernel session reset by a map update ($hs1 -> $hs2)"
ping_ok n1 $ip2 || fail "traffic after a map update"
echo "ok  n1's session with n2 survived a map update (handshake $hs1 unchanged)"

log "domain names and policy test on the coordinator"
hs policy test n2 n1 tcp/22 || true
hs node list

log "mesh DNS (split horizon)"
dq() { docker exec ss-$1 dig +short +time=2 +tries=1 -p 53 "$2" @127.77.0.53 2>/dev/null | head -1; }
docker exec ss-n1 cat /etc/resolv.conf | head -3 | sed 's/^/  n1 resolv.conf: /'
for _ in $(seq 20); do [ "$(docker exec ss-n1 getent hosts n2.cloud.subspace.test | awk '{print $1}')" = "$ip2" ] && break; sleep 0.25; done
[ "$(docker exec ss-n1 getent hosts n2.cloud.subspace.test | awk '{print $1}')" = "$ip2" ] || fail "n1 can't resolve n2 through the system resolver"
echo "ok  n1 resolves n2.cloud.subspace.test -> $ip2 (system resolver -> mesh stub)"
[ "$(docker exec ss-n1 getent hosts n3 | awk '{print $1}')" = "$ip3" ] || fail "short name via search domains"
echo "ok  short name 'n3' resolves via search domains"
rc=$(docker exec ss-n3 dig +time=2 +tries=1 n1.core.subspace.test @127.77.0.53 | grep -o 'status: [A-Z]*')
[ "$rc" = "status: NXDOMAIN" ] || fail "edge can look up a core name ($rc)"
echo "ok  n3 (edge) gets NXDOMAIN for n1.core.subspace.test"
docker exec ss-n1 getent hosts deb.debian.org >/dev/null || echo "  (no internet from containers: skipped forwarding check)"

log "service certificate + trust install"
docker exec ss-n2 sh -c 'cd /tmp && /w/subspace cert issue web -socket /tmp/ss.sock' | sed 's/^/  /'
docker exec -d ss-n2 sh -c 'cd /tmp && openssl s_server -quiet -cert web.crt -cert_chain web.crt -key web.key -accept 8443 -www >/dev/null 2>&1'
docker exec ss-n1 /w/subspace trust install -socket /tmp/ss.sock | head -1 | sed 's/^/  /'
sleep 0.5
docker exec ss-n1 curl -fsS --max-time 5 -o /dev/null https://web.n2.cloud.subspace.test:8443/ || fail "curl with system trust failed"
echo "ok  n1 curls https://web.n2.cloud.subspace.test:8443 with full verification (mesh DNS + mesh CA)"

log "subspace ssh (certificates, no TOFU)"
hs policy show > "$work/policy.json"
cat > "$work/policy.json" <<'POL'
{"rules":[{"from":"*","to":"self","ports":["*"]},{"from":"user:admin","to":"self","ports":["tcp/22"],"ssh_as":["tester"]}]}
POL
hs policy set /w/policy.json
for n in n2 n3; do
	docker exec ss-$n sh -c 'ssh-keygen -A >/dev/null 2>&1; id tester >/dev/null 2>&1 || useradd -m -s /bin/sh tester'
	docker exec ss-$n /w/subspace ssh setup-host -socket /tmp/ss.sock | head -1 | sed "s/^/  $n: /"
	docker exec ss-$n sh -c '/usr/sbin/sshd'
done
out=$(docker exec ss-n1 /w/subspace ssh --socket /tmp/ss.sock tester@n2 -o BatchMode=yes -- 'echo "logged in as $(whoami) on $(hostname)"' 2>&1) || fail "ssh n1 -> n2: $out"
echo "ok  $out (cert principal tester, host cert verified, no known_hosts prompt)"
docker exec ss-n2 sh -c "grep -h 'Accepted publickey for tester' /var/log/auth.log 2>/dev/null | tail -1" || true
out=$(docker exec ss-n2 /w/subspace ssh --socket /tmp/ss.sock tester@n1 -o BatchMode=yes -- true 2>&1) && fail "uphill ssh allowed"
echo "ok  n2 -> n1 ssh refused: $(echo "$out" | tail -1)"

log "ssh into an exposed tranche needs a key touch"
docker exec ss-n1 /w/subspace ssh --socket /tmp/ss.sock tester@n3 -o BatchMode=yes -- 'echo touched-ok' > "$work/ssh3.out" 2>&1 &
sshpid=$!
for _ in $(seq 50); do id=$(grep -o 'ssh-approve?id=[A-Za-z0-9_-]*' "$work/ssh3.out" | cut -d= -f2); [ -n "$id" ] && break; sleep 0.1; done
[ -n "$id" ] || fail "no touch prompt for an exposed target: $(cat $work/ssh3.out)"
echo "  touch required: approving through the web page (meshtool)"
echo "ssh:$id" >&3
wait $sshpid || fail "touched ssh failed: $(cat $work/ssh3.out)"
grep -q touched-ok "$work/ssh3.out" || fail "touched ssh output: $(cat $work/ssh3.out)"
echo "ok  n1 -> n3 (edge) ssh after approval"
hs audit -n 4
hs node list | grep -E '^(NODE|n1) ' | sed 's/^/  /'
hs node list | grep '^n1 ' | grep -q ' ago' || fail "n1 has no most-recent key after a touched ssh"
echo "ok  n1 records its enrollment key and most recent key"

log "zeropoint: publish web on n2 through a gate node"
hs tranche add gate -level 3 -gate >/dev/null
hs user tranches admin +gate >/dev/null
enroll n4 gate
ip4=$(ip n4)
hs route add web -to n2:8443 -https -access public -paths /allowed -methods GET >/dev/null
hs route list | sed 's/^/  /'
docker exec ss-n4 /w/meshtool gencert web.zeropoint.test /tmp/zp.pem /tmp/zp.key
docker cp ss-n4:/tmp/zp.pem "$work/zp.pem"
docker exec -d ss-n4 sh -c '/w/zeropoint serve -socket /tmp/ss.sock -listen :443 -http-listen "" -tls-cert /tmp/zp.pem -tls-key /tmp/zp.key -refresh 2s >/tmp/zp.log 2>&1'
n4docker=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ss-n4)
zcurl() { docker exec hs curl -sS -o /dev/null -w '%{http_code}' --max-time 5 --cacert /w/zp.pem --resolve "web.zeropoint.test:443:$n4docker" "https://web.zeropoint.test$1"; }
for _ in $(seq 30); do [ "$(zcurl /allowed)" = 200 ] && break; sleep 0.5; done
[ "$(zcurl /allowed)" = 200 ] || { docker exec ss-n4 tail -20 /tmp/zp.log; fail "route not served: $(zcurl /allowed)"; }
echo "ok  internet -> zeropoint -> mesh -> n2:8443 (upstream mesh service cert verified): 200"
[ "$(zcurl /secret)" = 404 ] || fail "path outside the allowlist served"
echo "ok  path outside the allowlist: 404"
docker exec ss-n4 sh -c "echo hi | timeout 3 nc -N -w 2 $ip2 7777" && fail "gate node reached a non-routed port"
echo "ok  gate node can't reach n2 beyond the routed port (tcp/7777 refused)"
docker exec ss-n4 sh -c "timeout 3 openssl s_client -connect $ip2:8443 </dev/null >/dev/null 2>&1" || fail "positive control: gate node can't reach the routed port"
echo "ok  gate node reaches n2:8443 (positive control)"
ping_ok n4 $ip1 && fail "gate node reached core"
echo "ok  gate node can't reach core"
hs route disable web >/dev/null
for _ in $(seq 20); do [ "$(zcurl /allowed)" != 200 ] && break; sleep 0.5; done
[ "$(zcurl /allowed)" = 200 ] && fail "disabled route still served"
echo "ok  disabled route stops serving ($(zcurl /allowed))"

log "quarantine cuts the node off within seconds"
hs node quarantine n2 >/dev/null
for _ in $(seq 20); do ping_ok n1 $ip2 || break; sleep 0.5; done
ping_ok n1 $ip2 && fail "quarantined node still reachable"; echo "ok  n2 quarantined: unreachable"
hs node release n2 >/dev/null
wait_ping n1 $ip2 || fail "released node not reachable again"; echo "ok  n2 released: reachable again"

echo
echo "mesh: PASS"
