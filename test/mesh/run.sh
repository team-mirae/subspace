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
rid=$$
net=subspace-mesh-$rid
arch=$(docker info --format '{{.Architecture}}'); case $arch in aarch64|arm64) goarch=arm64;; *) goarch=amd64;; esac
log() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*"; echo "--- master log"; docker logs hs$rid 2>&1 | tail -30; for n in n1 n2 n3; do echo "--- $n daemon"; docker exec ss$rid-$n tail -20 /tmp/daemon.log 2>/dev/null; done; exit 1; }
cleanup() { docker rm -f www$rid lan$rid nbr$rid hs$rid ss$rid-n1 ss$rid-n2 ss$rid-n3 ss$rid-n4 ss$rid-n5 ss$rid-n6 ss$rid-n7 ss$rid-n8 >/dev/null 2>&1 || true; docker network rm $net inet$rid lan$rid >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

log "build (linux/$goarch)"
# Test release keys (subspace update): every binary trusts them instead of
# the production KMS keys.
relkeys=$(cd "$root" && go run ./scripts/releasetool testkeys "$work/relkeys.json")
relflag="-X github.com/team-mirae/subspace/core/release.testKeys=$relkeys"
(cd "$root" && for c in master/cmd/master client/cmd/subspace midway/cmd/midway test/mesh/meshtool; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -ldflags "$relflag" -o "$work/$(basename $c)" ./$c; done)
docker build -q -t subspace-mesh "$here" >/dev/null
docker network create $net >/dev/null

# The test mesh has a range of its own: Docker forwards stray test packets out
# through the host, and when that is itself on a mesh of the same range, that
# mesh's nodes answer for the test's.
log "coordinator"
docker run -d --name hs$rid --network $net --network-alias hyperspace.test -v "$work:/w" subspace-mesh sleep infinity >/dev/null
hs() { docker exec hs$rid /w/master "$@" -data /var/lib/hs -env /var/lib/hs.env; }
# Written inside the container, like the KEK: serve refuses a .env that
# belongs to anyone but root or the user it runs as, and who owns a file on
# the shared directory depends on the Docker host.
docker exec hs$rid sh -c "printf 'MASTER_KEK_FILE=/var/lib/hs-kek\n' > /var/lib/hs.env"
docker exec hs$rid /w/meshtool gencert hyperspace.test /w/ca.pem /w/key.pem
hs init -control-host hyperspace.test -mesh-domain subspace.test -gate-domain midway.test -mesh-cidr 10.192.0.0/12 -admin admin -hardware-keys warn >/dev/null
hs tranche add core -level 0 >/dev/null
hs tranche add cloud -level 1 -routable >/dev/null
hs tranche add edge -level 2 -exposed -routable >/dev/null
hs user tranches admin +core +cloud +edge
docker exec -d hs$rid sh -c '/w/master serve -data /var/lib/hs -env /var/lib/hs.env -listen :443 -http-listen "" -tls-cert /w/ca.pem -tls-key /w/key.pem >/tmp/hs.log 2>&1'
sleep 1
link=$(hs user register-link admin | grep -o 'https://[^ ]*')

log "admin security key (meshtool)"
mkfifo "$work/codes"
docker exec -i hs$rid /w/meshtool approver https://hyperspace.test /w/ca.pem admin "$link" < "$work/codes" > "$work/approver.log" 2>&1 &
exec 3>"$work/codes"
for _ in $(seq 50); do grep -q registered "$work/approver.log" 2>/dev/null && break; sleep 0.1; done
grep -q registered "$work/approver.log" || fail "approver could not register the key: $(cat $work/approver.log)"

log "nodes"
enroll() { # name tranche [daemon flags]
	n=$1; t=$2; shift 2
	docker run -d --name ss$rid-$n --network $net --privileged -v "$work:/w" subspace-mesh sleep infinity >/dev/null
	# An unprivileged CLI user (subspace group) and midway's user
	# (midway group, gate socket only), as an install would set them up.
	docker exec ss$rid-$n sh -c 'groupadd subspace && groupadd midway && useradd -M -g subspace member && useradd -M -g midway mw'
	# Supervised like launchd/systemd would: restarted when it exits.
	bin=${SSBIN:-/w/subspace}
	docker exec -d ss$rid-$n sh -c "while :; do $bin daemon -socket /tmp/ss.sock -state /var/lib/ss -v $* >>/tmp/daemon.log 2>&1; sleep 0.5; done"
	sleep 0.5
	docker exec ss$rid-$n $bin up -socket /tmp/ss.sock --server https://hyperspace.test --tranche $t --name $n --ca /w/ca.pem > "$work/$n.up" 2>&1 &
	for _ in $(seq 50); do code=$(grep -oE '[B-Z]{4}-[B-Z]{4}' "$work/$n.up" 2>/dev/null | head -1); [ -n "$code" ] && break; sleep 0.1; done
	[ -n "$code" ] || fail "$n printed no user code: $(cat $work/$n.up)"
	echo "$code" >&3
	for _ in $(seq 100); do grep -q "Enrolled as" "$work/$n.up" && break; sleep 0.1; done
	grep -q "Enrolled as" "$work/$n.up" || fail "$n not enrolled: $(cat $work/$n.up) / $(cat $work/approver.log)"
	echo "$n: $(grep 'Enrolled as' $work/$n.up)"
}
enroll n1 core -kernel
enroll n2 cloud -kernel
enroll n3 edge -userspace
ip() { docker exec ss$rid-$1 /w/subspace status -socket /tmp/ss.sock --json | sed -n "s/.*\"mesh_ip\": \"\([^\"]*\)\".*/\1/p" | head -1; }
for _ in $(seq 40); do [ -n "$(ip n1)" ] && [ -n "$(ip n2)" ] && [ -n "$(ip n3)" ] && break; sleep 0.25; done
ip1=$(ip n1); ip2=$(ip n2); ip3=$(ip n3)
for a in "$ip1" "$ip2" "$ip3"; do echo "$a" | grep -qxE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || fail "bad mesh address '$a'"; done
echo "n1=$ip1 (core, kernel)  n2=$ip2 (cloud, kernel)  n3=$ip3 (edge, userspace)"
docker exec ss$rid-n1 /w/subspace status -socket /tmp/ss.sock | sed 's/^/  n1: /'
docker exec ss$rid-n3 /w/subspace status -socket /tmp/ss.sock | sed 's/^/  n3: /'

ping_ok() { docker exec ss$rid-$1 ping -c 1 -W 2 $2 >/dev/null 2>&1; }
wait_ping() { for _ in $(seq 40); do ping_ok $1 $2 && return 0; sleep 0.5; done; return 1; }

log "downhill traffic works (after the PQ PSK exchange)"
wait_ping n1 $ip2 || fail "core -> cloud (kernel <-> kernel)"; echo "ok  n1 (core) -> n2 (cloud)"
wait_ping n1 $ip3 || fail "core -> edge (kernel <-> userspace)"; echo "ok  n1 (core) -> n3 (edge, userspace)"
wait_ping n2 $ip3 || fail "cloud -> edge"; echo "ok  n2 (cloud) -> n3 (edge)"

log "uphill connections are refused (tranche ceiling, enforced at the destination)"
ping_ok n2 $ip1 && fail "cloud opened a connection to core"; echo "ok  n2 (cloud) -/-> n1 (core)"
ping_ok n3 $ip1 && fail "edge opened a connection to core"; echo "ok  n3 (edge) -/-> n1 (core)"
ping_ok n3 $ip2 && fail "edge opened a connection to cloud"; echo "ok  n3 (edge) -/-> n2 (cloud)"
docker exec -d ss$rid-n2 sh -c "nc -lk -p 7777 >/dev/null 2>&1"
docker exec -d ss$rid-n1 sh -c "nc -lk -p 7777 >/dev/null 2>&1"
sleep 0.3
docker exec ss$rid-n1 sh -c "echo hi | timeout 3 nc -N -w 2 $ip2 7777" || fail "positive control: core could not reach tcp/7777 on cloud"; echo "ok  n1 -> n2 tcp/7777 (positive control)"
docker exec ss$rid-n2 sh -c "echo hi | timeout 3 nc -N -w 2 $ip1 7777" && fail "cloud reached a TCP port on core"; echo "ok  n2 -/-> n1 tcp/7777"

log "a container published on a node's mesh address is reached through the mesh only"
# As a container runtime does it: a rule of n3's own rewrites what comes for
# port 5432 of its mesh address to a "container" behind a bridge.
was_fwd=$(docker exec ss$rid-n3 cat /proc/sys/net/ipv4/ip_forward)
docker exec ss$rid-n3 sh -ec '
	echo 1 > /proc/sys/net/ipv4/ip_forward
	for n in 1 2; do
		ip netns add box$n
		ip link add br-box$n type bridge
		ip link add vbox$n type veth peer name eth0 netns box$n
		ip link set vbox$n master br-box$n
		ip addr add 203.0.113.$((n * 16 + 1))/28 dev br-box$n
		ip link set vbox$n up
		ip link set br-box$n up
		ip -n box$n addr add 203.0.113.$((n * 16 + 2))/28 dev eth0
		ip -n box$n link set lo up
		ip -n box$n link set eth0 up
		ip -n box$n route add default via 203.0.113.$((n * 16 + 1))
	done
	nft "add table ip publish; add chain ip publish pre { type nat hook prerouting priority -100; }; add rule ip publish pre ip daddr '$ip3' tcp dport 5432 dnat to 203.0.113.18"'
docker exec -d ss$rid-n3 ip netns exec box1 sh -c 'while :; do echo box | nc -l -p 5432 -q 1; done'
published() { docker exec $1 sh -c "${2:-} nc -w 2 $ip3 5432 </dev/null" 2>/dev/null || true; }
reaches() { for _ in $(seq 10); do [ "$(published "$@")" = box ] && return 0; sleep 0.5; done; return 1; }
reaches ss$rid-n1 || fail "n1 can't reach the container published on n3's mesh address"
echo "ok  n1 -> n3 tcp/5432 reaches the container behind it"
# The daemon finds the containers' bridges itself, within a few seconds.
reaches ss$rid-n3 'ip netns exec box2' || fail "a container on n3 can't reach the published port: $(docker exec ss$rid-n3 nft list table inet subspace)"
echo "ok  another container on n3 does too"
# A neighbour on n3's own network that sends the mesh address to n3.
docker run -d --name nbr$rid --network $net --privileged subspace-mesh sleep infinity >/dev/null
docker exec nbr$rid ip route add $ip3/32 via $(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" ss$rid-n3)
dropped() { docker exec ss$rid-n3 nft list chain inet subspace guard | grep -q 'counter packets [1-9][0-9]* bytes [0-9]* drop'; }
for _ in 1 2 3; do # (the counter starts over when the daemon installs the table again)
	got=$(published nbr$rid)
	[ -z "$got" ] || fail "a neighbour on n3's network reached the container published on its mesh address: $got"
	dropped && break
done
dropped || fail "the guard dropped nothing: $(docker exec ss$rid-n3 nft list table inet subspace)"
echo "ok  a neighbour on n3's own network doesn't (dropped before n3's NAT)"
docker rm -f nbr$rid >/dev/null
docker exec ss$rid-n3 sh -c "pkill -f '[n]c -l -p 5432'; nft delete table ip publish; ip netns del box1; ip netns del box2; ip link del br-box1; ip link del br-box2; echo $was_fwd > /proc/sys/net/ipv4/ip_forward"

log "a daemon restart on a userspace node keeps the connections into it (the filter's flow table is carried over)"
docker exec -d ss$rid-n3 sh -c "nc -l -p 7900 >/tmp/held 2>&1"
sleep 0.3
docker exec -d ss$rid-n1 sh -c "(echo before; sleep 6; echo after) | nc -N -w 30 $ip3 7900"
for _ in $(seq 20); do docker exec ss$rid-n3 grep -q before /tmp/held 2>/dev/null && break; sleep 0.25; done
docker exec ss$rid-n3 grep -q before /tmp/held || fail "n1 -> n3 tcp/7900 didn't connect"
echo '{"cmd":"reexec"}' | docker exec -i ss$rid-n3 nc -NU /tmp/ss.sock >/dev/null
for _ in $(seq 80); do docker exec ss$rid-n3 grep -q after /tmp/held 2>/dev/null && break; sleep 0.25; done
docker exec ss$rid-n3 grep -q after /tmp/held || fail "the connection into n3 (userspace) was cut by its daemon's restart"
echo "ok  n1 -> n3 tcp/7900 opened before n3's daemon re-executed still delivers after"
wait_ping n1 $ip3 || fail "n3 not back after its restart"
# The other direction, as `subspace update` over mesh ssh needs it: after the
# restart n3 says something, waits, and closes; n1 must see the close (it
# never did while n1's ACKs were dropped: the FIN stayed queued behind
# unacknowledged data).
docker exec -d ss$rid-n3 sh -c "(sleep 7; echo bye; sleep 1) | nc -l -N -p 7901 >/dev/null 2>&1"
sleep 0.3
docker exec -d ss$rid-n1 bash -c "exec 3<>/dev/tcp/$ip3/7901; cat <&3 >/tmp/got; echo closed >>/tmp/got"
sleep 1
echo '{"cmd":"reexec"}' | docker exec -i ss$rid-n3 nc -NU /tmp/ss.sock >/dev/null
for _ in $(seq 100); do docker exec ss$rid-n1 grep -q closed /tmp/got 2>/dev/null && break; sleep 0.25; done
docker exec ss$rid-n1 grep -q bye /tmp/got || fail "n3's data after its restart didn't reach n1"
docker exec ss$rid-n1 grep -q closed /tmp/got || fail "n1 got n3's data after the restart but never its close"
echo "ok  n3 closes a connection after its restart and n1 sees the close"
wait_ping n1 $ip3 || fail "n3 not back after its second restart"

log "post-quantum PSKs are in place"
docker exec ss$rid-n1 /w/subspace peers -socket /tmp/ss.sock | sed 's/^/  n1: /'
k12=$(docker exec ss$rid-n1 wg show subspace0 preshared-keys | grep "$(docker exec ss$rid-n2 wg show subspace0 public-key)" | awk '{print $2}')
k21=$(docker exec ss$rid-n2 wg show subspace0 preshared-keys | grep "$(docker exec ss$rid-n1 wg show subspace0 public-key)" | awk '{print $2}')
[ -n "$k12" ] && [ "$k12" = "$k21" ] || fail "n1 and n2 don't share a PSK"
echo "ok  n1 and n2 hold the same non-zero PSK for each other (from keyx: P-521 + ML-KEM-1024, never via the master)"

log "map updates keep live sessions"
pk2=$(docker exec ss$rid-n2 wg show subspace0 public-key)
hs1=$(docker exec ss$rid-n1 wg show subspace0 latest-handshakes | grep "$pk2" | awk '{print $2}')
hs tranche add lab -level 5 >/dev/null   # bumps every node's map version
sleep 2
hs2=$(docker exec ss$rid-n1 wg show subspace0 latest-handshakes | grep "$pk2" | awk '{print $2}')
[ -n "$hs1" ] && [ "$hs1" != 0 ] && [ "$hs1" = "$hs2" ] || fail "kernel session reset by a map update ($hs1 -> $hs2)"
ping_ok n1 $ip2 || fail "traffic after a map update"
echo "ok  n1's session with n2 survived a map update (handshake $hs1 unchanged)"

log "the key exchange travels in sealed frames (both clients list pq-sealed-frames, the master passes it on)"
# Counted where they arrive, by the first three bytes of the datagram: "SQ"
# and the version, 2 sealed and 1 in the clear. The next rotation is at most
# 30 s away.
for n in n1 n2; do docker exec -i ss$rid-$n nft -f - <<'EOF'
table inet pqwatch {
	counter sealed {}
	counter clear {}
	chain in {
		type filter hook input priority -300;
		meta l4proto udp @th,64,24 0x535102 counter name sealed
		meta l4proto udp @th,64,24 0x535101 counter name clear
	}
}
EOF
done
pqcount() { docker exec ss$rid-$1 nft list counter inet pqwatch $2 | grep -o 'packets [0-9]*' | cut -d' ' -f2; }
for _ in $(seq 90); do [ "$(pqcount n1 sealed)" -ge 4 ] && [ "$(pqcount n2 sealed)" -ge 4 ] && break; sleep 0.5; done
[ "$(pqcount n1 sealed)" -ge 4 ] && [ "$(pqcount n2 sealed)" -ge 4 ] || fail "no sealed key exchange in 45 s (n1 $(pqcount n1 sealed) sealed, $(pqcount n1 clear) in the clear; n2 $(pqcount n2 sealed), $(pqcount n2 clear))"
[ "$(pqcount n1 clear)" = 0 ] && [ "$(pqcount n2 clear)" = 0 ] || fail "key exchange frames in the clear (n1 $(pqcount n1 clear), n2 $(pqcount n2 clear))"
for n in n1 n2; do docker exec ss$rid-$n nft delete table inet pqwatch; done
ping_ok n1 $ip2 || fail "traffic after a sealed rotation"
echo "ok  a rotation of n1 with its peers: every frame sealed, none in the clear"

log "domain names and policy test on the coordinator"
hs policy test n2 n1 tcp/22 || true
hs node list

log "mesh DNS (split horizon)"
dq() { docker exec ss$rid-$1 dig +short +time=2 +tries=1 -p 53 "$2" @127.77.0.53 2>/dev/null | head -1; }
docker exec ss$rid-n1 cat /etc/resolv.conf | head -3 | sed 's/^/  n1 resolv.conf: /'
for _ in $(seq 20); do [ "$(docker exec ss$rid-n1 getent hosts n2.cloud.subspace.test | awk '{print $1}')" = "$ip2" ] && break; sleep 0.25; done
[ "$(docker exec ss$rid-n1 getent hosts n2.cloud.subspace.test | awk '{print $1}')" = "$ip2" ] || fail "n1 can't resolve n2 through the system resolver"
echo "ok  n1 resolves n2.cloud.subspace.test -> $ip2 (system resolver -> mesh stub)"
[ "$(docker exec ss$rid-n1 getent hosts n3 | awk '{print $1}')" = "$ip3" ] || fail "short name via search domains"
echo "ok  short name 'n3' resolves via search domains"
rc=$(docker exec ss$rid-n3 dig +time=2 +tries=1 n1.core.subspace.test @127.77.0.53 | grep -o 'status: [A-Z]*')
[ "$rc" = "status: NXDOMAIN" ] || fail "edge can look up a core name ($rc)"
echo "ok  n3 (edge) gets NXDOMAIN for n1.core.subspace.test"
docker exec ss$rid-n1 getent hosts deb.debian.org >/dev/null || echo "  (no internet from containers: skipped forwarding check)"

log "operator-defined DNS records and fallback resolvers"
hs dns set db n2 -comment "e2e: the database lives on n2" | sed 's/^/  /'
for _ in $(seq 40); do [ "$(docker exec ss$rid-n1 getent hosts db.subspace.test | awk '{print $1}')" = "$ip2" ] && break; sleep 0.25; done
[ "$(docker exec ss$rid-n1 getent hosts db.subspace.test | awk '{print $1}')" = "$ip2" ] || fail "n1 can't resolve the custom record db.subspace.test"
[ "$(docker exec ss$rid-n1 getent hosts db | awk '{print $1}')" = "$ip2" ] || fail "short custom name via the mesh search domain"
echo "ok  n1 resolves db.subspace.test (and 'db') -> n2 $ip2"
rc=$(docker exec ss$rid-n3 dig +time=2 +tries=1 db.subspace.test @127.77.0.53 | grep -o 'status: [A-Z]*')
[ "$rc" = "status: NXDOMAIN" ] || fail "edge resolves a record pointing at a node it can't reach ($rc)"
echo "ok  n3 (edge) gets NXDOMAIN for db.subspace.test (it may not reach n2)"
hs dns list | sed 's/^/  /'
docker exec ss$rid-n1 /w/subspace status -socket /tmp/ss.sock | grep '^dns:' | sed 's/^/  /' | grep -q '8.8.8.8:53' || fail "n1 status doesn't show the fallback resolvers"
echo "ok  n1 sends other names to 8.8.8.8, 8.8.4.4, 1.1.1.1, 1.0.0.1, then its own"
# Unreachable fallbacks: the node's own resolvers still answer.
hs dns upstream set 192.0.2.1 -comment "e2e: a black hole" | sed 's/^/  /'
sleep 1
if docker exec ss$rid-n1 getent hosts deb.debian.org >/dev/null 2>&1; then
	echo "ok  with an unreachable fallback, n1 still resolves deb.debian.org through its own resolvers"
else
	echo "  (no internet from containers: skipped the fallback-to-own check)"
fi
hs dns upstream default >/dev/null
hs dns delete db >/dev/null

log "service certificate + trust install"
# cert issue refuses a directory other users can write to (finding #54), so
# not /tmp: a directory of root's own.
docker exec ss$rid-n2 sh -c 'cd /tmp && /w/subspace cert issue web -socket /tmp/ss.sock' >/dev/null 2>&1 && fail "cert issue wrote a private key into /tmp"
docker exec ss$rid-n2 sh -c 'install -d -m 0700 /srv/web && cd /srv/web && /w/subspace cert issue web -socket /tmp/ss.sock' | sed 's/^/  /'
docker exec -d ss$rid-n2 sh -c 'cd /srv/web && openssl s_server -quiet -cert web.crt -cert_chain web.crt -key web.key -accept 8443 -www >/dev/null 2>&1'
docker exec ss$rid-n1 /w/subspace trust install -socket /tmp/ss.sock | head -1 | sed 's/^/  /'
sleep 0.5
docker exec ss$rid-n1 curl -fsS --max-time 5 -o /dev/null https://web.n2.cloud.subspace.test:8443/ || fail "curl with system trust failed"
echo "ok  n1 curls https://web.n2.cloud.subspace.test:8443 with full verification (mesh DNS + mesh CA)"

log "subspace ssh (certificates, no TOFU)"
hs policy show > "$work/policy.json"
cat > "$work/policy.json" <<'POL'
{"rules":[{"from":"*","to":"self","ports":["*"]},{"from":"user:admin","to":"self","ports":["tcp/22"],"ssh_as":["tester"]}]}
POL
hs policy set /w/policy.json
# n2: the daemon's built-in mesh sshd, no setup at all (the system sshd isn't
# even running). n3: the legacy path, system sshd configured by setup-host.
etc_ssh() { docker exec ss$rid-n2 sh -c 'find /etc/ssh -type f | sort | xargs sha256sum'; }
etc_before=$(etc_ssh)
docker exec ss$rid-n2 sh -c 'id tester >/dev/null 2>&1 || useradd -m -s /bin/sh tester'
for _ in $(seq 50); do docker exec ss$rid-n2 /w/subspace status -socket /tmp/ss.sock | grep -q '^ssh server on' && break; sleep 0.2; done
docker exec ss$rid-n2 /w/subspace status -socket /tmp/ss.sock | grep '^ssh server' | sed 's/^/  n2: /'
docker exec ss$rid-n2 /w/subspace status -socket /tmp/ss.sock | grep -q '^ssh server on' || fail "n2 built-in sshd not running: $(docker exec ss$rid-n2 /w/subspace status -socket /tmp/ss.sock)"
docker exec ss$rid-n3 sh -c 'ssh-keygen -A >/dev/null 2>&1; id tester >/dev/null 2>&1 || useradd -m -s /bin/sh tester'
docker exec ss$rid-n3 /w/subspace ssh setup-host -socket /tmp/ss.sock | head -1 | sed "s/^/  n3: /"
docker exec ss$rid-n3 sh -c '/usr/sbin/sshd'
out=$(docker exec ss$rid-n1 /w/subspace ssh --socket /tmp/ss.sock tester@n2 -o BatchMode=yes -- 'echo "logged in as $(whoami) on $(hostname)"' 2>&1) || fail "ssh n1 -> n2: $out"
echo "ok  $out (built-in sshd: cert principal tester, host cert verified, no known_hosts prompt, no setup)"
[ "$(etc_ssh)" = "$etc_before" ] || fail "/etc/ssh changed on n2"
echo "ok  n2 /etc/ssh untouched"
sshport=$(docker exec ss$rid-n2 /w/subspace status -socket /tmp/ss.sock | sed -n 's/^ssh server on .* port \([0-9]*\) .*/\1/p')
docker exec ss$rid-n1 nc -z -w 3 $ip2 $sshport || fail "positive control: n1 can't reach n2's sshd port $sshport"
docker exec ss$rid-n2 /w/subspace ssh server off -socket /tmp/ss.sock | sed 's/^/  n2: /'
docker exec ss$rid-n1 nc -z -w 3 $ip2 $sshport && fail "ssh server off left port $sshport open"
echo "ok  ssh server off closes port $sshport"
docker exec ss$rid-n2 /w/subspace ssh server on -socket /tmp/ss.sock | sed 's/^/  n2: /'
out=$(docker exec ss$rid-n1 /w/subspace ssh --socket /tmp/ss.sock tester@n2 -o BatchMode=yes -- 'echo back' 2>&1) || fail "ssh after server on: $out"
echo "ok  ssh server on: logins work again"
docker exec ss$rid-n2 sh -c "grep -h 'Accepted publickey for tester' /var/log/auth.log 2>/dev/null | tail -1" || true
out=$(docker exec ss$rid-n2 /w/subspace ssh --socket /tmp/ss.sock tester@n1 -o BatchMode=yes -- true 2>&1) && fail "uphill ssh allowed"
echo "ok  n2 -> n1 ssh refused: $(echo "$out" | tail -1)"

log "ssh certificates are bound to their target"
docker exec ss$rid-n2 grep -q "^AuthorizedPrincipalsCommand /.*/echo %u@n2.cloud.subspace.test$" /var/lib/ss/sshd/sshd_config || fail "n2 managed sshd has no principal binding: $(docker exec ss$rid-n2 cat /var/lib/ss/sshd/sshd_config)"
docker exec ss$rid-n3 grep -q "^AuthorizedPrincipalsCommand /.*/echo %u@n3.edge.subspace.test$" /etc/ssh/sshd_config.d/50-subspace.conf || fail "setup-host wrote no principal binding: $(docker exec ss$rid-n3 cat /etc/ssh/sshd_config.d/50-subspace.conf)"
echo "ok  managed sshd (n2) and setup-host (n3) accept only <login>@<own fqdn>"
# n6: a second node in n2's tranche (same user CA). A certificate n1 got for
# n2, copied out while the login runs, must not open n6.
enroll n6 cloud
docker exec ss$rid-n6 sh -c 'id tester >/dev/null 2>&1 || useradd -m -s /bin/sh tester'
for _ in $(seq 50); do docker exec ss$rid-n6 /w/subspace status -socket /tmp/ss.sock | grep -q '^ssh server on' && break; sleep 0.2; done
ip6=$(ip n6)
port6=$(docker exec ss$rid-n6 /w/subspace status -socket /tmp/ss.sock | sed -n 's/^ssh server on .* port \([0-9]*\) .*/\1/p')
[ -n "$port6" ] || fail "n6 built-in sshd not running"
wait_ping n1 $ip6 || fail "n1 can't reach n6"
docker exec ss$rid-n1 rm -rf /tmp/stolen
out=$(docker exec ss$rid-n1 /w/subspace ssh --socket /tmp/ss.sock tester@n2 -o BatchMode=yes -o PermitLocalCommand=yes -o 'LocalCommand=cp -r /tmp/subspace-ssh-* /tmp/stolen' -- 'echo n2-ok' 2>&1) || fail "ssh n1 -> n2 (copying the cert): $out"
docker exec ss$rid-n1 test -f /tmp/stolen/id-cert.pub || fail "cert not copied: $out"
docker exec ss$rid-n1 ssh-keygen -L -f /tmp/stolen/id-cert.pub | grep -A2 -E 'Principals|Critical' | sed 's/^/  /'
rawssh() { # node addr port: the copied cert, plain ssh, no host checking
	docker exec ss$rid-n1 ssh -F /dev/null -i /tmp/stolen/id -o CertificateFile=/tmp/stolen/id-cert.pub -o IdentitiesOnly=yes \
		-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 -o LogLevel=ERROR \
		-p "$3" tester@"$2" 'echo raw-ok' 2>&1
}
port2=$(docker exec ss$rid-n2 /w/subspace status -socket /tmp/ss.sock | sed -n 's/^ssh server on .* port \([0-9]*\) .*/\1/p')
out=$(rawssh n2 $ip2 $port2) || fail "positive control: copied cert refused by n2 itself: $out"
echo "ok  copied cert opens n2 (its target): $out"
out=$(rawssh n6 $ip6 $port6) && fail "cert for n2 opened n6: $out"
echo "ok  cert for n2 refused by n6 (same tranche, same user CA): $(echo "$out" | tail -1)"

log "a superadmin's ssh needs no touch, even into an exposed tranche"
# n3's built-in sshd off: the login goes to its system sshd on port 22,
# configured by setup-host (target-bound too). The admin from init is a
# superadmin: no approval link, no touch (fixed rule; the touch path for
# admins and users is covered by master/web's tests).
docker exec ss$rid-n3 /w/subspace ssh server off -socket /tmp/ss.sock | sed 's/^/  n3: /'
sleep 1
out=$(docker exec ss$rid-n1 /w/subspace ssh --socket /tmp/ss.sock tester@n3 -o BatchMode=yes -- 'echo untouched-ok' 2>&1) || fail "superadmin ssh to an exposed node: $out"
echo "$out" | grep -q 'ssh-approve' && fail "superadmin ssh asked for a touch: $out"
echo "$out" | grep -q untouched-ok || fail "superadmin ssh output: $out"
echo "ok  n1 -> n3 (edge, exposed) ssh as a superadmin: no touch (system sshd from setup-host, port 22)"
hs audit -n 4

log "midway: publish web on n2 through a gate node"
hs tranche add gate -level 3 -gate >/dev/null
hs user tranches admin +gate >/dev/null
enroll n4 gate -userspace
ip4=$(ip n4)
hs route add web -to n2:8443 -https -access public -paths /allowed -methods GET >/dev/null
hs route list | sed 's/^/  /'
docker exec ss$rid-n4 /w/meshtool gencert web.midway.test /tmp/mw.pem /tmp/mw.key
docker cp ss$rid-n4:/tmp/mw.pem "$work/mw.pem"
# asuser USER NODE CMD...: run CMD as an unprivileged user (stdin passed through).
asuser() { u=$1; n=$2; shift 2; docker exec -i ss$rid-$n setpriv --reuid "$u" --regid "$(docker exec ss$rid-$n id -g "$u" </dev/null)" --init-groups "$@"; }
asuser mw n4 /w/midway routes >/dev/null </dev/null || fail "midway's user can't fetch routes over the gate socket"
asuser mw n4 /w/subspace status -socket /tmp/ss.sock >/dev/null 2>&1 </dev/null && fail "midway's user can use the CLI socket"
echo '{"cmd":"status"}' | asuser mw n4 nc -NU /var/run/subspace-gate.sock | grep -q 'only answers gate' || fail "gate socket answered status"
echo "ok  midway's user: routes over the gate socket, nothing else"
asuser member n4 /w/subspace status -socket /tmp/ss.sock >/dev/null </dev/null || fail "subspace group member can't read status"
out=$(asuser member n4 /w/subspace logout -socket /tmp/ss.sock 2>&1 </dev/null) && fail "group member could log out: $out"
echo "$out" | grep -q 'needs root' || fail "group member logout: $out"
out=$(asuser member n4 /w/subspace up -socket /tmp/ss.sock --server https://evil.test --tranche gate 2>&1 </dev/null) && fail "group member could re-enroll: $out"
echo "ok  subspace group member: status yes; logout and up --server need root"
docker exec -d ss$rid-n4 sh -c '/w/midway serve -listen :443 -http-listen "" -tls-cert /tmp/mw.pem -tls-key /tmp/mw.key -refresh 2s >/tmp/mw.log 2>&1'
n4docker=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ss$rid-n4)
zcurl() { docker exec hs$rid curl -sS -o /dev/null -w '%{http_code}' --max-time 5 --cacert /w/mw.pem --resolve "web.midway.test:443:$n4docker" "https://web.midway.test$1"; }
for _ in $(seq 30); do [ "$(zcurl /allowed)" = 200 ] && break; sleep 0.5; done
[ "$(zcurl /allowed)" = 200 ] || { docker exec ss$rid-n4 tail -20 /tmp/mw.log; fail "route not served: $(zcurl /allowed)"; }
echo "ok  internet -> midway -> mesh -> n2:8443 (upstream mesh service cert verified): 200"
[ "$(zcurl /secret)" = 404 ] || fail "path outside the allowlist served"
echo "ok  path outside the allowlist: 404"
docker exec ss$rid-n4 sh -c "echo hi | timeout 3 nc -N -w 2 $ip2 7777" && fail "gate node reached a non-routed port"
echo "ok  gate node can't reach n2 beyond the routed port (tcp/7777 refused)"
docker exec ss$rid-n4 sh -c "timeout 3 openssl s_client -connect $ip2:8443 </dev/null >/dev/null 2>&1" || fail "positive control: gate node can't reach the routed port"
echo "ok  gate node reaches n2:8443 (positive control)"
ping_ok n4 $ip1 && fail "gate node reached core"
echo "ok  gate node can't reach core"
hs route disable web >/dev/null
for _ in $(seq 20); do [ "$(zcurl /allowed)" != 200 ] && break; sleep 0.5; done
[ "$(zcurl /allowed)" = 200 ] && fail "disabled route still served"
echo "ok  disabled route stops serving ($(zcurl /allowed))"

log "exit node: n3 sends its internet traffic through n4"
# "The internet": a network with a public-looking range (TEST-NET-2) that
# only n4 is on.
docker network create --subnet 198.51.100.0/24 inet$rid >/dev/null
docker run -d --name www$rid --network inet$rid --ip 198.51.100.80 subspace-mesh sh -c 'while :; do echo www | nc -l -p 80 -q 1; done' >/dev/null
docker network connect inet$rid ss$rid-n4
ping_ok n3 198.51.100.80 && fail "n3 reaches the outside network without an exit"
echo "ok  without an exit, n3 can't reach 198.51.100.80"
# An exit the map doesn't offer this node is refused, not saved for later.
out=$(docker exec ss$rid-n3 /w/subspace exit -socket /tmp/ss.sock n4 2>&1) && fail "exit chosen before the master allows it: $out"
echo "$out" | grep -q 'not chosen' || fail "exit before the master allows it: $out"
echo "ok  exit refused before the master allows it: $out"
hs node exit n4 admin | sed 's/^/  /'
# Chosen once the map that offers it has arrived.
for _ in $(seq 40); do docker exec ss$rid-n3 /w/subspace exit -socket /tmp/ss.sock n4 >/dev/null 2>&1 && break; sleep 0.25; done
for _ in $(seq 40); do docker exec ss$rid-n3 /w/subspace status -socket /tmp/ss.sock | grep -q 'through exit node n4' && break; sleep 0.25; done
docker exec ss$rid-n3 /w/subspace status -socket /tmp/ss.sock | grep -q 'through exit node n4' || fail "exit not in use: $(docker exec ss$rid-n3 /w/subspace status -socket /tmp/ss.sock)"
wait_ping n3 198.51.100.80 || fail "n3 can't reach the outside through n4: $(docker exec ss$rid-n3 ip route) / $(docker exec ss$rid-n4 tail -5 /tmp/daemon.log)"
echo "ok  n3 -> n4 (exit) -> 198.51.100.80: ping"
got=$(docker exec ss$rid-n3 sh -c 'nc -w 3 198.51.100.80 80 </dev/null')
[ "$got" = www ] || fail "tcp through the exit: '$got'"
echo "ok  tcp through the exit"
# What holds n3's traffic to the tunnel is a table, not the routes alone: a
# more specific route, as the network n3 is on could hand it (DHCP option
# 121, a router advertisement), takes nothing out beside the exit.
docker exec ss$rid-n3 nft list table inet subspace_out >/dev/null 2>&1 || fail "n3 uses an exit without its out guard: $(docker exec ss$rid-n3 /w/subspace status -socket /tmp/ss.sock | grep -i 'exit\|held')"
docker exec ss$rid-n3 /w/subspace status -socket /tmp/ss.sock | grep -qi 'not everything is held' && fail "n3 warns about its exit: $(docker exec ss$rid-n3 /w/subspace status -socket /tmp/ss.sock | grep -i held)"
docker exec ss$rid-n3 ip route add 198.51.100.80/32 dev eth0
docker exec ss$rid-n3 ping -c1 -W1 198.51.100.80 >/dev/null 2>&1 && fail "n3 reached the outside by a route beside the tunnel"
docker exec ss$rid-n3 nft list chain inet subspace_out output | grep -q 'counter packets [1-9][0-9]* bytes [0-9]* drop' || fail "the out guard dropped nothing: $(docker exec ss$rid-n3 nft list chain inet subspace_out output)"
docker exec ss$rid-n3 ip route del 198.51.100.80/32 dev eth0
wait_ping n3 198.51.100.80 || fail "n3 can't reach the outside through n4 after the route went"
wait_ping n1 $ip3 || fail "the mesh broke under the out guard (n1 -> n3)"
echo "ok  a more specific route from the network takes nothing out beside the exit (out guard)"
docker exec ss$rid-n4 /w/subspace status -socket /tmp/ss.sock | grep -q 'exit node for' || fail "n4 doesn't report being an exit"
wait_ping n1 $ip3 || fail "the mesh broke while n3 uses an exit (n1 -> n3)"
echo "ok  the mesh still works with the exit on (n1 -> n3)"
# A private network only n4 is on: n3's packets to it go into the tunnel
# (no closer route) and the exit must not forward them.
docker network create --subnet 192.168.77.0/24 lan$rid >/dev/null
docker run -d --name lan$rid --network lan$rid --ip 192.168.77.80 subspace-mesh sh -c 'while :; do echo lan | nc -l -p 80 -q 1; done' >/dev/null
docker network connect lan$rid ss$rid-n4
[ "$(docker exec ss$rid-n4 sh -c 'nc -w 3 192.168.77.80 80 </dev/null')" = lan ] || fail "positive control: n4 can't reach its private network"
got=$(docker exec ss$rid-n3 sh -c 'nc -w 3 192.168.77.80 80 </dev/null' 2>/dev/null || true)
[ -z "$got" ] || fail "n3 reached a private address through the exit: $got"
echo "ok  the exit doesn't forward to private addresses (192.168.77.80, which n4 itself reaches)"
# The daemon restarts under a stream of packets that have such a route beside
# the tunnel: none of them leaves, neither while no daemon runs nor before the
# next one has its exit back.
docker exec ss$rid-n3 nft 'add table ip leak; add chain ip leak out { type filter hook postrouting priority 0; }; add rule ip leak out oifname "eth0" ip daddr 198.51.100.80 counter'
leaked() { docker exec ss$rid-n3 nft list chain ip leak out | sed -n 's/.*counter packets \([0-9]*\) .*/\1/p'; }
docker exec ss$rid-n3 ip route add 198.51.100.80/32 dev eth0
was=$(docker exec ss$rid-n3 pgrep -x subspace)
docker exec ss$rid-n3 sh -c 'ping -q -i 0.02 -w 4 198.51.100.80 >/dev/null 2>&1 & sleep 0.5; pkill -TERM -x subspace; wait'
now=$(docker exec ss$rid-n3 pgrep -x subspace || true)
[ -n "$now" ] && [ "$now" != "$was" ] || fail "n3's daemon didn't restart (pid '$was', then '$now')"
[ "$(leaked)" = 0 ] || fail "$(leaked) packets left beside the exit while n3's daemon restarted"
docker exec ss$rid-n3 ip route del 198.51.100.80/32 dev eth0
wait_ping n3 198.51.100.80 || fail "n3 can't reach the outside through n4 after its daemon restarted"
echo "ok  a restart of the daemon lets nothing out beside the exit"
docker exec ss$rid-n3 /w/subspace exit -socket /tmp/ss.sock off >/dev/null
ping_ok n3 198.51.100.80 && fail "exit off: n3 still reaches the outside"
wait_ping n1 $ip3 || fail "n3 unreachable after the exit was turned off"
docker exec ss$rid-n3 nft list table inet subspace_out >/dev/null 2>&1 && fail "the out guard outlives the exit"
# (And the count above was one of packets that can leave.)
docker exec ss$rid-n3 sh -c 'ip route add 198.51.100.80/32 dev eth0; ping -c1 -W1 198.51.100.80 >/dev/null 2>&1; ip route del 198.51.100.80/32 dev eth0'
[ "$(leaked)" -gt 0 ] || fail "positive control: with the exit off nothing left by the route beside the tunnel"
docker exec ss$rid-n3 nft delete table ip leak
echo "ok  exit off: back to direct, mesh fine"
hs node exit n4 off >/dev/null

log "a coordinator restart doesn't stall the maps"
docker exec hs$rid pgrep -f "[m]aster serve" >/dev/null || fail "no coordinator to restart"
docker exec hs$rid sh -c 'pkill -f "[m]aster serve"; for i in $(seq 50); do pgrep -f "[m]aster serve" >/dev/null || exit 0; sleep 0.1; done; pkill -9 -f "[m]aster serve"; sleep 0.5; ! pgrep -f "[m]aster serve" >/dev/null' || fail "coordinator didn't stop"
docker exec -d hs$rid sh -c '/w/master serve -data /var/lib/hs -env /var/lib/hs.env -listen :443 -http-listen "" -tls-cert /w/ca.pem -tls-key /w/key.pem >>/tmp/hs.log 2>&1'
for _ in $(seq 50); do docker exec hs$rid curl -fsS --max-time 1 --cacert /w/ca.pem https://hyperspace.test/healthz >/dev/null 2>&1 && break; sleep 0.2; done
docker exec hs$rid curl -fsS --max-time 2 --cacert /w/ca.pem https://hyperspace.test/healthz >/dev/null || fail "coordinator didn't come back: $(docker exec hs$rid tail -5 /tmp/hs.log)"
echo "ok  coordinator restarted"
echo "  (the quarantine check below needs fresh maps after the restart)"

log "quarantine cuts the node off within seconds"
hs node quarantine n2 >/dev/null
for _ in $(seq 20); do ping_ok n1 $ip2 || break; sleep 0.5; done
ping_ok n1 $ip2 && fail "quarantined node still reachable: n1 peers: $(docker exec ss$rid-n1 /w/subspace peers -socket /tmp/ss.sock) / n2: $(docker exec ss$rid-n2 /w/subspace status -socket /tmp/ss.sock) / n1 wg: $(docker exec ss$rid-n1 wg show subspace0 allowed-ips) / route: $(docker exec ss$rid-n1 ip route get $ip2) / ping: $(docker exec ss$rid-n1 ping -c1 -W2 $ip2 | head -2) / n2 ss: $(docker exec ss$rid-n2 ss -tlnp | grep 418)"; echo "ok  n2 quarantined: unreachable"
docker exec ss$rid-n2 /w/subspace status -socket /tmp/ss.sock | grep -q '^ssh server off' || fail "quarantined node kept its sshd running"
echo "ok  n2 quarantined: built-in sshd stopped"
hs node release n2 >/dev/null
wait_ping n1 $ip2 || fail "released node not reachable again"; echo "ok  n2 released: reachable again"
for _ in $(seq 50); do docker exec ss$rid-n2 /w/subspace status -socket /tmp/ss.sock | grep -q '^ssh server on' && break; sleep 0.2; done
out=$(docker exec ss$rid-n1 /w/subspace ssh --socket /tmp/ss.sock tester@n2 -o BatchMode=yes -- 'echo back' 2>&1) || fail "ssh after release: $out"
echo "ok  n2 released: built-in sshd back"

log "subspace update (signed release from the coordinator, re-exec, reconnect)"
# n1 gets its own copy of the binary (the others share /w/subspace).
publish() { # version binary-file
	rel="$work/rel-$1"; rm -rf "$rel"; mkdir -p "$rel/linux-$goarch"
	cp "$2" "$rel/linux-$goarch/subspace"
	(cd "$root" && go run ./scripts/releasetool manifest "$1" "$rel" && go run ./scripts/releasetool testsign "$work/relkeys.json" "$rel")
	hs release publish /w/rel-$1 | sed 's/^/  /'
}
(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -ldflags "$relflag -X github.com/team-mirae/subspace/core.Version=v9.0.1" -o "$work/subspace-v9.0.1" ./client/cmd/subspace)
publish v9.0.1 "$work/subspace-v9.0.1"
docker exec ss$rid-n1 sh -c 'cp /w/subspace /usr/local/bin/subspace-n1' >/dev/null
# This build's version is "dev", which no release can be compared with: a
# daemon refuses to update from it (finding #71) unless it was started with
# -allow-dev-update.
out=$(docker exec ss$rid-n1 /w/subspace update -socket /tmp/ss.sock --check 2>&1) && fail "a dev build without -allow-dev-update took a release for an update: $out"
echo "$out" | grep -q 'allow-dev-update' || fail "update --check on a dev build: $out"
echo "ok  a dev build doesn't take a release for an update unless its daemon allows it"
# Restart n1's daemon from its own copy first, so the update replaces that.
# ([/] keeps pkill from matching this shell's own command line.)
docker exec ss$rid-n1 sh -c 'pkill -f "while :; do [/]w/subspace daemon"; pkill -f "[/]w/subspace daemon"; sleep 1' || true
docker exec -d ss$rid-n1 sh -c "while :; do /usr/local/bin/subspace-n1 daemon -socket /tmp/ss.sock -state /var/lib/ss -v -allow-dev-update >>/tmp/daemon.log 2>&1; sleep 0.5; done"
for _ in $(seq 40); do docker exec ss$rid-n1 /w/subspace status -socket /tmp/ss.sock 2>/dev/null | grep -q 'live session' && break; sleep 0.25; done
docker exec ss$rid-n1 /w/subspace update -socket /tmp/ss.sock --check | sed 's/^/  n1: /'
out=$(docker exec ss$rid-n1 /usr/local/bin/subspace-n1 update -socket /tmp/ss.sock 2>&1) || fail "update: $out"
echo "$out" | sed 's/^/  n1: /'
docker exec ss$rid-n1 /usr/local/bin/subspace-n1 version | grep -q v9.0.1 || fail "binary not replaced"
docker exec ss$rid-n1 test -f /usr/local/bin/subspace-n1.prev || fail "previous binary not kept"
wait_ping n1 $ip2 || fail "n1 didn't reconnect after the update"
echo "ok  n1 updated to v9.0.1, re-executed in place and reconnected (n1 -> n2 ping)"
out=$(docker exec ss$rid-n1 /usr/local/bin/subspace-n1 update -socket /tmp/ss.sock 2>&1)
echo "$out" | grep -q 'already up to date' || fail "second update: $out"
echo "ok  same version: nothing to do"

# From one release to the next only the difference is downloaded: the
# coordinator makes a delta once the release is on offer. (n1's own build was
# none it had, so the first update was the whole file.)
(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -ldflags "$relflag -X github.com/team-mirae/subspace/core.Version=v9.0.2" -o "$work/subspace-v9.0.2" ./client/cmd/subspace)
publish v9.0.2 "$work/subspace-v9.0.2"
for _ in $(seq 100); do docker exec hs$rid sh -c "ls /var/lib/hs/releases/v9.0.2/linux-$goarch/subspace.*.delta" >/dev/null 2>&1 && break; sleep 0.2; done
out=$(docker exec ss$rid-n1 /usr/local/bin/subspace-n1 update -socket /tmp/ss.sock 2>&1) || fail "update by a delta: $out"
echo "$out" | sed 's/^/  n1: /'
echo "$out" | grep -q 'downloaded what changed since v9.0.1' || fail "the update didn't use the delta: $out"
docker exec ss$rid-n1 cmp /usr/local/bin/subspace-n1 /w/subspace-v9.0.2 || fail "the binary made from the delta isn't the release"
wait_ping n1 $ip2 || fail "n1 didn't reconnect after the second update"
echo "ok  n1 updated to v9.0.2 by a delta from v9.0.1"

# A release whose binary doesn't come up is rolled back.
printf '#!/bin/sh\nexit 1\n' > "$work/broken"; chmod +x "$work/broken"
publish v9.0.3 "$work/broken"
out=$(docker exec ss$rid-n1 /usr/local/bin/subspace-n1 update -socket /tmp/ss.sock --timeout 8s 2>&1) && fail "broken update reported success: $out"
echo "$out" | tail -2 | sed 's/^/  n1: /'
# (Not refused before it got that far: a node may ask for the manifest ten
# times in a row, then once a minute, and this section does ask ten times.)
echo "$out" | grep -q 'rolling back' || fail "the broken release was not installed and rolled back: $out"
docker exec ss$rid-n1 /usr/local/bin/subspace-n1 version | grep -q v9.0.2 || fail "not rolled back"
for _ in $(seq 40); do docker exec ss$rid-n1 /usr/local/bin/subspace-n1 status -socket /tmp/ss.sock 2>/dev/null | grep -q 'live session' && break; sleep 0.25; done
wait_ping n1 $ip2 || fail "n1 not back after the rollback"
echo "ok  broken release rolled back to v9.0.2; n1 reconnected"

# A tampered release never reaches nodes.
cp -r "$work/rel-v9.0.1" "$work/rel-v9.0.4"
sed -i.bak 's/v9.0.1/v9.0.4/' "$work/rel-v9.0.4/manifest.json"
hs release publish /w/rel-v9.0.4 >/dev/null 2>&1 && fail "coordinator published a manifest with broken signatures"
echo "ok  coordinator refuses a tampered manifest"

# An older signed release is refused where it is staged, not only by the
# CLI's first check.
publish v9.0.0 "$work/subspace-v9.0.1" >/dev/null
out=$(echo '{"cmd":"release"}' | docker exec -i ss$rid-n1 nc -NU /tmp/ss.sock)
echo "$out" | grep -q 'not downgrading' || fail "daemon staged an older release: $out"
echo "ok  daemon refuses to stage an older signed release (v9.0.0 under v9.0.2)"

# A logout doesn't reach the coordinator, and says what is left to do there.
out=$(docker exec ss$rid-n1 /usr/local/bin/subspace-n1 logout -socket /tmp/ss.sock 2>&1) || fail "logout: $out"
echo "$out" | grep -q '^not enrolled' || fail "logout: $out"
echo "$out" | grep -q 'master node delete n1)' || fail "logout doesn't say that the coordinator still lists n1: $out"
hs node delete n1 >/dev/null || fail "n1 wasn't there any more to be deleted"
echo "ok  logout: n1 has forgotten its keys, and names the command that takes it off the coordinator's list"

echo
echo "mesh: PASS"
