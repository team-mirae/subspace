#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Docker end-to-end test for the routes between nodes that have more than one
# (docs/relay.md, "Routes and their order"; subspace path).
#
#   public 203.0.113.0/24: hs (coordinator), r0 (relay)
#   NAT    router ra: plain masquerade, everybody below is behind it
#     lan   10.78.1.0/24: all nodes, each held to 300 Mbit/s there, and their
#           default route: what a node picks by itself
#     cable 10.78.2.0/24: all nodes, as fast as Docker is
#   n1, n2  core, userspace
#   old     core, userspace, a client built from the tag v0.6.0
#   prev    the same from v0.6.1, which tests a route alone, not the tunnel on it
#   kern    core, kernel WireGuard
#   e1      edge (exposed), userspace: may only answer the others
#
# Usage: test/paths/run.sh   (Docker; builds linux binaries for the Docker arch)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
P=paths$$
img=subspace-mesh
OLD=${OLD:-v0.6.0}
PREV=${PREV:-v0.6.1}
arch=$(docker info --format '{{.Architecture}}'); case $arch in aarch64|arm64) goarch=arm64;; *) goarch=amd64;; esac
nodes="n1 n2 old prev kern e1"
log() { printf '\n== %s\n' "$*"; }
dx() { c=$1; shift; docker exec "$P-$c" "$@"; }
fail() {
	echo "FAIL: $*"
	for n in n1 n2 ${FAILED:-}; do
		echo "--- $n"; dx $n /w/subspace path -socket /tmp/ss.sock 2>&1 || true
		dx $n tail -15 /tmp/daemon.log 2>/dev/null || true
	done
	exit 1
}
cleanup() {
	for n in hs r0 ra $nodes; do docker rm -f $P-$n >/dev/null 2>&1 || true; done
	for n in pub lan cable; do docker network rm $P-$n >/dev/null 2>&1 || true; done
	rm -rf "$work"
}
trap cleanup EXIT

log "build (linux/$goarch; the old clients from $OLD and $PREV)"
(cd "$root" && for c in master/cmd/master client/cmd/subspace relay/cmd/relay test/mesh/meshtool; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -o "$work/$(basename $c)" ./$c; done)
older() { # tag name
	mkdir "$work/src"
	git -C "$root" archive "$1" | tar -x -C "$work/src"
	(cd "$work/src" && CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -o "$work/subspace-$2" ./client/cmd/subspace)
	rm -rf "$work/src"
}
older "$OLD" old
older "$PREV" prev
docker build -q -t $img "$root/test/mesh" >/dev/null
docker network create --subnet 203.0.113.0/24 $P-pub >/dev/null
docker network create --subnet 10.78.1.0/24 $P-lan >/dev/null
docker network create --subnet 10.78.2.0/24 --internal $P-cable >/dev/null

hosts="--add-host hyperspace.test:203.0.113.10 --add-host r0.relay.test:203.0.113.20"
docker run -d --name $P-hs --hostname hs --network $P-pub --ip 203.0.113.10 --privileged $hosts -v "$work:/w" $img sleep infinity >/dev/null
docker run -d --name $P-r0 --hostname r0 --network $P-pub --ip 203.0.113.20 --privileged $hosts -v "$work:/w" $img sleep infinity >/dev/null
docker run -d --name $P-ra --hostname ra --network $P-pub --ip 203.0.113.30 --privileged --sysctl net.ipv4.ip_forward=1 $img sleep infinity >/dev/null
docker network connect --ip 10.78.1.254 $P-lan $P-ra
wan=$(dx ra ip -o -4 addr show | awk 'index($4, "203.0.113.30/") == 1 {print $2}')
docker exec -i $P-ra nft -f - <<EOF
table ip lab { chain post { type nat hook postrouting priority srcnat; policy accept; oifname "$wan" masquerade; }; }
EOF

log "coordinator, admin and relay"
hs() { dx hs /w/master "$@" -data /var/lib/hs -env /var/lib/hs.env; }
dx hs sh -c "printf 'MASTER_KEK_FILE=/var/lib/hs-kek\n' > /var/lib/hs.env"
dx hs /w/meshtool gencert hyperspace.test /w/ca.pem /w/key.pem
hs init -control-host hyperspace.test -mesh-domain subspace.test -gate-domain midway.test -mesh-cidr 10.192.0.0/12 -admin admin -hardware-keys warn >/dev/null
hs tranche add core -level 0 >/dev/null
hs tranche add edge -level 2 -exposed -routable >/dev/null
hs user tranches admin +core +edge >/dev/null
hs config set relay_domain relay.test
docker exec -d $P-hs sh -c '/w/master serve -data /var/lib/hs -env /var/lib/hs.env -listen :443 -http-listen "" -tls-cert /w/ca.pem -tls-key /w/key.pem >/tmp/hs.log 2>&1'
sleep 1
link=$(hs user register-link admin | grep -o 'https://[^ ]*')
mkfifo "$work/codes"
docker exec -i $P-hs /w/meshtool approver https://hyperspace.test /w/ca.pem admin "$link" < "$work/codes" > "$work/approver.log" 2>&1 &
exec 3>"$work/codes"
for _ in $(seq 50); do grep -q registered "$work/approver.log" 2>/dev/null && break; sleep 0.1; done
grep -q registered "$work/approver.log" || fail "approver could not register the key: $(cat $work/approver.log)"
approve() {
	for _ in $(seq 100); do code=$(grep -oE '[B-Z]{4}-[B-Z]{4}' "$1" 2>/dev/null | head -1); [ -n "$code" ] && break; sleep 0.1; done
	[ -n "$code" ] || fail "$2 printed no user code: $(cat $1)"
	echo "$code" >&3
	for _ in $(seq 100); do grep -q "Enrolled as" "$1" && break; sleep 0.1; done
	grep -q "Enrolled as" "$1" || fail "$2 not enrolled: $(cat $1) / $(cat $work/approver.log)"
}
dx r0 /w/relay enroll --server https://hyperspace.test --name r0 --state /var/lib/relay --ca /w/ca.pem > "$work/r0.enroll" 2>&1 &
approve "$work/r0.enroll" "relay r0"
docker exec -d -e RELAY_DAILY_CAP=1GB -e RELAY_NODE_SHARE=100% -e RELAY_UDP=:41900 -e RELAY_TLS=:8443 -e RELAY_STATE=/var/lib/relay $P-r0 \
	sh -c "while :; do /w/relay serve >>/tmp/relay.log 2>&1; sleep 0.5; done"
hs relay set r0 --priority 0 --endpoint udp:203.0.113.20:41900 --endpoint tls:203.0.113.20:8443 >/dev/null

log "nodes"
dev() { dx $1 ip -o -4 addr show | awk -v ip="$2." 'index($4, ip) == 1 {print $2}'; }
start() { docker exec -d $P-$1 sh -c "echo '$2' >/tmp/run; while :; do [ -f /tmp/env ] && . /tmp/env; $2 daemon -socket /tmp/ss.sock -state /var/lib/ss -v $3 >>/tmp/daemon.log 2>&1; sleep 0.5; done"; }
node() { # name host-number tranche binary [daemon flags]
	docker run -d --name $P-$1 --hostname $1 --network $P-lan --ip 10.78.1.$2 --privileged $hosts -v "$work:/w" $img sleep infinity >/dev/null
	docker network connect --ip 10.78.2.$2 $P-cable $P-$1
	dx $1 ip route replace default via 10.78.1.254
	dx $1 tc qdisc add dev $(dev $1 10.78.1) root tbf rate 300mbit burst 256k latency 20ms
	start $1 $4 "${5:-}"
	sleep 0.5
	# (All nodes come from one address, and the coordinator takes a few
	# enrollments in a row from one.)
	for _ in 1 2 3; do
		dx $1 $4 up -socket /tmp/ss.sock --server https://hyperspace.test --tranche $3 --name $1 --ca /w/ca.pem > "$work/$1.up" 2>&1 &
		sleep 1
		grep -q 'too many requests' "$work/$1.up" || break
		sleep 7
	done
	approve "$work/$1.up" $1
}
node n1 11 core /w/subspace -userspace
node n2 12 core /w/subspace -userspace
node old 13 core /w/subspace-old -userspace
node prev 16 core /w/subspace-prev -userspace
node kern 14 core /w/subspace -kernel
node e1 15 edge /w/subspace -userspace
st() { dx $1 /w/subspace status -socket /tmp/ss.sock --json 2>/dev/null; }
meship() { st $1 | sed -n 's/.*"mesh_ip": "\([^"]*\)".*/\1/p' | head -1; }
for n in $nodes; do
	for _ in $(seq 40); do [ -n "$(meship $n)" ] && break; sleep 0.25; done
	eval "ip_$n=$(meship $n)"
done
echo "n1=$ip_n1 n2=$ip_n2 old=$ip_old kern=$ip_kern e1=$ip_e1"

path() { n=$1; shift; dx $n /w/subspace path "$@" -socket /tmp/ss.sock; }
# at NODE PEER: the address NODE sends to PEER at (without the port), or relay.
at() { eval "pip=\$ip_$2"; dx $1 /w/subspace peers -socket /tmp/ss.sock | awk -v ip="$pip" '$3 == ip {print $6}' | sed 's/:[0-9]*$//'; }
ping_ok() { dx $1 ping -c 1 -W 1 $2 >/dev/null 2>&1; }
wait_ping() { for _ in $(seq 60); do ping_ok $1 $2 && return 0; sleep 0.5; done; return 1; }
# wait_at NODE PEER ADDR SECONDS: with traffic, until NODE sends there; prints how long it took.
wait_at() {
	eval "dst=\$ip_$2"; t0=$(date +%s)
	while :; do
		ping_ok $1 $dst || true
		[ "$(at $1 $2)" = "$3" ] && { echo $(($(date +%s) - t0)); return 0; }
		[ $(($(date +%s) - t0)) -lt $4 ] || return 1
		sleep 0.2
	done
}
wait_ping n1 $ip_n2 || fail "n1 -> n2"
wait_ping n1 $ip_old || fail "n1 -> old"
wait_ping n1 $ip_prev || fail "n1 -> prev"
wait_ping n1 $ip_kern || fail "n1 -> kern"
wait_ping n1 $ip_e1 || fail "n1 -> e1"
wait_ping n2 $ip_n1 || fail "n2 -> n1"

log "1. with no order: the LAN, as before, and both routes are listed with their latency"
wait_at n1 n2 10.78.1.12 40 >/dev/null || fail "n1 sends to n2 at $(at n1 n2)"
sleep 5
path n1 n2 | sed 's/^/  /'
path n1 n2 | grep -qE '10\.78\.1\.12:[0-9]+ .*in use .* ms' || fail "the LAN route isn't shown in use with a latency"
path n1 n2 | grep -qE '10\.78\.2\.12:[0-9]+ .*ready .* ms' || fail "the cable isn't shown ready with a latency"
echo "ok  both routes listed, the LAN in use"

log "2. a test of both routes"
path n1 test --time 2s n2 > "$work/test.out" 2>&1 || fail "test: $(cat $work/test.out)"
sed 's/^/  /' "$work/test.out"
mbit() { path n1 --json n2 | awk -v a="$1:" -v k="\"$2\":" '/"addr":/ {on = index($2, a) == 2} on && $1 == k {printf "%d\n", $2 / 1e6; exit}'; }
lu=$(mbit 10.78.1.12 up_bps); ld=$(mbit 10.78.1.12 down_bps); cu=$(mbit 10.78.2.12 up_bps); cd=$(mbit 10.78.2.12 down_bps)
echo "  LAN $lu up, $ld down; cable $cu up, $cd down (Mbit/s; the LAN is held to 300)"
for v in $lu $ld; do [ "$v" -ge 220 ] && [ "$v" -le 330 ] || fail "the LAN, held to 300 Mbit/s, was measured at $v"; done
for v in $cu $cd; do [ "$v" -ge 500 ] || fail "the cable was measured at $v Mbit/s"; done
[ "$(path n1 --json n2 | grep -c '"through": true')" = 2 ] || fail "the test wasn't through the tunnel: $(path n1 --json n2)"
wait_at n1 n2 10.78.1.12 3 >/dev/null || fail "the test moved the peer: $(at n1 n2)"
wait_at n2 n1 10.78.1.11 3 >/dev/null || fail "the test moved n1 at n2: $(at n2 n1)"
echo "ok  each route has its own speed through the tunnel, and testing moved nothing"

log "3. the cable first, given on n1 alone, while n1 and n2 exchange bulk data"
# rate FROM TO SECONDS: Mbit/s of one TCP connection through the tunnel.
rate() {
	eval "dst=\$ip_$2"
	docker exec -d $P-$2 sh -c "timeout $(($3 + 3)) nc -l -p 7000 | wc -c >/tmp/count"
	sleep 0.3
	dx $1 sh -c "timeout $3 cat /dev/zero | nc -N -w 2 $dst 7000" >/dev/null 2>&1 || true
	sleep 1.5
	echo $(($(dx $2 cat /tmp/count) * 8 / $3 / 1000000))
}
before=$(rate n1 n2 4)
docker exec -d $P-n2 sh -c "nc -l -p 7100 | wc -c >/tmp/bulk"
sleep 0.3
docker exec -d $P-n1 sh -c "timeout 8 cat /dev/zero | nc -N -w 5 $ip_n2 7100"
sleep 2
path n1 order n2 10.78.2.12 | sed 's/^/  /'
[ "$(at n1 n2)" = 10.78.2.12 ] || fail "n1 isn't on the cable: $(at n1 n2)"
for _ in $(seq 20); do [ "$(at n2 n1)" = 10.78.2.11 ] && break; sleep 0.2; done
[ "$(at n2 n1)" = 10.78.2.11 ] || fail "n2 didn't follow: it sends to $(at n2 n1)"
for _ in 1 2 3 4 5 6 7 8; do [ "$(at n1 n2)/$(at n2 n1)" = 10.78.2.12/10.78.2.11 ] || fail "not steady: $(at n1 n2)/$(at n2 n1)"; sleep 0.3; done
sleep 4
[ "$(dx n2 cat /tmp/bulk)" -gt 100000000 ] || fail "the bulk transfer across the move carried $(dx n2 cat /tmp/bulk) bytes"
after=$(rate n1 n2 4)
echo "  one TCP connection through the tunnel: $before Mbit/s before, $after after"
[ "$after" -gt $((before * 3 / 2)) ] || fail "no faster on the cable: $before before, $after after"
echo "ok  n1 moved at once, n2 followed, the open connection went on"

log "4. the cable is cut, and comes back"
cable() { for n in n1 n2; do case $1 in
	cut) dx $n nft 'add table inet cut; add chain inet cut i { type filter hook input priority -200; }; add chain inet cut o { type filter hook output priority -200; }; add rule inet cut i iifname "'$(dev $n 10.78.2)'" drop; add rule inet cut o oifname "'$(dev $n 10.78.2)'" drop' ;;
	mend) dx $n nft delete table inet cut ;; esac; done; }
dx n1 sh -c "ping -i 0.1 -W 1 $ip_n2 >/tmp/ping.out 2>&1 &"
sleep 3
cable cut
t=$(wait_at n1 n2 10.78.1.12 15) || fail "n1 still sends to $(at n1 n2) 15 s after the cable was cut"
sleep 2
[ "$(at n2 n1)" = 10.78.1.11 ] || fail "n2 still sends to $(at n2 n1)"
path n1 n2 | sed 's/^/  /'
cable mend
t2=$(wait_at n1 n2 10.78.2.12 40) || fail "n1 didn't go back to the cable in 40 s: $(at n1 n2)"
sleep 2
dx n1 pkill -INT ping || true
sleep 0.3
gap=$(dx n1 awk -F'icmp_seq=' '/icmp_seq=/ {split($2, a, " "); if (p && a[1] - p > g) g = a[1] - p; p = a[1]} END {printf "%.1f", g / 10}' /tmp/ping.out)
echo "  moved to the LAN after $t s, back on the cable $t2 s after it was mended; longest silence $gap s"
awk -v g="$gap" 'BEGIN {exit !(g < 9)}' || fail "n2 was silent for $gap s"
[ "$t2" -ge 7 ] || fail "back on the cable after $t2 s, before it had shown that it holds"
echo "ok  the next route took over, and the first one got the peer back"

log "5. both ends have an order, and not the same one"
path n2 order n1 10.78.1.11 >/dev/null
sleep 2
# (Longer than a peer that doesn't say that packets arrive is believed.)
for _ in $(seq 50); do
	ping_ok n1 $ip_n2 || fail "no answer with two orders"
	[ "$(at n1 n2)/$(at n2 n1)" = 10.78.2.12/10.78.1.11 ] || fail "not steady: n1 sends to $(at n1 n2), n2 to $(at n2 n1)"
	sleep 0.4
done
path n2 order n1 auto >/dev/null
wait_at n2 n1 10.78.2.11 15 >/dev/null || fail "n2 without its order doesn't follow n1: $(at n2 n1)"
echo "ok  each sent by its own order, and n2 follows again without one"

log "5a. the cable lets probes through and drops what WireGuard sends"
wait_at n1 n2 10.78.2.12 30 >/dev/null || fail "n1 isn't on the cable: $(at n1 n2)"
for n in n1 n2; do dx $n nft 'add table inet cut; add chain inet cut i { type filter hook input priority -200; }; add rule inet cut i iifname "'$(dev $n 10.78.2)'" udp dport 41820 @th,64,8 1-4 drop'; done
t0=$(date +%s); lost=0; ok=0
while [ $(($(date +%s) - t0)) -lt 90 ]; do if ping_ok n1 $ip_n2; then ok=$((ok + 1)); else lost=$((lost + 1)); fi; sleep 0.3; done
for n in n1 n2; do dx $n nft delete table inet cut; done
echo "  in 90 s: $ok answers, $lost without one (a second each)"
[ "$lost" -le 50 ] || fail "the pair stays on a route that carries nothing: $lost of 90 s without an answer"
echo "ok  the pair leaves it, and doesn't go back at every answer"

log "6. the order is kept when the daemon starts again"
dx n1 pkill -TERM -x subspace
sleep 2
wait_at n1 n2 10.78.2.12 40 >/dev/null || fail "after a restart n1 sends to n2 at $(at n1 n2)"
path n1 n2 | grep -q 'your order' || fail "the order is gone: $(path n1 n2)"
echo "ok  n1 is on the cable again"

log "7. a peer on $OLD"
path n1 order old 10.78.2.13 10.78.1.13 | sed 's/^/  /'
wait_at n1 old 10.78.2.13 15 >/dev/null || fail "n1 sends to old at $(at n1 old)"
sleep 1
[ "$(dx old /w/subspace-old peers -socket /tmp/ss.sock | awk -v ip="$ip_n1" '$3 == ip {print $6}' | sed 's/:[0-9]*$//')" = 10.78.2.11 ] || fail "old didn't follow"
path n1 test old > "$work/old.out" 2>&1 && fail "a test with $OLD succeeded: $(cat $work/old.out)"
grep -q 'older client' "$work/old.out" || fail "a test with $OLD says: $(cat $work/old.out)"
ping_ok n1 $ip_old || fail "n1 -> old after the test"
path n1 test --time 1s prev > "$work/prev.out" 2>&1 || fail "a test with $PREV: $(cat $work/prev.out)"
sed 's/^/  /' "$work/prev.out"
grep -q 'too old to test through the tunnel' "$work/prev.out" || fail "a test with $PREV doesn't say what it is of"
path() { n=$1; shift; b=/w/subspace; [ $n = prev ] && b=/w/subspace-prev; dx $n $b path "$@" -socket /tmp/ss.sock; }
path prev test --time 1s n1 > "$work/prev2.out" 2>&1 || fail "$PREV can't test its routes to n1: $(cat $work/prev2.out)"
echo "ok  its routes are measured and ordered; a test says that the client is too old"

log "8. kernel WireGuard, and a node that may only answer"
path kern > "$work/kern.out" 2>&1 && fail "path on a kernel node: $(cat $work/kern.out)"
grep -q 'kernel WireGuard' "$work/kern.out" || fail "path on a kernel node says: $(cat $work/kern.out)"
path n1 kern | sed 's/^/  /'
ping_ok n1 $ip_kern || fail "n1 -> kern"
path e1 "$ip_n1" | sed 's/^/  /'
path e1 test "$ip_n1" > "$work/edge.out" 2>&1 && fail "an exposed node could load a route to a core node: $(cat $work/edge.out)"
grep -q 'only from nodes that may open connections' "$work/edge.out" || fail "e1's test says: $(cat $work/edge.out)"
was=$(at n1 e1)
path n1 test --time 1s e1 > "$work/edge2.out" 2>&1 || fail "n1 can't test its routes to e1: $(cat $work/edge2.out)"
wait_at n1 e1 "$was" 3 >/dev/null || fail "the test moved e1 from $was to $(at n1 e1)"
sed 's/^/  /' "$work/edge2.out"
path n1 --json e1 | grep -q '"through": true' || fail "n1's test of e1 wasn't through the tunnel"
dx n1 su nobody -s /bin/sh -c '/w/subspace path -socket /tmp/ss.sock' >/dev/null 2>&1 && fail "a user outside the group may use path"
echo "ok  said plainly; e1 may not test a core node, n1 may test e1"

log "9. packs: several messages in one datagram, where a system sends one per call"
for n in n1 n2; do
	dx $n sh -c "echo 'export SUBSPACE_UDP_BATCH=false' >/tmp/env"
	dx $n pkill -TERM -x subspace
done
sleep 2
wait_ping n1 $ip_n2 || fail "n1 -> n2 after a restart"
packs() { path $1 --json $2 | grep -q '"packs": true'; }
# wait_packs NODE PEER SECONDS
wait_packs() { for _ in $(seq $(($3 * 4))); do packs $1 $2 && return 0; sleep 0.25; done; return 1; }
rate n1 n2 6 >"$work/packed" &
wait_packs n1 n2 5 || fail "n1 sends n2 no packs: $(path n1 --json n2)"
wait $!
packed=$(cat "$work/packed")
[ "$packed" -gt 150 ] || fail "$packed Mbit/s in packs"
rate n1 old 3 >"$work/oldrate"
packs n1 old && fail "packs to a client that doesn't know them"
[ "$(cat "$work/oldrate")" -gt 150 ] || fail "$(cat "$work/oldrate") Mbit/s to an older client"
# Fragments stop getting through: packs end by themselves, and what is open goes on.
docker exec -d $P-n2 sh -c "nc -l -p 7200 | wc -c >/tmp/frag"
sleep 0.3
docker exec -d $P-n1 sh -c "timeout 40 cat /dev/zero | nc -N -w 30 $ip_n2 7200"
sleep 2
for n in n1 n2; do dx $n nft 'add table ip nofrag; add chain ip nofrag i { type filter hook prerouting priority -450; }; add rule ip nofrag i ip frag-off & 0x3fff != 0 drop'; done
t0=$(date +%s)
while packs n1 n2 || packs n2 n1; do [ $(($(date +%s) - t0)) -lt 10 ] || fail "still packs 10 s after fragments stopped getting through"; sleep 0.5; done
t=$(($(date +%s) - t0))
dev2=$(dx n2 ip -o -4 addr show | awk -v ip="$ip_n2/" 'index($4, ip) == 1 {print $2; exit}')
got2() { dx n2 cat "/sys/class/net/$dev2/statistics/rx_bytes"; }
sleep 5; c1=$(got2); sleep 8; c2=$(got2)
[ $((c2 - c1)) -gt 20000000 ] || fail "the open connection doesn't go on without packs: $((c2 - c1)) bytes in 8 s"
for n in n1 n2; do dx $n nft delete table ip nofrag; dx $n rm /tmp/env; done
echo "ok  $packed Mbit/s in packs; without fragments they ended after $t s and the open connection went on"

log "10. auto"
path n1 order n2 auto | sed 's/^/  /'
path n1 n2 | grep -q automatic || fail "the order is still there"
wait_ping n1 $ip_n2 || fail "n1 -> n2 at the end"
for n in $nodes; do dx $n grep -E 'panic|DATA RACE' /tmp/daemon.log && fail "$n's daemon crashed"; done
echo "ok  no order any more"
printf '\npaths: all passed\n'
