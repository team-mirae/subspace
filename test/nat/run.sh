#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Docker end-to-end test for NAT traversal and relays (docs/relay.md).
#
# One Docker host, real NATs: "router" containers (privileged, nftables
# masquerade) between a "public" network and internal LAN networks.
#
#   public 198.51.100.0/24 (TEST-NET-2, so nodes there count as public):
#     hs   coordinator (hyperspace.test)
#     r0   relay, priority 0, IP-literal endpoints, small daily cap
#     r10  relay, priority 10, endpoints under relay_domain (r10.relay.test)
#     p1   node (core, userspace WireGuard) with a public address
#   NAT A  router ra: plain masquerade (port-preserving)
#     lanA 10.77.1.0/24: a1 (core, no flag: userspace because behind NAT), a2 (core, userspace)
#   NAT B  router rb: masquerade fully-random (symmetric: a new port per
#          destination)
#     lanB 10.77.2.0/24: b1 (edge, userspace)
#   NAT C  router rc: plain masquerade, two LANs behind one public IP, no
#          forwarding between them ("same public IP, different home LANs")
#     lanC1 10.77.3.0/24: c1 (core, userspace)
#     lanC2 10.77.4.0/24: c2 (core, kernel)
#   NAT D  router rd: plain masquerade, all forwarded UDP dropped (TCP only)
#     lanD 10.77.5.0/24: d1 (core, kernel)
#   NAT E  router re: plain masquerade; at first UDP may only go to the relays
#          (a restrictive firewall), lifted while a TCP session runs
#     lanE 10.77.6.0/24: e1 (core, userspace)
#   NAT F  router rf: plain masquerade
#     lanF 10.77.7.0/24: f1 (core, userspace), and rg, a machine that runs a
#          container the way a container runtime does:
#   NAT G  router rg (on lanF, not on the public network): masquerade, and
#          nothing gets in that the inside didn't begin
#     lanG 10.77.8.0/24: g1 (edge, userspace): a node that core nodes may
#          open and that may only answer them, so it is told none of their
#          addresses, and that nobody reaches at any address it reports
#     f1 and rg also share 10.77.9.0/30, as over a cable between the two.
#   f1 and g1 run a client built as release v0.5.16: punch calls go by the
#   peer's release, and the others' is no release ("dev").
#
# Port-preserving masquerade is not truly endpoint-independent when two
# nodes behind one router use the same WireGuard port (a1/a2, c1/c2): the
# second gets a per-destination port on a clash. Those pairs end up relayed
# or direct depending on timing; the test asserts reachability for them and
# prints the path.
# Usage: test/nat/run.sh   (Docker; builds linux binaries for the Docker arch)
# Container and network names carry the shell's PID, so runs don't clash
# with other Docker tests; the subnets are fixed (one NAT run at a time).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
P=nat$$
img=subspace-nat
arch=$(docker info --format '{{.Architecture}}'); case $arch in aarch64|arm64) goarch=arm64;; *) goarch=amd64;; esac
nodes="p1 a1 a2 b1 c1 c2 d1 e1 f1 g1"
lans="lanA lanB lanC1 lanC2 lanD lanE lanF lanG"
log() { printf '\n== %s\n' "$*"; }
dx() { c=$1; shift; docker exec "$P-$c" "$@"; }
fail() {
	echo "FAIL: $*"
	echo "--- master log"; dx hs tail -30 /tmp/hs.log 2>/dev/null
	for r in r0 r10; do echo "--- relay $r"; dx $r tail -15 /tmp/relay.log 2>/dev/null; done
	for n in $nodes; do
		echo "--- $n peers"; dx $n /w/subspace peers -socket /tmp/ss.sock 2>/dev/null
		echo "--- $n daemon"; dx $n tail -15 /tmp/daemon.log 2>/dev/null
	done
	exit 1
}
cleanup() {
	# KEEP=1 leaves the containers up for debugging (docker rm -f $P-...).
	if [ -n "${KEEP:-}" ]; then echo "kept containers $P-* and networks (work dir $work)"; return; fi
	docker ps -aq --filter "name=^$P-" | xargs docker rm -f >/dev/null 2>&1 || true
	for n in pub $lans; do docker network rm "$P-$n" >/dev/null 2>&1 || true; done
	rm -rf "$work"
}
trap cleanup EXIT

log "build (linux/$goarch)"
(cd "$root" && for c in master/cmd/master client/cmd/subspace relay/cmd/relay test/mesh/meshtool; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -o "$work/$(basename $c)" ./$c; done
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -ldflags "-X github.com/team-mirae/subspace/core.Version=v0.5.16" -o "$work/subspace-rel" ./client/cmd/subspace)
docker build -q -t $img "$here" >/dev/null

log "networks"
docker network create --subnet 198.51.100.0/24 "$P-pub" >/dev/null
i=1; for n in $lans; do
	docker network create --subnet 10.77.$i.0/24 "$P-$n" >/dev/null; i=$((i+1)); done
HS=198.51.100.10 R0=198.51.100.20 R10=198.51.100.21 P1=198.51.100.30
RA=198.51.100.101 RB=198.51.100.102 RC=198.51.100.103 RD=198.51.100.104 RE=198.51.100.105 RF=198.51.100.106
hosts="--add-host hyperspace.test:$HS --add-host r10.relay.test:$R10"

# router NAME PUBLIC-IP MASQUERADE-FLAGS EXTRA-FORWARD-RULE LAN... (LAN
# gateway = .254). Forwarding: replies, and LAN -> WAN only.
router() {
	n=$1 pub=$2 flags=$3 extra=$4; shift 4
	docker run -d --name $P-$n --hostname $n --network $P-pub --ip $pub --privileged --sysctl net.ipv4.ip_forward=1 $img sleep infinity >/dev/null
	for lan in "$@"; do
		sub=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' $P-$lan)
		docker network connect --ip "${sub%.0/24}.254" $P-$lan $P-$n
	done
	wan=$(dx $n ip -o -4 addr show | awk -v ip="$pub/" 'index($4, ip) == 1 {print $2}')
	eval "wan_$n=$wan"
	dx $n ip route replace default via 198.51.100.1 dev $wan
	docker exec -i $P-$n nft -f - <<EOF
table ip lab_nat {
	chain post { type nat hook postrouting priority srcnat; policy accept; oifname "$wan" masquerade $flags; }
}
table ip lab_filter {
	chain lan_out {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		$extra
		iifname != "$wan" oifname "$wan" accept
	}
}
EOF
	echo "$n: public $pub, masquerade ${flags:-(port-preserving)} ${extra:+, $extra}, LANs: $*"
}

# host NAME NETWORK IP [GATEWAY]
host() {
	docker run -d --name $P-$1 --hostname $1 --network $P-$2 --ip $3 --privileged $hosts -v "$work:/w" $img sleep infinity >/dev/null
	[ -z "${4:-}" ] || dx $1 ip route replace default via $4
}

log "coordinator"
host hs pub $HS
hs() { dx hs /w/master "$@" -data /var/lib/hs -env /var/lib/hs.env; }
# Written inside the container, like the KEK: serve refuses a .env that
# belongs to anyone but root or the user it runs as, and who owns a file on
# the shared directory depends on the Docker host.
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

log "admin security key (meshtool)"
mkfifo "$work/codes"
docker exec -i $P-hs /w/meshtool approver https://hyperspace.test /w/ca.pem admin "$link" < "$work/codes" > "$work/approver.log" 2>&1 &
exec 3>"$work/codes"
for _ in $(seq 50); do grep -q registered "$work/approver.log" 2>/dev/null && break; sleep 0.1; done
grep -q registered "$work/approver.log" || fail "approver could not register the key: $(cat $work/approver.log)"

# approve OUTFILE WHAT: feed the user code printed into OUTFILE to the approver.
approve() {
	for _ in $(seq 100); do code=$(grep -oE '[B-Z]{4}-[B-Z]{4}' "$1" 2>/dev/null | head -1); [ -n "$code" ] && break; sleep 0.1; done
	[ -n "$code" ] || fail "$2 printed no user code: $(cat $1)"
	echo "$code" >&3
	for _ in $(seq 100); do grep -q "Enrolled as" "$1" && break; sleep 0.1; done
	grep -q "Enrolled as" "$1" || fail "$2 not enrolled: $(cat $1) / $(cat $work/approver.log)"
	echo "$2: $(grep 'Enrolled as' $1)"
}

log "relays (device-code enrollment into the relay tranche)"
relay() { # name ip cap
	host $1 pub $2
	dx $1 /w/relay enroll --server https://hyperspace.test --name $1 --state /var/lib/relay --ca /w/ca.pem > "$work/$1.enroll" 2>&1 &
	approve "$work/$1.enroll" "relay $1"
	# RELAY_NODE_SHARE=100%: step 6 runs r0 to its full cap from one node.
	docker exec -d -e RELAY_DAILY_CAP=$3 -e RELAY_NODE_SHARE=100% -e RELAY_UDP=:41900 -e RELAY_TLS=:8443 -e RELAY_STATE=/var/lib/relay $P-$1 \
		sh -c "while :; do /w/relay serve >>/tmp/relay.log 2>&1; sleep 0.5; done"
}
relay r0 $R0 4MB
relay r10 $R10 1GB
hs relay set r0 --priority 0 --endpoint udp:$R0:41900 --endpoint tls:$R0:8443 | sed 's/^/  /'
hs relay set r10 --priority 10 --endpoint udp:r10.relay.test:41900 --endpoint tls:r10.relay.test:8443 | sed 's/^/  /'

log "routers"
router ra $RA "" "" lanA
router rb $RB "fully-random" "" lanB
router rc $RC "" "" lanC1 lanC2
router rd $RD "" "meta l4proto udp drop" lanD
router re $RE "" "meta l4proto udp ip daddr != { $R0, $R10 } drop" lanE
router rf $RF "" "" lanF
# rg: its way out is lanF (through rf), and it shares a /30 with f1 there.
docker run -d --name $P-rg --hostname rg --network $P-lanF --ip 10.77.7.20 --privileged --sysctl net.ipv4.ip_forward=1 $img sleep infinity >/dev/null
docker network connect --ip 10.77.8.254 $P-lanG $P-rg
up_rg=$(dx rg ip -o -4 addr show | awk 'index($4, "10.77.7.20/") == 1 {print $2}')
dx rg ip route replace default via 10.77.7.254 dev $up_rg
dx rg ip addr add 10.77.9.2/30 dev $up_rg
docker exec -i $P-rg nft -f - <<EOF
table ip lab_nat {
	chain post { type nat hook postrouting priority srcnat; policy accept; oifname "$up_rg" masquerade; }
}
table ip lab_filter {
	chain lan_out {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		iifname != "$up_rg" oifname "$up_rg" accept
	}
}
EOF
echo "rg: on lanF as 10.77.7.20 and 10.77.9.2/30, masquerade, LANs: lanG"

log "nodes"
ss=/w/subspace # the client a node runs (enroll)
enroll() { # name tranche [daemon flags]
	n=$1; t=$2; shift 2
	# Supervised like launchd/systemd would: restarted when it exits.
	docker exec -d $P-$n sh -c "while :; do $ss daemon -socket /tmp/ss.sock -state /var/lib/ss -v $* >>/tmp/daemon.log 2>&1; sleep 0.5; done"
	sleep 0.5
	dx $n $ss up -socket /tmp/ss.sock --server https://hyperspace.test --tranche $t --name $n --ca /w/ca.pem > "$work/$n.up" 2>&1 &
	approve "$work/$n.up" $n
}
host p1 pub $P1;               enroll p1 core -userspace
host a1 lanA 10.77.1.11 10.77.1.254;  enroll a1 core
host a2 lanA 10.77.1.12 10.77.1.254;  enroll a2 core -userspace
host b1 lanB 10.77.2.11 10.77.2.254;  enroll b1 edge -userspace
host c1 lanC1 10.77.3.11 10.77.3.254; enroll c1 core -userspace
host c2 lanC2 10.77.4.11 10.77.4.254; enroll c2 core -kernel
host d1 lanD 10.77.5.11 10.77.5.254;  enroll d1 core -kernel
host e1 lanE 10.77.6.11 10.77.6.254;  enroll e1 core -userspace
ss=/w/subspace-rel
host f1 lanF 10.77.7.11 10.77.7.254;  dx f1 ip addr add 10.77.9.1/30 dev eth0; enroll f1 core -userspace
host g1 lanG 10.77.8.11 10.77.8.254;  enroll g1 edge -userspace
ss=/w/subspace
# a1 has no datapath flag: a Linux node behind NAT picks userspace itself
# (so it can hole-punch); c2 and d1 keep kernel WireGuard with -kernel.
for _ in $(seq 20); do docker exec $P-a1 /w/subspace status -socket /tmp/ss.sock | grep -q '^datapath' && break; sleep 0.25; done
docker exec $P-a1 /w/subspace status -socket /tmp/ss.sock | grep -q 'datapath userspace' || fail "NAT'd Linux node a1 didn't pick the userspace datapath: $(docker exec $P-a1 /w/subspace status -socket /tmp/ss.sock | sed -n 2p)"
docker exec $P-c2 /w/subspace status -socket /tmp/ss.sock | grep -q 'datapath kernel' || fail "c2 -kernel isn't on kernel WireGuard"
echo "ok  a1 (Linux, behind NAT, no flag) picked the userspace datapath; c2 -kernel stays on kernel WireGuard"

st() { dx $1 /w/subspace status -socket /tmp/ss.sock --json 2>/dev/null; }
meship() { st $1 | jq -r '.mesh_ip // empty'; }
for n in $nodes; do
	for _ in $(seq 40); do [ -n "$(meship $n)" ] && break; sleep 0.25; done
	eval "ip_$n=$(meship $n)"
	eval "echo \"  $n: mesh \$ip_$n\""
done
dx a1 sh -c 'nc -z -w 3 198.51.100.10 443' || fail "a1 can't reach the coordinator through NAT A"
dx a1 ping -c1 -W1 10.77.2.11 >/dev/null 2>&1 && fail "a1 reaches lanB directly (no NAT isolation)"
dx c1 ping -c1 -W1 10.77.4.11 >/dev/null 2>&1 && fail "c1 reaches lanC2 directly (C LANs not separated)"
echo "ok  NATs in place (LANs isolated from each other, coordinator reachable)"

# path NODE PEER: direct | punched | relay:NAME | none (from subspace peers).
# The peer is found by its mesh address: one the node may not open
# connections to (b1's core peers) comes without a name.
path() {
	eval "pip=\$ip_$2"
	st $1 | jq -r --arg ip "$pip" '.peers[]? | select(.mesh_ip == $ip) | .path + (if .path == "relay" and .relay then ":" + .relay else "" end)'
}
ping_ok() { dx $1 ping -c 1 -W 2 $2 >/dev/null 2>&1; }
wait_ping() { for _ in $(seq ${3:-60}); do ping_ok $1 $2 && return 0; sleep 0.5; done; return 1; }
# wait_path NODE PEER REGEX [TRIES]: keep traffic flowing, wait for the path.
wait_path() {
	eval "dst=\$ip_$2"
	for _ in $(seq ${4:-60}); do
		ping_ok $1 $dst || true
		path $1 $2 | grep -qxE "$3" && return 0
		sleep 0.5
	done
	return 1
}
tcp_ok() { # FROM TO PORT
	eval "dst=\$ip_$2"
	dx $1 sh -c "echo hi | timeout 4 nc -N -w 3 $dst $3" >/dev/null 2>&1
}
listen() { docker exec -d $P-$1 sh -c "nc -lk -p $2 >/dev/null 2>&1"; sleep 0.3; }

log "NAT classification (two relays on different hosts)"
for n in a2 b1 c1; do
	for _ in $(seq 60); do [ "$(st $n | jq -r '.nat // empty')" != unknown ] && [ -n "$(st $n | jq -r '.nat // empty')" ] && break; sleep 0.5; done
	echo "  $n: nat=$(st $n | jq -r '.nat // "-"') mapped=$(st $n | jq -r '(.mapped // []) | join(",")')"
done
[ "$(st a2 | jq -r .nat)" = endpoint-independent ] || fail "a2 behind plain masquerade not classified endpoint-independent"
[ "$(st b1 | jq -r .nat)" = symmetric ] || fail "b1 behind fully-random masquerade not classified symmetric"
echo "ok  a2 endpoint-independent, b1 symmetric"

log "1. NAT A <-> public peer: direct"
for n in a1 a2; do
	wait_ping $n $ip_p1 || fail "$n -> p1"
	wait_ping p1 $(eval echo \$ip_$n) || fail "p1 -> $n"
	wait_path $n p1 'direct|punched' || fail "$n -> p1 path is $(path $n p1)"
	wait_path p1 $n 'direct|punched' || fail "p1 -> $n path is $(path p1 $n)"
	echo "ok  $n <-> p1: ping both ways, PATH $n->p1 $(path $n p1), p1->$n $(path p1 $n)"
done

log "2. a2 <-> c1 (port-preserving NAT <-> port-preserving NAT)"
wait_ping a2 $ip_c1 || fail "a2 -> c1"
wait_ping c1 $ip_a2 || fail "c1 -> a2"
listen c1 7777
tcp_ok a2 c1 7777 || fail "a2 -> c1 tcp/7777"
echo "ok  a2 <-> c1 reachable (ping both ways, tcp), PATH a2->c1 $(path a2 c1), c1->a2 $(path c1 a2)"

log "3. b1 (symmetric NAT) <-> a2: relayed through r0 (priority 0)"
wait_ping a2 $ip_b1 || fail "a2 -> b1"
wait_path a2 b1 'relay:r0' || fail "a2 -> b1 path is $(path a2 b1), want relay:r0"
wait_path b1 a2 'relay:r0' 20 || fail "b1 -> a2 path is $(path b1 a2), want relay:r0"
listen b1 7777
tcp_ok a2 b1 7777 || fail "a2 -> b1 tcp/7777 over the relay"
echo "ok  a2 -> b1 ping + tcp, PATH a2->b1 $(path a2 b1), b1->a2 $(path b1 a2)"

# answered_in NODE PEER SECONDS: the peer answers a ping within that time.
answered_in() {
	eval "dst=\$ip_$2"
	dx $1 sh -c "end=\$((\$(date +%s) + $3)); while [ \$(date +%s) -lt \$end ]; do ping -c 1 -W 0.3 $dst >/dev/null 2>&1 && exit 0; sleep 0.1; done; exit 1"
}

log "3a. a2's daemon starts again: b1 answers through the relay at once"
# The exchange goes out when the relay has a2's registration, and the
# handshake begins at the relay, not at each of b1's addresses in turn.
dx a2 pkill -TERM -x subspace
sleep 0.5
answered_in a2 b1 5 || fail "b1 doesn't answer 5 s after a2's daemon was told to start again: $(path a2 b1)"
echo "ok  answered within 5 s, PATH a2->b1 $(path a2 b1)"

log "3b. r0 answers nobody any more: the pair moves to r10, and back when it does"
wait_path a2 b1 'relay:r0' || fail "a2 -> b1 path is $(path a2 b1), want relay:r0"
wait_path b1 a2 'relay:r0' 20 || fail "b1 -> a2 path is $(path b1 a2), want relay:r0"
docker pause $P-r0 >/dev/null
answered_in a2 b1 20 || fail "no answer from b1 for 20 s after r0 went silent: $(path a2 b1)"
echo "  r0 frozen: PATH a2->b1 $(path a2 b1), b1->a2 $(path b1 a2)"
docker unpause $P-r0 >/dev/null
wait_path a2 b1 'relay:r0' || fail "a2 -> b1 not back on r0: $(path a2 b1)"
wait_path b1 a2 'relay:r0' || fail "b1 -> a2 not back on r0: $(path b1 a2)"
echo "ok  a2 <-> b1 went on through r10, and is back on r0"

log "4. c1 <-> c2: same public IP, different LANs (no hairpin)"
wait_ping c1 $ip_c2 || fail "c1 -> c2"
wait_ping c2 $ip_c1 || fail "c2 -> c1"
listen c2 7777
tcp_ok c1 c2 7777 || fail "c1 -> c2 tcp/7777"
echo "ok  c1 <-> c2 reachable, PATH c1->c2 $(path c1 c2), c2->c1 $(path c2 c1)"

log "5. d1 (UDP blocked, kernel datapath): relayed over TLS"
wait_ping p1 $ip_d1 || fail "p1 -> d1"
wait_ping d1 $ip_p1 || fail "d1 -> p1"
wait_path d1 p1 'relay:r0' || fail "d1 -> p1 path is $(path d1 p1)"
[ "$(st d1 | jq -r '[.relays[]? | select(.registered and (.udp | not))] | length')" = 2 ] || fail "d1 relays not registered TLS-only: $(st d1 | jq -c .relays)"
listen d1 7777
tcp_ok p1 d1 7777 || fail "p1 -> d1 tcp/7777"
echo "ok  p1 <-> d1 reachable, PATH d1->p1 $(path d1 p1), p1->d1 $(path p1 d1); d1's relays: registered, TLS only"

log "11. g1 behind its host's NAT, f1 on that host's LAN: called through the relay, then direct over the /30"
# Nothing f1 sends reaches g1 at an address g1 reports, and g1 is given no
# address of f1's: until v0.5.15 the pair stayed on a relay. f1 calls g1
# through the relay (relayproto.PunchCall); g1's probes get out of rg's NAT
# and are answered, and both move to the path, the /30's before the LAN's.
dx f1 ping -c1 -W1 10.77.8.11 >/dev/null 2>&1 && fail "f1 reaches g1's network directly (no NAT G)"
wait_ping f1 $ip_g1 || fail "f1 -> g1"
wait_path f1 g1 'direct|punched' 120 || fail "f1 -> g1 never left the relay: $(path f1 g1)"
wait_path g1 f1 'direct|punched' 60 || fail "g1 -> f1 still $(path g1 f1)"
ep() { eval "pip=\$ip_$2"; st $1 | jq -r --arg ip "$pip" '.peers[]? | select(.mesh_ip == $ip) | .endpoint'; }
for _ in $(seq 40); do
	case "$(ep g1 f1) $(ep f1 g1)" in "10.77.9.1:"*" 10.77.9.2:"*) break;; esac
	ping_ok f1 $ip_g1 || true; sleep 0.5
done
case "$(ep g1 f1)" in 10.77.9.1:*) ;; *) fail "g1 reaches f1 at $(ep g1 f1), not over the /30";; esac
case "$(ep f1 g1)" in 10.77.9.2:*) ;; *) fail "f1 reaches g1 at $(ep f1 g1), not over the /30";; esac
listen g1 7777
tcp_ok f1 g1 7777 || fail "f1 -> g1 tcp/7777 over the direct path"
ping_ok g1 $ip_f1 && fail "edge g1 opened a ping to core f1"
# With nothing said for a while the path stays where it is (a punch
# confirmed on an idle peer used to be undone at the next look).
sleep 20
[ "$(path f1 g1)" != relay ] && [ "$(path g1 f1)" != relay ] || fail "the idle pair went back to a relay: f1->g1 $(path f1 g1), g1->f1 $(path g1 f1)"
ping_ok f1 $ip_g1 || fail "f1 -> g1 after 20 s of silence"
case "$(ep f1 g1)" in 10.77.9.2:*) ;; *) fail "after 20 s of silence f1 reaches g1 at $(ep f1 g1)";; esac
echo "ok  f1 <-> g1: PATH f1->g1 $(path f1 g1) at $(ep f1 g1), g1->f1 $(path g1 f1) at $(ep g1 f1); tcp; g1 can't open f1"

log "every pair that may open a connection can (ping), with its path"
bad=""
for s in $nodes; do
	line=""
	for d in $nodes; do
		[ $s = $d ] && { line="$line  $(printf '%-12s' -)"; continue; }
		{ [ $s = b1 ] || [ $s = g1 ]; } && { line="$line  $(printf '%-12s' 'n/a(edge)')"; continue; }
		eval "dst=\$ip_$d"
		if wait_ping $s $dst 20; then line="$line  $(printf '%-12s' "$(path $s $d)")"; else line="$line  $(printf '%-12s' FAIL)"; bad="$bad $s->$d"; fi
	done
	echo "  $(printf '%-3s' $s)$line"
done
echo "     $(for d in $nodes; do printf '  %-12s' $d; done)"
[ -z "$bad" ] || fail "unreachable:$bad"
echo "ok  all $(echo $nodes | wc -w | tr -d ' ') nodes reach every peer they may open"

log "7. tickets: edge -> core opening through the relay refused, replies work"
listen a2 7777
ping_ok b1 $ip_a2 && fail "edge b1 opened a ping to core a2 through the relay"
tcp_ok b1 a2 7777 && fail "edge b1 opened tcp/7777 on core a2 through the relay"
ping_ok a2 $ip_b1 || fail "reply direction a2 -> b1 broken"
echo "ok  b1 (edge) -/-> a2 (core) over relay:$(path b1 a2 | cut -d: -f2); a2 -> b1 works"

log "6. priority failover: r0's daily cap (4MB) runs out, traffic moves to r10"
docker exec -d $P-b1 sh -c "nc -l -p 9100 > /tmp/bulk 2>/dev/null"
sleep 0.3
dx a2 sh -c "dd if=/dev/zero bs=1M count=12 2>/dev/null | timeout 120 nc -N -w 10 $ip_b1 9100" || fail "bulk transfer a2 -> b1 failed or stalled"
got=$(dx b1 stat -c %s /tmp/bulk)
[ "$got" = 12582912 ] || fail "b1 got $got of 12582912 bytes"
st a2 | jq -r '.relays[] | "  a2 sees relay \(.name): registered=\(.registered) exhausted_until=\(.exhausted_until // "-")"'
[ -n "$(st a2 | jq -r '.relays[] | select(.name == "r0") | .exhausted_until // empty')" ] || fail "a2 doesn't mark r0 exhausted"
wait_path a2 b1 'relay:r10' 20 || fail "a2 -> b1 path after the cap is $(path a2 b1)"
echo "ok  12 MiB a2 -> b1 delivered across the cap; PATH a2->b1 now $(path a2 b1)"
for _ in $(seq 90); do hs relay list | grep -E '^r0 ' | grep -q '100%' && break; sleep 1; done
hs relay list | sed 's/^/  /'
hs relay list | grep -E '^r0 ' | grep -q '100%' || fail "relay list doesn't show r0 at its cap"
for _ in $(seq 20); do dx r0 /w/relay status --state /var/lib/relay | grep -q '(100.0%)' && break; sleep 0.5; done
dx r0 /w/relay status --state /var/lib/relay | grep -E '^egress' | sed 's/^/  r0: /'
dx r0 /w/relay status --state /var/lib/relay | grep -q '(100.0%)' || fail "relay status on r0 doesn't show the cap reached"
echo "ok  master relay list shows r0 at 100% of its cap"

log "10. relayed -> direct upgrade keeps a running TCP session"
# p1 (public) and e1 (behind NAT E, UDP only to relays): relayed. Lifting
# the firewall lets e1's hole-punch probes through; both sides switch to the
# punched address while a TCP session runs.
wait_path p1 e1 'relay:.*' || fail "p1 -> e1 not relayed while NAT E blocks UDP: $(path p1 e1)"
docker exec -d $P-e1 sh -c "nc -l -p 9200 > /tmp/stream 2>/dev/null"
sleep 0.3
docker exec -d $P-p1 sh -c "i=0; while :; do i=\$((i+1)); echo \$i; sleep 0.2; done | nc $ip_e1 9200"
for _ in $(seq 30); do before=$(dx e1 sh -c 'wc -l < /tmp/stream'); [ "$before" -gt 5 ] && break; sleep 0.5; done
[ "$before" -gt 5 ] || fail "stream p1 -> e1 not flowing over the relay"
echo "  stream flowing over $(path p1 e1) ($before lines); lifting NAT E's UDP restriction"
dx re nft flush chain ip lab_filter lan_out
dx re nft add rule ip lab_filter lan_out ct state established,related accept
dx re nft add rule ip lab_filter lan_out iifname != $wan_re oifname $wan_re accept
wait_path p1 e1 'direct|punched' 180 || fail "p1 -> e1 never left the relay after NAT E opened up: $(path p1 e1)"
wait_path e1 p1 'direct|punched' 60 || fail "e1 -> p1 still $(path e1 p1)"
echo "  PATH p1->e1 $(path p1 e1), e1->p1 $(path e1 p1)"
mid=$(dx e1 sh -c 'wc -l < /tmp/stream')
sleep 3
after=$(dx e1 sh -c 'wc -l < /tmp/stream')
dx p1 pgrep -f "nc $ip_e1 9200" >/dev/null || fail "the TCP session p1 -> e1 died during the switch"
[ "$after" -gt "$mid" ] || fail "stream stalled after the switch ($mid -> $after lines)"
# Line i must be i (checked in one pass: the stream keeps growing, so a
# separate line count and last line can disagree by one).
bad=$(dx e1 awk 'NR != $1 { print NR ": " $1; exit }' /tmp/stream)
[ -z "$bad" ] || fail "stream lost or reordered lines (line $bad)"
echo "ok  same TCP session survived relay -> $(path p1 e1) ($before -> $after lines, none lost or reordered)"

log "8. quarantine a relayed node: cut off within seconds, relays denylist it"
wait_ping a2 $ip_d1 || fail "a2 -> d1 before quarantine"
hs node quarantine d1 >/dev/null
for _ in $(seq 20); do ping_ok p1 $ip_d1 || break; sleep 0.5; done
ping_ok p1 $ip_d1 && fail "quarantined d1 still reachable"
for r in r0 r10; do
	for _ in $(seq 20); do dx $r /w/relay status --state /var/lib/relay | grep -q '; 1 denylisted' && break; sleep 0.5; done
	dx $r /w/relay status --state /var/lib/relay | grep -q '; 1 denylisted' || fail "$r has no denylist entry: $(dx $r /w/relay status --state /var/lib/relay)"
done
echo "ok  d1 quarantined: unreachable, r0 and r10 denylist its key"
hs node release d1 >/dev/null
wait_ping p1 $ip_d1 || fail "released d1 not reachable"
echo "ok  d1 released: reachable again ($(path p1 d1))"

log "9. relay names: never outside relay_domain"
out=$(hs relay set r0 --endpoint udp:relay.example.net:41900 2>&1) && fail "relay set accepted relay.example.net: $out"
echo "ok  refused: $(echo "$out" | tail -1)"
out=$(hs config set relay_domain example.net 2>&1) && fail "config set accepted a relay_domain that orphans r10: $out"
echo "ok  refused: $(echo "$out" | tail -1)"

echo
echo "nat: PASS"
