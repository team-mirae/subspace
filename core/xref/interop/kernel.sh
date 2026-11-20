#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Interop test: core/wireguard (via wgpeer) against the Linux kernel
# WireGuard module. Needs root, the wireguard module, iproute2,
# wireguard-tools and ping. Usage: kernel.sh /path/to/wgpeer
#
# For each of {no PSK, PSK}: (1) wgpeer initiates and pings the kernel;
# (2) a fresh kernel interface initiates (triggered by ping) and wgpeer
# answers.
set -eu
WGPEER=$1
# A dedicated interface name: this script may run on shared hosts and must
# never touch a real WireGuard interface.
IF=sstest0
KPORT=51820
UPORT=51821

kpriv=$(wg genkey); kpub=$(echo "$kpriv" | wg pubkey)
upriv=$(wg genkey); upub=$("$WGPEER" -mode pubkey -private "$upriv")
# Cross-check our public key derivation against wg(8).
[ "$upub" = "$(echo "$upriv" | wg pubkey)" ] || { echo "FAIL: public key derivation differs from wg(8)"; exit 1; }

if ip link show "$IF" >/dev/null 2>&1; then
	echo "FAIL: interface $IF already exists; refusing to touch it"; exit 1
fi
trap 'ip link del "$IF" 2>/dev/null || true' EXIT

setup() { # $1 = psk or empty
	ip link del "$IF" 2>/dev/null || true
	ip link add "$IF" type wireguard
	# Keys go through stdin: no key files on disk (and no /tmp permission
	# surprises on hardened hosts).
	echo "$kpriv" | wg set "$IF" private-key /dev/stdin listen-port $KPORT \
		peer "$upub" allowed-ips 10.77.0.2/32 endpoint 127.0.0.1:$UPORT
	if [ -n "$1" ]; then echo "$1" | wg set "$IF" peer "$upub" preshared-key /dev/stdin; fi
	ip addr add 10.77.0.1/24 dev "$IF"
	ip link set "$IF" up
}

for variant in nopsk psk; do
	psk=""; pskflag=""
	if [ $variant = psk ]; then psk=$(wg genpsk); pskflag="-psk $psk"; fi

	echo "== $variant: subspace initiates"
	setup "$psk"
	"$WGPEER" -mode initiate -private "$upriv" -peer "$kpub" $pskflag \
		-listen 127.0.0.1:$UPORT -endpoint 127.0.0.1:$KPORT -count 5
	wg show "$IF" latest-handshakes | grep -qv '\s0$' || { echo "FAIL: kernel recorded no handshake"; exit 1; }

	echo "== $variant: kernel initiates"
	setup "$psk"
	"$WGPEER" -mode respond -private "$upriv" -peer "$kpub" $pskflag \
		-listen 127.0.0.1:$UPORT -count 3 &
	pid=$!
	sleep 0.5
	ping -c 3 -i 0.3 -W 3 10.77.0.2
	wait $pid
done

echo "== negative control: mismatched PSK must not handshake"
setup "$(wg genpsk)"
if "$WGPEER" -mode initiate -private "$upriv" -peer "$kpub" -psk "$(wg genpsk)" \
	-listen 127.0.0.1:$UPORT -endpoint 127.0.0.1:$KPORT -count 1 -timeout 6s; then
	echo "FAIL: handshake succeeded with mismatched PSK"; exit 1
fi
echo "kernel interop: PASS"
