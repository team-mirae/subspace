// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/netlink"
	"github.com/team-mirae/subspace/core/wireguard"
)

// The kernel datapath ends a peer's sessions by removing the peer and
// configuring it again as it was, with the pre-shared key it has now and
// the endpoint the kernel had roamed to (finding #46).
func TestKernelDropSessions(t *testing.T) {
	k, nl := testKernel(t)
	p1, p2 := peer(1, "203.0.113.1:41820"), peer(2, "203.0.113.2:41820")
	p2.PSK, p2.Keepalive = wireguard.PresharedKey{0xaa}, 25*time.Second
	if err := k.SetPeers([]Peer{p1, p2}); err != nil {
		t.Fatal(err)
	}
	// Both have sessions; peer 2 has roamed.
	roamed := netip.MustParseAddrPort("198.51.100.7:51000")
	for _, key := range []netlink.Key{{1}, {2}} {
		kp := nl.peers[key]
		kp.LastHandshake, kp.RxBytes, kp.TxBytes = time.Now(), 1000, 2000
		if key == (netlink.Key{2}) {
			kp.Endpoint = roamed
		}
		nl.peers[key] = kp
	}
	// Peer 2's PSK ended: a random one is set, and its sessions dropped.
	failed := wireguard.PresharedKey{0xbb}
	if err := k.SetPSK(p2.PublicKey, failed, false); err != nil {
		t.Fatal(err)
	}
	if err := k.DropSessions(p2.PublicKey); err != nil {
		t.Fatal(err)
	}
	got := nl.peers[netlink.Key{2}]
	if !got.LastHandshake.IsZero() || got.RxBytes != 0 {
		t.Errorf("peer 2 still has its session after DropSessions (handshake %v, %d bytes received)", got.LastHandshake, got.RxBytes)
	}
	if got.Endpoint != roamed || got.PresharedKey != netlink.Key(failed) || got.PersistentKeepalive != 25*time.Second || !slices.Equal(got.AllowedIPs, p2.AllowedIPs) {
		t.Errorf("peer 2 configured again as %+v; want the endpoint %v it had roamed to, the PSK set last, its keepalive and allowed IPs", got, roamed)
	}
	if other := nl.peers[netlink.Key{1}]; other.LastHandshake.IsZero() || other.RxBytes != 1000 {
		t.Errorf("peer 1 lost its session when peer 2's were dropped: %+v", other)
	}

	// Not a peer: nothing to do, and nothing done.
	before := nl.called("ConfigureDevice")
	if err := k.DropSessions(wireguard.PublicKey{9}); err != nil || nl.called("ConfigureDevice") != before {
		t.Errorf("DropSessions of a key that is no peer: %v, %d device changes", err, nl.called("ConfigureDevice")-before)
	}
	if n := k.DropStaleSessions(); n != 0 {
		t.Errorf("the kernel datapath says it dropped %d stale sessions; the kernel does that itself", n)
	}

	// The peer can't be configured again: an error, and the next SetPeers
	// puts it back.
	nl.refuseAdd = map[netlink.Key]error{{2}: errors.New("no buffer space")}
	if err := k.DropSessions(p2.PublicKey); err == nil {
		t.Fatal("no error from DropSessions when the peer could not be configured again")
	}
	if _, there := nl.peers[netlink.Key{2}]; there {
		t.Fatal("the fake kernel kept a peer that was removed")
	}
	nl.refuseAdd = nil
	p2.PSK = failed
	if err := k.SetPeers([]Peer{p1, p2}); err != nil {
		t.Fatal(err)
	}
	if got := nl.peerKeys(); got != "1,2" {
		t.Fatalf("peers after the next SetPeers: %s, want 1,2", got)
	}
}

// The userspace datapath hands both to its device.
func TestUserspaceDropSessions(t *testing.T) {
	priv, err := wireguard.GeneratePrivateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := newUserspaceOn(Options{Private: priv, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, &fakeNet{}, newIdleTUN())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	var dp Datapath = u
	if err := dp.DropSessions(wireguard.PublicKey{1}); err != nil {
		t.Errorf("DropSessions of a key that is no peer: %v", err)
	}
	if n := dp.DropStaleSessions(); n != 0 {
		t.Errorf("%d stale sessions dropped on a device without sessions", n)
	}
}

// The kernel is never sent an all-zero PSK, which it would take as none:
// a peer given one gets a random key instead, which it keeps when its
// sessions are dropped.
func TestKernelNeverSendsAZeroPSK(t *testing.T) {
	k, nl := testKernel(t)
	p := peer(1, "203.0.113.1:41820")
	if err := k.SetPeers([]Peer{p}); err != nil {
		t.Fatal(err)
	}
	first := nl.peers[netlink.Key{1}].PresharedKey
	if first == (netlink.Key{}) {
		t.Fatal("SetPeers configured the peer without a PSK")
	}
	if err := k.SetPSK(p.PublicKey, wireguard.PresharedKey{}, false); err != nil {
		t.Fatal(err)
	}
	set := nl.peers[netlink.Key{1}].PresharedKey
	if set == (netlink.Key{}) || set == first {
		t.Fatal("SetPSK with a zero key left the peer without a new PSK")
	}
	if err := k.DropSessions(p.PublicKey); err != nil {
		t.Fatal(err)
	}
	if got := nl.peers[netlink.Key{1}].PresharedKey; got != set {
		t.Fatal("the peer was configured again with another PSK")
	}
}
