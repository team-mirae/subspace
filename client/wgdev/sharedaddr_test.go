// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// A stranger on a peer's address, at another port (the same NAT, a CGNAT
// or VPN exit, a shared host), is limited with the other strangers, not
// charged to the peer: initiations from it, at any rate, leave the peer's
// own share alone (round 8; the expected set was keyed by address alone,
// so the stranger spent the peer's share and kept its initiations out).
func TestStrangerOnPeerAddressDoesNotSpendItsShare(t *testing.T) {
	for _, npeers := range []int{1, 10, 50} {
		t.Run(fmt.Sprint(npeers, " peers"), func(t *testing.T) {
			p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
			honest := netip.MustParseAddrPort("198.51.100.20:51820")
			stranger := netip.MustParseAddrPort("198.51.100.20:40000")
			cfgs := []PeerConfig{{PublicKey: p.ka.Public(), Endpoint: honest, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ipA, 32)}}}
			for n := 1; n < npeers; n++ {
				k, _ := wireguard.GeneratePrivateKey(nil)
				cfgs = append(cfgs, PeerConfig{PublicKey: k.Public(), Endpoint: netip.MustParseAddrPort(fmt.Sprintf("203.0.113.%d:51820", n)),
					AllowedIPs: []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("10.100.%d.%d/32", n/250, n%250+1))}})
			}
			p.b.SetPeers(cfgs)
			// 4 s on a made-up clock: the stranger at 2000 a second, the
			// peer every 200 ms after the first second (within the smallest
			// share, 1000/101 a second).
			start := time.Now()
			strangerOK, honestOK, honestTries := 0, 0, 0
			for i := range 8000 {
				now := start.Add(time.Duration(i) * time.Second / 2000)
				if p.b.allowInitiation(stranger, now) {
					strangerOK++
				}
				if i >= 2000 && i%400 == 0 {
					honestTries++
					if p.b.allowInitiation(honest, now) {
						honestOK++
					}
				}
			}
			if honestOK != honestTries {
				t.Errorf("share %.1f/s burst %.0f: the peer's initiations were let through %d times of %d", p.b.hsShareRate, p.b.hsShareBurst, honestOK, honestTries)
			}
			// The stranger had what one stranger address gets.
			if max := int(initSourceBurst + 4*initSourceRate + 1); strangerOK > max {
				t.Errorf("the stranger was let through %d times in 4 s, more than a stranger's %d", strangerOK, max)
			}
			if o := p.b.expectedOwners(stranger, start); o != nil {
				t.Errorf("another port on the peer's address is charged to %v", o)
			}
			if o := p.b.expectedOwners(netip.MustParseAddrPort("[::ffff:198.51.100.20]:51820"), start); len(o) != 1 || o[0].key != p.ka.Public() {
				t.Errorf("the peer's endpoint as an IPv4-mapped address is charged to %v", o)
			}
		})
	}
}

// A handshake initiation can be replayed by anyone who saw it, and a
// device that restarted has forgotten the latest timestamps that would
// refuse it. A replayed initiation is answered (the replayer can't use the
// answer), but it neither moves the peer's endpoint nor makes the replayer's
// address one the peer is expected at: that waits for the session to be
// confirmed by the peer's first transport packet.
func TestReplayedInitiationMovesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		var recorded []byte
		n.via = func(from, to netip.AddrPort, b []byte) (netip.AddrPort, netip.AddrPort, bool) {
			if recorded == nil && kindOf(b) == "initiation" {
				recorded = append([]byte(nil), b...)
			}
			return from, to, true
		}
		a, b := established(t, n, Options{}, Options{})
		defer a.dev.Close()
		if recorded == nil {
			t.Fatal("no initiation seen")
		}
		// b restarts: same key, nothing remembered.
		b.dev.Close()
		b.conn = n.listen(b.conn.addr.String())
		var err error
		if b.dev, err = newDevice(b.key, b.conn, b.tun, Options{jitter: noJitter}, time.Now); err != nil {
			t.Fatal(err)
		}
		defer b.dev.Close()
		psk := wireguard.PresharedKey{7}
		b.dev.SetPeers([]PeerConfig{a.peerOf(psk, false)})

		n.reset()
		replayer := n.listen("203.0.113.66:4000")
		replayer.WriteToUDPAddrPort(recorded, b.conn.addr)
		synctest.Wait()
		if n.count(b.conn, "response") != 1 {
			t.Fatalf("the replayed initiation drew %d responses", n.count(b.conn, "response"))
		}
		if ep := b.dev.Stats()[0].Endpoint; ep.IsValid() {
			t.Fatalf("a replayed initiation moved the endpoint to %v", ep)
		}
		if o := b.dev.expectedOwners(replayer.addr, time.Now().Add(time.Hour)); o != nil {
			t.Fatalf("the replayer's address is charged to %v", o)
		}

		// The peer's own handshake, confirmed: now it is expected there.
		time.Sleep(wireguard.RekeyTimeout + time.Second) // a may initiate again
		a.dev.DropSessions(b.key.Public())
		pkt := udpPacket(ipA, ipB, []byte("after the restart"))
		a.tun.in <- pkt
		synctest.Wait()
		if got := b.tun.got(); !bytes.Equal(got, pkt) {
			for _, e := range n.log {
				t.Logf("%v -> %v %s", e.from, e.to, e.kind)
			}
			t.Fatalf("the packet after the restart was not delivered (got %d bytes)", len(got))
		}
		if ep := b.dev.Stats()[0].Endpoint; ep != a.conn.addr {
			t.Fatalf("endpoint %v after the peer's handshake, want %v", ep, a.conn.addr)
		}
		if o := b.dev.expectedOwners(a.conn.addr, time.Now().Add(time.Hour)); len(o) != 1 || o[0].key != a.key.Public() {
			t.Fatalf("the peer's address is charged to %v", o)
		}
		p := b.dev.peer(a.key.Public())
		p.mu.Lock()
		from := p.from
		p.mu.Unlock()
		if from[0] != a.conn.addr || from[1].IsValid() {
			t.Fatalf("handshake sources %v", from)
		}
	})
}

// A peer behind a symmetric NAT reaches this node from a port its map
// entry doesn't name (the NAT gave the coordinator's connection another).
// Matched by address and port, that source is a stranger's until a
// handshake from it is confirmed; from then on it is one of the peer's
// own, charged to the peer and not to the stranger pool (round 8).
func TestSymmetricNATPortIsLearnedOnConfirmedHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a := n.node(t, "192.0.2.1:41820", ipA, Options{})
		b := n.node(t, "192.0.2.2:41820", ipB, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		psk := wireguard.PresharedKey{7}
		a.dev.SetPeers([]PeerConfig{b.peerOf(psk, true)})
		cfg := a.peerOf(psk, false)
		cfg.Candidates = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41999")} // the port the map knows
		b.dev.SetPeers([]PeerConfig{cfg})
		if o := b.dev.expectedOwners(a.conn.addr, time.Now()); o != nil {
			t.Fatalf("an unlisted port on the peer's address is charged to %v before any handshake", o)
		}
		pkt := udpPacket(ipA, ipB, []byte("from behind the NAT"))
		a.tun.in <- pkt
		synctest.Wait()
		if got := b.tun.got(); !bytes.Equal(got, pkt) {
			t.Fatalf("the first packet was not delivered (got %d bytes)", len(got))
		}
		if o := b.dev.expectedOwners(a.conn.addr, time.Now().Add(time.Hour)); len(o) != 1 || o[0].key != a.key.Public() {
			t.Fatalf("after a confirmed handshake the peer's actual port is charged to %v", o)
		}

		// The NAT gives the peer another port for a while (a rebinding):
		// its packets move the endpoint there. The handshake's own port
		// stays one the peer is expected at: it was learned from the
		// handshake, not from where the endpoint happens to be.
		rebound := netip.MustParseAddrPort("192.0.2.1:50002")
		n.via = func(from, to netip.AddrPort, _ []byte) (netip.AddrPort, netip.AddrPort, bool) {
			switch {
			case from == a.conn.addr:
				from = rebound
			case to == rebound:
				to = a.conn.addr
			}
			return from, to, true
		}
		pkt = udpPacket(ipA, ipB, []byte("after the rebinding"))
		a.tun.in <- pkt
		synctest.Wait()
		if got := b.tun.got(); !bytes.Equal(got, pkt) {
			t.Fatalf("the packet after the rebinding was not delivered (got %d bytes)", len(got))
		}
		if ep := b.dev.Stats()[0].Endpoint; ep != rebound {
			t.Fatalf("endpoint %v after the rebinding, want %v", ep, rebound)
		}
		if o := b.dev.expectedOwners(a.conn.addr, time.Now().Add(2*time.Hour)); len(o) != 1 || o[0].key != a.key.Public() {
			t.Fatalf("the port the handshake came from is charged to %v once the endpoint moved", o)
		}
		p := b.dev.peer(a.key.Public())
		p.mu.Lock()
		from := p.from
		p.mu.Unlock()
		if from[0] != a.conn.addr || from[1].IsValid() {
			t.Fatalf("handshake sources %v", from)
		}
	})
}

// The same on the side that initiated: the peer's response came from a
// port its map entry doesn't name (the peer is the one behind the
// symmetric NAT), and that port stays one the peer is expected at after
// the endpoint moves on.
func TestSymmetricNATPortIsLearnedFromResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a := n.node(t, "192.0.2.1:41820", ipA, Options{})
		b := n.node(t, "192.0.2.2:41820", ipB, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		psk := wireguard.PresharedKey{7}
		a.dev.SetPeers([]PeerConfig{b.peerOf(psk, true)}) // b's endpoint as the map has it
		b.dev.SetPeers([]PeerConfig{a.peerOf(psk, false)})
		natB := netip.MustParseAddrPort("192.0.2.2:50003")
		nat := func(out netip.AddrPort) {
			n.via = func(from, to netip.AddrPort, _ []byte) (netip.AddrPort, netip.AddrPort, bool) {
				switch {
				case from == b.conn.addr:
					from = out
				case to == out:
					to = b.conn.addr
				}
				return from, to, true
			}
		}
		nat(natB)
		pkt := udpPacket(ipA, ipB, []byte("to behind the NAT"))
		a.tun.in <- pkt
		synctest.Wait()
		if got := b.tun.got(); !bytes.Equal(got, pkt) {
			t.Fatalf("the first packet was not delivered (got %d bytes)", len(got))
		}
		if ep := a.dev.Stats()[0].Endpoint; ep != natB {
			t.Fatalf("endpoint %v after the response, want %v", ep, natB)
		}

		rebound := netip.MustParseAddrPort("192.0.2.2:50004")
		nat(rebound)
		pkt = udpPacket(ipB, ipA, []byte("after the rebinding"))
		b.tun.in <- pkt
		synctest.Wait()
		if got := a.tun.got(); !bytes.Equal(got, pkt) {
			t.Fatalf("the packet after the rebinding was not delivered (got %d bytes)", len(got))
		}
		if ep := a.dev.Stats()[0].Endpoint; ep != rebound {
			t.Fatalf("endpoint %v after the rebinding, want %v", ep, rebound)
		}
		if o := a.dev.expectedOwners(natB, time.Now().Add(time.Hour)); len(o) != 1 || o[0].key != b.key.Public() {
			t.Fatalf("the port the response came from is charged to %v once the endpoint moved", o)
		}
	})
}
