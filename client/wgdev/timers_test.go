// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"bytes"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// These tests run devices on synctest's clock: minutes of timers take no
// time, and every datagram is counted.

// established starts a pair and sends one packet from a to b.
func established(t *testing.T, n *memNet, oa, ob Options) (a, b *node) {
	t.Helper()
	a, b = memPair(t, n, oa, ob)
	pkt := udpPacket(ipA, ipB, []byte("first"))
	a.tun.in <- pkt
	synctest.Wait()
	if got := b.tun.got(); !bytes.Equal(got, pkt) {
		t.Fatalf("the first packet was not delivered (got %d bytes)", len(got))
	}
	return a, b
}

// Findings W3: a received keepalive counted as received data, which is owed
// a keepalive. Two userspace nodes answered each other's keepalives every
// ten seconds for as long as the session lived: 75 in 400 s after one data
// packet. Only data is owed one.
func TestKeepalivesAreNotAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := established(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		time.Sleep(400 * time.Second)
		synctest.Wait()
		ka, kb := n.count(a.conn, "keepalive"), n.count(b.conn, "keepalive")
		// b owes one for the data packet; a sends one to confirm each of the
		// three rekeys.
		if kb != 1 || ka > 4 {
			t.Fatalf("after one data packet and 400 idle seconds: %d keepalives from a, %d from b; want at most 4 and exactly 1", ka, kb)
		}
		// The keepalive for data comes KeepaliveTimeout after it.
		for _, e := range n.log {
			if e.from == b.conn.addr && e.kind == "keepalive" {
				if d := e.at.Sub(n.log[0].at); d != wireguard.KeepaliveTimeout {
					t.Fatalf("the keepalive for unanswered data came after %v, want %v", d, wireguard.KeepaliveTimeout)
				}
			}
		}
		// The session did not lapse while idle: the initiator rekeyed, and a
		// packet either way goes at once, with no handshake first.
		if got := n.count(a.conn, "initiation"); got != 4 {
			t.Fatalf("%d initiations in 400 s, want the first and three rekeys", got)
		}
		n.reset()
		back := udpPacket(ipB, ipA, []byte("after seven idle minutes"))
		b.tun.in <- back
		synctest.Wait()
		if got := a.tun.got(); !bytes.Equal(got, back) {
			t.Fatal("a packet on an idle session was not delivered at once")
		}
		if n.count(a.conn, "initiation")+n.count(b.conn, "initiation") != 0 {
			t.Fatal("an idle session needed a handshake before it carried a packet")
		}
	})
}

// Data one way only is acknowledged with a keepalive every KeepaliveTimeout,
// and data both ways with none.
func TestPassiveKeepalive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := established(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		time.Sleep(15 * time.Second)
		n.reset()
		for range 60 { // a talks, b is silent
			a.tun.in <- udpPacket(ipA, ipB, []byte("one way"))
			time.Sleep(time.Second)
		}
		synctest.Wait()
		if got := n.count(b.conn, "keepalive"); got < 5 || got > 7 {
			t.Fatalf("%d keepalives for a minute of one-way data, want one per %v", got, wireguard.KeepaliveTimeout)
		}
		n.reset()
		for range 60 { // both talk
			a.tun.in <- udpPacket(ipA, ipB, []byte("ping"))
			synctest.Wait()
			b.tun.in <- udpPacket(ipB, ipA, []byte("pong"))
			time.Sleep(time.Second)
		}
		synctest.Wait()
		if got := n.count(a.conn, "keepalive") + n.count(b.conn, "keepalive"); got > 1 {
			t.Fatalf("%d keepalives during a minute of data both ways", got)
		}
	})
}

// A persistent keepalive goes out every interval of silence, as before.
func TestPersistentKeepalive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a := n.node(t, "192.0.2.1:41820", ipA, Options{})
		b := n.node(t, "192.0.2.2:41820", ipB, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		pa, pb := b.peerOf(wireguard.PresharedKey{1}, true), a.peerOf(wireguard.PresharedKey{1}, false)
		pa.Keepalive = 25 * time.Second
		a.dev.SetPeers([]PeerConfig{pa})
		b.dev.SetPeers([]PeerConfig{pb})
		a.tun.in <- udpPacket(ipA, ipB, []byte("x"))
		synctest.Wait()
		n.reset()
		time.Sleep(100 * time.Second)
		synctest.Wait()
		if got := n.count(a.conn, "keepalive"); got < 3 || got > 5 {
			t.Fatalf("%d persistent keepalives in 100 s at 25 s, want 4", got)
		}
		// b owes one keepalive for the data packet, and none for a's
		// keepalives.
		if got := n.count(b.conn, "keepalive"); got != 1 {
			t.Fatalf("the other side sent %d keepalives, want the one for the data packet", got)
		}
	})
}

// pqSim stands in for the PQ manager: a new PSK on both ends every period,
// the responder's first, then the initiator's with a handshake.
type pqSim struct {
	mu      sync.Mutex
	last    time.Time
	period  time.Duration
	stopped bool
}

func (s *pqSim) due(wireguard.PublicKey) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last.IsZero() {
		return time.Time{}
	}
	return s.last.Add(s.period)
}

func (s *pqSim) rotate(a, b *node, psk byte) {
	s.mu.Lock()
	s.last = time.Now()
	s.mu.Unlock()
	b.dev.SetPSK(a.key.Public(), wireguard.PresharedKey{psk}, false)
	a.dev.SetPSK(b.key.Public(), wireguard.PresharedKey{psk}, true)
}

// Findings W3: an idle session was rekeyed twice every two minutes: once by
// its own timer at 120 s, and again a second later when the PSK rotation
// (also every 120 s) installed a new key with a handshake. The timer's
// rekey now waits for a rotation that is due.
func TestRekeyWaitsForPSKRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		pq := &pqSim{period: 120 * time.Second}
		a, b := memPair(t, n, Options{RotationDue: pq.due}, Options{RotationDue: pq.due})
		defer a.dev.Close()
		defer b.dev.Close()
		pq.rotate(a, b, 1) // the first exchange completes: a handshakes
		synctest.Wait()
		for i := range 5 {
			// The exchange takes a moment after it comes due, as two round
			// trips do.
			time.Sleep(120*time.Second + 400*time.Millisecond)
			pq.rotate(a, b, byte(2+i))
			synctest.Wait()
		}
		if got := n.count(a.conn, "initiation"); got != 6 {
			t.Fatalf("%d handshakes for the first PSK and five rotations, want 6 (one each)", got)
		}
		if n.count(b.conn, "initiation") != 0 {
			t.Fatal("the responder started a handshake")
		}
		pkt := udpPacket(ipA, ipB, []byte("still up"))
		a.tun.in <- pkt
		synctest.Wait()
		if !bytes.Equal(b.tun.got(), pkt) {
			t.Fatal("no traffic after five rotations")
		}

		// The rotations stop (the exchange fails): the timer's rekey waits
		// a few seconds for the one that is due and then goes ahead, so the
		// session is rekeyed before it ends.
		n.reset()
		start := time.Now()
		time.Sleep(wireguard.RejectAfterTime)
		synctest.Wait()
		if got := n.count(a.conn, "initiation"); got != 1 {
			t.Fatalf("%d handshakes in the %v after the last rotation, want 1", got, wireguard.RejectAfterTime)
		}
		for _, e := range n.log {
			if e.kind == "initiation" {
				if d := e.at.Sub(start); d < 119*time.Second || d > 120*time.Second+rotationGrace+time.Second {
					t.Fatalf("with no rotation coming the rekey came after %v", d)
				}
			}
		}
		a.tun.in <- pkt
		synctest.Wait()
		if !bytes.Equal(b.tun.got(), pkt) {
			t.Fatal("the session lapsed while waiting for a rotation that didn't come")
		}
	})
}

// A rotation that is not about due doesn't hold the rekey.
func TestRekeyDoesNotWaitForAFarRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		far := func(wireguard.PublicKey) time.Time { return time.Now().Add(time.Minute) }
		a, b := established(t, n, Options{RotationDue: far}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		time.Sleep(wireguard.RekeyAfterTime + time.Second)
		synctest.Wait()
		if got := n.count(a.conn, "initiation"); got != 2 {
			t.Fatalf("%d initiations %v into a session, want the rekey on time", got, wireguard.RekeyAfterTime+time.Second)
		}
	})
}

// Findings W1: the timer pass ran four times a second, sessions or not. It
// runs when something is due.
func TestTimerWakesOnlyWhenDue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		lone := n.node(t, "192.0.2.9:41820", netip.MustParseAddr("10.96.0.9"), Options{})
		defer lone.dev.Close()
		a, b := memPair(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := lone.dev.wakeups.Load(); got != 0 {
			t.Fatalf("a device with no peers woke %d times in an hour", got)
		}
		if ga, gb := a.dev.wakeups.Load(), b.dev.wakeups.Load(); ga > 1 || gb > 1 {
			t.Fatalf("devices with a peer and no session woke %d and %d times in an hour", ga, gb)
		}
		// One idle session: a few wakes per rekey interval (the rekey, the
		// old session's end, a keepalive), not 14,400 an hour.
		a.tun.in <- udpPacket(ipA, ipB, []byte("x"))
		synctest.Wait()
		wa, wb := a.dev.wakeups.Load(), b.dev.wakeups.Load()
		time.Sleep(time.Hour)
		synctest.Wait()
		ga, gb := a.dev.wakeups.Load()-wa, b.dev.wakeups.Load()-wb
		if ga > 150 || gb > 150 {
			t.Fatalf("with one idle session the devices woke %d and %d times in an hour", ga, gb)
		}
		if ga < 30 {
			t.Fatalf("the initiator woke %d times in an hour: it has a rekey every two minutes", ga)
		}
	})
}

// A handshake nobody answers is retried every RekeyTimeout and given up
// after RekeyAttemptTime, with the queue dropped; then nothing wakes.
func TestHandshakeRetryAndGiveUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a := n.node(t, "192.0.2.1:41820", ipA, Options{})
		defer a.dev.Close()
		k, _ := wireguard.GeneratePrivateKey(nil)
		a.dev.SetPeers([]PeerConfig{{PublicKey: k.Public(), Endpoint: netip.MustParseAddrPort("192.0.2.77:1"),
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(ipB, 32)}}})
		a.tun.in <- udpPacket(ipA, ipB, []byte("into the void"))
		time.Sleep(wireguard.RekeyAttemptTime + 10*time.Second)
		synctest.Wait()
		want := int(wireguard.RekeyAttemptTime/wireguard.RekeyTimeout) + 1
		if got := n.count(a.conn, "initiation"); got < want-1 || got > want {
			t.Fatalf("%d initiations to a silent peer, want %d", got, want)
		}
		w := a.dev.wakeups.Load()
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := a.dev.wakeups.Load() - w; got != 0 {
			t.Fatalf("%d wakeups in the hour after the handshake was given up", got)
		}
		p := a.dev.peer(k.Public())
		p.mu.Lock()
		queued := len(p.queue)
		p.mu.Unlock()
		if queued != 0 {
			t.Fatalf("%d packets still queued after the handshake was given up", queued)
		}
	})
}

// Findings #48: a session's keys were never erased ("wipes" set a pointer
// to nil). They are overwritten when the session ends: on expiry, when it
// is replaced twice over, when its peer is removed, when sessions are
// dropped, and on Close.
func TestSessionKeysAreWiped(t *testing.T) {
	wiped := func(kp *wireguard.Keypair) bool {
		_, err := kp.Seal(nil, nil)
		return err == wireguard.ErrWiped
	}
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := established(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		first := a.session(b)
		firstB := b.session(a)
		if first == nil || firstB == nil || wiped(first) || wiped(firstB) {
			t.Fatal("no session to begin with")
		}
		// Two rekeys later the first session is two generations old.
		time.Sleep(2*wireguard.RekeyAfterTime + 10*time.Second)
		synctest.Wait()
		if !wiped(first) || !wiped(firstB) {
			t.Fatal("a session replaced twice over still holds its keys")
		}

		// a goes away: b's session is never renewed, and ends at
		// RejectAfterTime.
		last := b.session(a)
		a.dev.Close()
		time.Sleep(wireguard.RejectAfterTime + time.Second)
		synctest.Wait()
		if !wiped(last) {
			t.Fatal("an expired session still holds its keys")
		}
		if b.session(a) != nil {
			t.Fatal("an expired session is still the peer's session")
		}
		b.dev.idxMu.RLock()
		left := len(b.dev.byIndex)
		b.dev.idxMu.RUnlock()
		if left != 0 {
			t.Fatalf("%d session indexes left after every session ended", left)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := established(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		sa, sb := a.session(b), b.session(a)
		b.dev.SetPeers(nil) // the peer is removed
		if !wiped(sb) {
			t.Fatal("a removed peer's session still holds its keys")
		}
		a.dev.Close()
		if !wiped(sa) {
			t.Fatal("a closed device's session still holds its keys")
		}
	})
}

// Findings #46: when a peer's PSK ends without a successor, the sessions
// agreed under it ran on for up to three minutes. DropSessions ends them
// at once; the next packet needs a handshake, which the new PSK decides.
func TestDropSessions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := established(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		old := b.session(a)
		// b fails closed for a: a random PSK, and the sessions go.
		b.dev.SetPSK(a.key.Public(), wireguard.PresharedKey{0xbb}, false)
		if !b.dev.DropSessions(a.key.Public()) {
			t.Fatal("DropSessions: peer not found")
		}
		if _, err := old.Seal(nil, nil); err != wireguard.ErrWiped {
			t.Fatal("the dropped session still holds its keys")
		}
		// a still has its session and sends on it: b takes nothing.
		a.tun.in <- udpPacket(ipA, ipB, []byte("on the old session"))
		synctest.Wait()
		if got := b.tun.got(); got != nil {
			t.Fatal("a packet on a dropped session was delivered")
		}
		// b's own traffic for a starts a handshake, which fails: the PSKs
		// differ.
		b.tun.in <- udpPacket(ipB, ipA, []byte("under the random PSK"))
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if got := a.tun.got(); got != nil {
			t.Fatal("traffic flowed although the PSKs differ")
		}
		// A new PSK on both ends, as after the next exchange: traffic
		// again.
		b.dev.SetPSK(a.key.Public(), wireguard.PresharedKey{0xcc}, false)
		a.dev.SetPSK(b.key.Public(), wireguard.PresharedKey{0xcc}, true)
		synctest.Wait()
		pkt := udpPacket(ipA, ipB, []byte("after the new PSK"))
		a.tun.in <- pkt
		synctest.Wait()
		for got := b.tun.got(); !bytes.Equal(got, pkt); got = b.tun.got() {
			if got == nil {
				t.Fatal("no traffic after the new PSK")
			}
		}
		var unknown wireguard.PublicKey
		if b.dev.DropSessions(unknown) {
			t.Fatal("DropSessions found a peer nobody configured")
		}
	})
}

// Findings #126: an initiation that could not be made left its session
// index in the table for good.
func TestFailedInitiationLeavesNoIndex(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a := n.node(t, "192.0.2.1:41820", ipA, Options{})
		defer a.dev.Close()
		// A low-order public key: no handshake can be made with it.
		var bad wireguard.PublicKey
		a.dev.SetPeers([]PeerConfig{{PublicKey: bad, Endpoint: netip.MustParseAddrPort("192.0.2.77:1"),
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(ipB, 32)}}})
		for range 50 {
			a.dev.SetPSK(bad, wireguard.PresharedKey{1}, true)
		}
		a.tun.in <- udpPacket(ipA, ipB, []byte("x"))
		time.Sleep(time.Minute)
		synctest.Wait()
		a.dev.idxMu.RLock()
		left := len(a.dev.byIndex)
		a.dev.idxMu.RUnlock()
		if left != 0 {
			t.Fatalf("%d session indexes left by initiations that failed", left)
		}
		if n.count(a.conn, "initiation") != 0 {
			t.Fatal("an initiation was sent to a low-order key")
		}
	})
}
