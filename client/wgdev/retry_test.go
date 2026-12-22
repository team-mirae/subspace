// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"bytes"
	crand "crypto/rand"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/crypto/blake2s"
	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
	"github.com/team-mirae/subspace/core/wireguard"
)

// These tests are for what a review of the deadline-driven device found:
// handshakes that a forged cookie reply or a crossing ended for good, a
// timer that spun when a keepalive couldn't be written, timers that an
// endpoint learned from a packet didn't start, and a session ended by a
// step of the clock that nothing replaced.

// delayed makes every datagram on n take d to arrive, and shows each to tap
// (if not nil) as it is sent.
func delayed(n *memNet, d time.Duration, tap func(from, to netip.AddrPort, b []byte)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.via = func(from, to netip.AddrPort, b []byte) (netip.AddrPort, netip.AddrPort, bool) {
		if tap != nil {
			tap(from, to, b)
		}
		n.mu.Lock()
		c := n.conns[to]
		n.mu.Unlock()
		if c != nil {
			go func() {
				time.Sleep(d)
				select {
				case c.in <- memPacket{b, from}:
				default:
				}
			}()
		}
		return from, to, false
	}
}

// deliveredWithin waits, on synctest's clock, until one packet has reached
// each of the TUNs, and returns how long that took (ok false: not within
// limit).
func deliveredWithin(limit time.Duration, tuns ...*memTUN) (took time.Duration, ok bool) {
	start := time.Now()
	got := make([]bool, len(tuns))
	for time.Since(start) <= limit {
		synctest.Wait()
		all := true
		for i, t := range tuns {
			if !got[i] && t.got() != nil {
				got[i] = true
			}
			all = all && got[i]
		}
		if all {
			return time.Since(start), true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return 0, false
}

// seededJitter is a device's random retry time, made repeatable.
func seededJitter(seed uint64) func(time.Duration) time.Duration {
	var mu sync.Mutex
	r := rand.New(rand.NewPCG(seed, seed))
	return func(max time.Duration) time.Duration {
		mu.Lock()
		defer mu.Unlock()
		return time.Duration(r.Int64N(int64(max)))
	}
}

// forgedCookieReply is what anyone can send who saw an initiation go by and
// knows the public key of the node it was for: the reply is sealed with a
// key made from that public key, over the initiation's mac1.
func forgedCookieReply(responder wireguard.PublicKey, init []byte) []byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte("cookie--"))
	h.Write(responder[:])
	x, _ := chacha20poly1305.NewX(h.Sum(nil))
	reply := make([]byte, wireguard.MessageCookieReplySize)
	reply[0] = wireguard.MessageCookieReplyType
	copy(reply[4:8], init[4:8]) // to the initiation's sender index
	crand.Read(reply[8:32])
	x.Seal(reply[32:32], reply[8:32], make([]byte, 16), init[116:132])
	return reply
}

// The device answered a cookie reply with a new initiation, which gives up
// the handshake the first one started. The peer, not under load, had taken
// the first and refused the second as a replay or as too soon, and its
// response to the first found no handshake to complete. So one forged
// cookie reply per initiation, from anywhere, kept a pair from ever
// handshaking: the device delivered nothing in 120 s, where the device
// before the change (and the kernel, and wireguard-go) just stored the
// cookie. It is the same initiation that goes again now.
func TestForgedCookieReplyDoesNotStopTheHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := memPair(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		bpub := b.key.Public()
		forger := netip.MustParseAddrPort("203.0.113.66:6666")
		var forged atomic.Int32
		var mu sync.Mutex
		var inits [][]byte
		delayed(n, 10*time.Millisecond, func(from, _ netip.AddrPort, m []byte) {
			if from != a.conn.addr || kindOf(m) != "initiation" {
				return
			}
			mu.Lock()
			inits = append(inits, m)
			mu.Unlock()
			reply := forgedCookieReply(bpub, m)
			forged.Add(1)
			go func() { // it arrives before the real response does
				time.Sleep(time.Millisecond)
				a.conn.in <- memPacket{reply, forger}
			}()
		})
		pkt := udpPacket(ipA, ipB, []byte("hello"))
		a.tun.in <- pkt
		took, ok := deliveredWithin(10*time.Second, b.tun)
		if !ok {
			t.Fatalf("no packet delivered in 10 s with one forged cookie reply per initiation (%d initiations, %d forged replies)",
				n.count(a.conn, "initiation"), forged.Load())
		}
		if took > time.Second {
			t.Fatalf("the first packet took %v", took)
		}
		// What went again for the reply is the first initiation with a mac2,
		// not a second handshake.
		mu.Lock()
		defer mu.Unlock()
		if len(inits) != 2 {
			t.Fatalf("%d initiations sent, want the first and its copy with a mac2", len(inits))
		}
		if !bytes.Equal(inits[0][:132], inits[1][:132]) {
			t.Fatal("the initiation sent for the cookie reply is a new one")
		}
		if bytes.Equal(inits[1][132:], make([]byte, 16)) || !bytes.Equal(inits[0][132:], make([]byte, 16)) {
			t.Fatal("the first initiation should have no mac2 and its copy should have one")
		}
	})
}

// Two nodes that start a handshake at the same moment each take the
// other's initiation, which replaces their own, so both responses are
// refused. They then tried again exactly RekeyTimeout later, both of them,
// and crossed again every time until they gave up: nothing was delivered in
// 120 s. (The ticker the timers replaced had kept such pairs apart by
// accident.) The retry now has a random part, as the kernel's and
// wireguard-go's has, which grows for paths too slow for a third of a
// second to tell two nodes apart.
func TestCrossedInitiationsComeApart(t *testing.T) {
	for _, c := range []struct {
		name         string
		oneWay, late time.Duration
		limit        time.Duration
	}{
		{"direct", 30 * time.Millisecond, 20 * time.Millisecond, 30 * time.Second},
		{"same moment", 5 * time.Millisecond, 0, 30 * time.Second},
		{"slow relay", 400 * time.Millisecond, 0, 60 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newMemNet()
				a := n.node(t, "192.0.2.1:41820", ipA, Options{jitter: seededJitter(1)})
				b := n.node(t, "192.0.2.2:41820", ipB, Options{jitter: seededJitter(2)})
				defer a.dev.Close()
				defer b.dev.Close()
				psk := wireguard.PresharedKey{7}
				a.dev.SetPeers([]PeerConfig{b.peerOf(psk, true)})
				b.dev.SetPeers([]PeerConfig{a.peerOf(psk, true)})
				delayed(n, c.oneWay, nil)
				a.tun.in <- udpPacket(ipA, ipB, []byte("from a"))
				time.Sleep(c.late)
				b.tun.in <- udpPacket(ipB, ipA, []byte("from b"))
				took, ok := deliveredWithin(c.limit, a.tun, b.tun)
				ia, ib := n.count(a.conn, "initiation"), n.count(b.conn, "initiation")
				if !ok {
					t.Fatalf("two nodes that initiated %v apart on a %v path: nothing delivered in %v (%d and %d initiations)", c.late, c.oneWay, c.limit, ia, ib)
				}
				if ia < 2 && ib < 2 {
					t.Fatalf("the initiations did not cross (%d and %d): the test shows nothing", ia, ib)
				}
				t.Logf("delivered both ways after %v, %d and %d initiations", took, ia, ib)
			})
		})
	}
}

// The retry's random part is below a third of a second at first and at
// most eight times that, and a new handshake starts small again.
func TestRetryJitterGrowsAndIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		var mu sync.Mutex
		var asked []time.Duration
		a := n.node(t, "192.0.2.1:41820", ipA, Options{jitter: func(max time.Duration) time.Duration {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, max)
			return max - 1
		}})
		defer a.dev.Close()
		gone := PeerConfig{PublicKey: wireguard.PublicKey{9}, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ipB, 32)}, Endpoint: netip.MustParseAddrPort("192.0.2.9:1")}
		a.dev.SetPeers([]PeerConfig{gone})
		a.tun.in <- udpPacket(ipA, ipB, []byte("to nobody"))
		time.Sleep(wireguard.RekeyAttemptTime + 10*time.Second)
		synctest.Wait()
		mu.Lock()
		got := append([]time.Duration(nil), asked...)
		asked = nil
		mu.Unlock()
		if len(got) < 10 || len(got) > 18 {
			t.Fatalf("%d initiations before the handshake was given up", len(got))
		}
		for i, max := range got {
			if want := retryJitter << min(i, retryJitterGrowth); max != want {
				t.Fatalf("initiation %d: random part below %v, want %v", i+1, max, want)
			}
		}
		// Each retry came RekeyTimeout and the random part after the last.
		var last time.Time
		i := 0
		for _, e := range n.log {
			if e.kind != "initiation" {
				continue
			}
			if !last.IsZero() {
				if d, want := e.at.Sub(last), wireguard.RekeyTimeout+got[i-1]-1; d != want {
					t.Fatalf("retry %d came %v after the initiation before it, want %v", i, d, want)
				}
			}
			last = e.at
			i++
		}
		// A new handshake starts with the small one again.
		a.tun.in <- udpPacket(ipA, ipB, []byte("again"))
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		if len(asked) != 1 || asked[0] != retryJitter {
			t.Fatalf("a new handshake asked for %v, want %v once", asked, retryJitter)
		}
	})
}

// A keepalive that could not be written (no route, no relay) left its
// deadline in the past: nothing recorded the attempt, so the timer pass ran
// again every 20 ms until the session ended, 1,800 to 2,500 times a minute.
// An attempt counts as one, as it does in the kernel and wireguard-go.
func TestKeepaliveThatCannotBeWritten(t *testing.T) {
	for _, persistent := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			n := newMemNet()
			a := n.node(t, "192.0.2.1:41820", ipA, Options{})
			b := n.node(t, "192.0.2.2:41820", ipB, Options{})
			defer a.dev.Close()
			defer b.dev.Close()
			pa, pb := b.peerOf(wireguard.PresharedKey{1}, true), a.peerOf(wireguard.PresharedKey{1}, false)
			if persistent {
				pa.Keepalive = 25 * time.Second
			}
			a.dev.SetPeers([]PeerConfig{pa})
			b.dev.SetPeers([]PeerConfig{pb})
			a.tun.in <- udpPacket(ipA, ipB, []byte("up"))
			synctest.Wait()
			if b.tun.got() == nil {
				t.Fatal("no session")
			}
			if !persistent { // a owes b a keepalive for this
				b.tun.in <- udpPacket(ipB, ipA, []byte("answer me"))
				synctest.Wait()
			}
			a.conn.down.Store(true) // the network goes away
			before := a.dev.wakeups.Load()
			time.Sleep(time.Minute)
			synctest.Wait()
			if got := a.dev.wakeups.Load() - before; got > 6 {
				t.Fatalf("persistent=%v: %d timer passes in the minute after writes began to fail", persistent, got)
			}
			// And it goes on when the network is back.
			a.conn.down.Store(false)
			pkt := udpPacket(ipA, ipB, []byte("back"))
			a.tun.in <- pkt
			synctest.Wait()
			for {
				got := b.tun.got()
				if got == nil {
					t.Fatalf("persistent=%v: nothing delivered after the network came back", persistent)
				}
				if bytes.Equal(got, pkt) {
					break
				}
			}
		})
	}
}

// A peer with a session but no endpoint has no keepalive or rekey to wait
// for; when a packet from it then gave it one, the timer was not set for
// them, and they waited for whatever woke the device next.
func TestTimersStartWhenAnEndpointIsLearned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a := n.node(t, "192.0.2.1:41820", ipA, Options{})
		b := n.node(t, "192.0.2.2:41820", ipB, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		pa, pb := b.peerOf(wireguard.PresharedKey{1}, true), a.peerOf(wireguard.PresharedKey{1}, false)
		pa.Keepalive = 12 * time.Second
		a.dev.SetPeers([]PeerConfig{pa})
		b.dev.SetPeers([]PeerConfig{pb})
		a.tun.in <- udpPacket(ipA, ipB, []byte("data that b owes a keepalive for"))
		synctest.Wait()
		time.Sleep(time.Second)
		b.dev.SetEndpoint(a.key.Public(), netip.AddrPort{}) // b no longer knows where a is
		time.Sleep(10 * time.Second)                        // the keepalive b owes comes due, and can't go
		synctest.Wait()
		if got := n.count(b.conn, "keepalive"); got != 0 {
			t.Fatalf("%d keepalives sent to a peer with no endpoint", got)
		}
		time.Sleep(2 * time.Second) // a's own keepalive, at 12 s, tells b where a is
		synctest.Wait()
		if got := n.count(b.conn, "keepalive"); got != 1 {
			t.Fatalf("%d keepalives from b a second after it learned a's endpoint, want the one it owed", got)
		}
	})
}

// A handshake reads the pre-shared key and makes its session without the
// peer's lock. One that was at that when the PSK ended and the sessions
// were dropped (findings #46) put, a moment after the drop, a session in
// place that was agreed under the PSK that had ended. The handler now sees
// that sessions were dropped since it began, and keeps nothing.
func TestHandshakeAcrossADropInstallsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := memPair(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		// b's responses don't reach a's reader: the test takes them through
		// the reader's two steps itself, with what it likes in between.
		var mu sync.Mutex
		var resp []byte
		n.mu.Lock()
		n.via = func(from, to netip.AddrPort, m []byte) (netip.AddrPort, netip.AddrPort, bool) {
			if kindOf(m) != "response" {
				return from, to, true
			}
			mu.Lock()
			resp = m
			mu.Unlock()
			return from, to, false
		}
		n.mu.Unlock()
		response := func() (*peer, *wireguard.Keypair, uint64) {
			t.Helper()
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if resp == nil {
				t.Fatal("no response to take")
			}
			idx, _ := wireguard.ReceiverIndex(resp)
			p := a.dev.peerByIndex(idx)
			if p == nil {
				t.Fatal("the response is for no handshake of a's")
			}
			drops := p.dropCount()
			kp, err := p.hs.ConsumeResponse(resp)
			if err != nil {
				t.Fatal(err)
			}
			resp = nil
			return p, kp, drops
		}
		psk := wireguard.PresharedKey{7} // memPair's
		a.tun.in <- udpPacket(ipA, ipB, []byte("waits for the session"))
		p, kp, drops := response() // the session is made, under the PSK a holds
		// ... which ends before the reader gets the peer's lock.
		a.dev.SetPSK(b.key.Public(), wireguard.PresharedKey{99}, false)
		a.dev.DropSessions(b.key.Public())
		a.dev.sessionMade(p, kp, drops, b.conn.addr, &work{})
		if a.session(b) != nil {
			t.Fatal("a session agreed under a PSK that ended was put in place after the sessions were dropped")
		}
		if _, err := kp.Seal(nil, nil); err != wireguard.ErrWiped {
			t.Fatal("the session that was not kept still holds its keys")
		}
		// The handshake goes on being tried, and a session made with nothing
		// dropped meanwhile is kept.
		a.dev.SetPSK(b.key.Public(), psk, false)
		time.Sleep(wireguard.RekeyTimeout + time.Second)
		p, kp, drops = response()
		a.dev.sessionMade(p, kp, drops, b.conn.addr, &work{})
		if a.session(b) != kp {
			t.Fatal("a session made with nothing dropped meanwhile was not kept")
		}
	})
}

// A WireGuard responder takes no two initiations from a peer less than
// 20 ms apart. With a packet waiting the device has just tried a handshake
// (under a PSK the peer doesn't share: none was agreed yet, or it ended),
// and on a fast path the PQ exchange that brings the PSK takes less than
// that: the handshake SetPSK then started was thrown away by the peer, and
// the packet waited RekeyTimeout for the retry. On a wake the device and
// the PQ manager each start at once, so that was the rule there.
func TestHandshakeForANewPSKKeepsItsDistance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a := n.node(t, "192.0.2.1:41820", ipA, Options{})
		b := n.node(t, "192.0.2.2:41820", ipB, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		a.dev.SetPeers([]PeerConfig{b.peerOf(wireguard.PresharedKey{1}, true)}) // placeholders: no PSK was
		b.dev.SetPeers([]PeerConfig{a.peerOf(wireguard.PresharedKey{2}, true)}) // agreed yet
		pkt := udpPacket(ipA, ipB, []byte("waits for the PSK"))
		a.tun.in <- pkt
		synctest.Wait()
		if b.tun.got() != nil {
			t.Fatal("delivered without a common PSK")
		}
		time.Sleep(3 * time.Millisecond) // the PQ exchange, on a fast path
		psk := wireguard.PresharedKey{3}
		b.dev.SetPSK(a.key.Public(), psk, false)
		a.dev.SetPSK(b.key.Public(), psk, true)
		took, ok := deliveredWithin(wireguard.RekeyTimeout+time.Second, b.tun)
		if !ok || took > 2*forcedGap {
			t.Fatalf("the packet that waited for the PSK was delivered %v after it came (ok=%v), want within %v", took, ok, 2*forcedGap)
		}
		if got := n.count(a.conn, "initiation"); got != 2 {
			t.Fatalf("%d initiations, want the one before the PSK and the one for it", got)
		}
	})
	// When the handshake in flight ends in a session under the new PSK (the
	// response was made and read after both ends had it), no second one is
	// started for it.
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := memPair(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		delayed(n, 10*time.Millisecond, nil)
		pkt := udpPacket(ipA, ipB, []byte("starts a handshake"))
		a.tun.in <- pkt
		time.Sleep(3 * time.Millisecond) // the initiation is on its way
		psk := wireguard.PresharedKey{3}
		b.dev.SetPSK(a.key.Public(), psk, false)
		a.dev.SetPSK(b.key.Public(), psk, true)
		if took, ok := deliveredWithin(time.Second, b.tun); !ok || took > 100*time.Millisecond {
			t.Fatalf("delivered after %v (ok=%v)", took, ok)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := n.count(a.conn, "initiation"); got != 1 {
			t.Fatalf("%d initiations, want one: its session is under the new PSK already", got)
		}
	})
}

// sleepClock is a device clock whose wall time can be moved ahead of its
// monotonic time, as a sleep or a step of the system clock does.
type sleepClock struct{ ahead atomic.Int64 }

func (c *sleepClock) now() time.Time { return afterSleep(time.Now(), time.Duration(c.ahead.Load())) }

// sleep has the system sleep d: the wall clock moves on, and so does the
// boot clock by which ages tell a sleep from a step of the wall clock.
func (c *sleepClock) sleep(d time.Duration) {
	c.ahead.Add(int64(d))
	wireguard.SimulateSleep(d)
}

func (c *sleepClock) ok() bool {
	now := time.Now()
	s := afterSleep(now, time.Hour)
	return s.Sub(now) == 0 && s.Round(0).Sub(now.Round(0)) == time.Hour
}

// Session ages count the wall clock (findings P1), so a step of the wall
// clock ends a session the peer still thinks alive. The device dropped
// what the peer then sent, and the session's keys at its next timer pass,
// and started no handshake: the peer sent into nothing until one of its own
// timers ran out. A session that only the wall clock ended is replaced at
// once, by the packet that shows the peer using it or by the timer pass
// that ends it: the one early rekey a step of the clock was to cost.
//
// (In real time: the clock of a synctest bubble has no monotonic reading
// for the wall clock to run ahead of.)
func TestSessionEndedByAClockStepIsReplaced(t *testing.T) {
	if !new(sleepClock).ok() {
		t.Skip("time.Time is not laid out as afterSleep assumes: no way to simulate a step of the clock")
	}
	wait := func(t *testing.T, what string, cond func() bool) {
		t.Helper()
		for start := time.Now(); !cond(); time.Sleep(2 * time.Millisecond) {
			if time.Since(start) > 3*time.Second {
				t.Fatal(what)
			}
		}
	}
	// pair is two devices with a session that first started; a's clock is c.
	pair := func(t *testing.T, c *sleepClock, first string) (n *memNet, a, b *node) {
		t.Helper()
		n = newMemNet()
		a = n.nodeWithClock(t, "192.0.2.1:41820", ipA, Options{}, c.now)
		b = n.node(t, "192.0.2.2:41820", ipB, Options{})
		psk := wireguard.PresharedKey{3}
		a.dev.SetPeers([]PeerConfig{b.peerOf(psk, true)})
		b.dev.SetPeers([]PeerConfig{a.peerOf(psk, true)})
		if first == "a" {
			a.tun.in <- udpPacket(ipA, ipB, []byte("up"))
			wait(t, "no session", func() bool { return b.tun.got() != nil })
		} else {
			b.tun.in <- udpPacket(ipB, ipA, []byte("up"))
			wait(t, "no session", func() bool { return a.tun.got() != nil })
		}
		wait(t, "no session", func() bool { return a.session(b) != nil && b.session(a) != nil })
		// A responder refuses handshakes less than 20 ms apart.
		time.Sleep(50 * time.Millisecond)
		return n, a, b
	}
	replaced := func(t *testing.T, n *memNet, a, b *node, old *wireguard.Keypair) {
		t.Helper()
		wait(t, "the session the clock ended was not replaced", func() bool {
			s := a.session(b)
			return s != nil && s != old
		})
		if got := n.count(a.conn, "initiation"); got != 1 {
			t.Fatalf("%d initiations from the node whose clock stepped, want 1", got)
		}
		if _, err := old.Seal(nil, nil); err != wireguard.ErrWiped {
			t.Fatal("the session the clock ended still holds its keys")
		}
		// The peer sends on the new one once it is confirmed.
		pkt := udpPacket(ipB, ipA, []byte("and this arrives"))
		wait(t, "nothing arrives on the session that replaced it", func() bool {
			b.tun.in <- pkt
			time.Sleep(5 * time.Millisecond)
			return bytes.Equal(a.tun.got(), pkt)
		})
	}

	t.Run("by a packet", func(t *testing.T) {
		var c sleepClock
		n, a, b := pair(t, &c, "a")
		defer a.dev.Close()
		defer b.dev.Close()
		old := a.session(b)
		c.sleep(time.Hour) // a slept an hour; b knows nothing of it
		n.reset()
		b.tun.in <- udpPacket(ipB, ipA, []byte("into the session a no longer accepts"))
		replaced(t, n, a, b, old)
	})

	t.Run("by the timer", func(t *testing.T) {
		var c sleepClock
		n, a, b := pair(t, &c, "b") // a did not start the session: no rekey of its own is due
		defer a.dev.Close()
		defer b.dev.Close()
		old := a.session(b)
		c.sleep(time.Hour)
		n.reset()
		a.dev.arm(a.dev.now()) // the timer pass, which would come with the next thing due
		replaced(t, n, a, b, old)
	})

	t.Run("by the caller that saw the wake", func(t *testing.T) {
		var c sleepClock
		n, a, b := pair(t, &c, "b")
		defer a.dev.Close()
		defer b.dev.Close()
		old := a.session(b)
		c.sleep(5 * time.Minute)
		n.reset()
		if got := a.dev.DropStaleSessions(); got != 1 {
			t.Fatalf("DropStaleSessions ended %d sessions, want 1", got)
		}
		replaced(t, n, a, b, old)
	})

	// A session that ends of old age is not replaced by a node with nothing
	// to send, and a wall clock that merely runs a little fast (it is being
	// slewed) is no jump.
	t.Run("not for old age", func(t *testing.T) {
		var c sleepClock
		n, a, b := pair(t, &c, "b")
		defer a.dev.Close()
		defer b.dev.Close()
		n.reset()
		p := a.dev.peer(b.key.Public())
		later := afterSleep(time.Now().Add(wireguard.RejectAfterTime-time.Second), 2*time.Second)
		wireguard.SimulateSleep(2 * time.Second)
		p.mu.Lock()
		ended, jumped := p.expire(later)
		p.mu.Unlock()
		if ended != 1 || jumped {
			t.Fatalf("a session of 179 s by one clock and 181 s by the other: %d ended, jumped=%v; want 1 ended and no jump", ended, jumped)
		}
		p = b.dev.peer(a.key.Public())
		p.mu.Lock()
		ended, jumped = p.expire(time.Now().Add(wireguard.RejectAfterTime))
		p.mu.Unlock()
		if ended != 1 || jumped {
			t.Fatalf("a session of 180 s by both clocks: %d ended, jumped=%v; want 1 ended and no jump", ended, jumped)
		}
	})
}

// A response completes the initiation it answers. If a new one was made for
// the peer (the handshake for a new PSK) just after the response was
// accepted and before its session was in place, that initiation is the one
// in flight: the session, whose index went with the initiation it came of,
// is not kept, and the response to the new one is waited for.
func TestSessionOfAReplacedInitiationIsNotKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := memPair(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		var mu sync.Mutex
		var held []byte // b's first response
		hold := true
		n.mu.Lock()
		n.via = func(from, to netip.AddrPort, m []byte) (netip.AddrPort, netip.AddrPort, bool) {
			mu.Lock()
			defer mu.Unlock()
			if hold && kindOf(m) == "response" {
				held, hold = m, false
				return from, to, false
			}
			return from, to, true
		}
		n.mu.Unlock()
		pkt := udpPacket(ipA, ipB, []byte("waits for the session"))
		a.tun.in <- pkt
		synctest.Wait()
		mu.Lock()
		resp := held
		mu.Unlock()
		p := a.dev.peer(b.key.Public())
		drops := p.dropCount()
		kp, err := p.hs.ConsumeResponse(resp)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		p.initiate(initForced)
		a.dev.sessionMade(p, kp, drops, b.conn.addr, &work{})
		synctest.Wait()

		s := a.session(b)
		if s == nil || s == kp {
			t.Fatalf("the session in place is not the one of the initiation in flight (none at all: %v)", s == nil)
		}
		if a.dev.peerByIndex(s.LocalIndex) != p {
			t.Error("what the peer sends on the session finds no peer")
		}
		if _, err := kp.Seal(nil, nil); err != wireguard.ErrWiped {
			t.Error("the session that was not kept still holds its keys")
		}
		if got := b.tun.got(); !bytes.Equal(got, pkt) {
			t.Errorf("the packet that waited: %x", got)
		}
		back := udpPacket(ipB, ipA, []byte("and back"))
		b.tun.in <- back
		synctest.Wait()
		if got := a.tun.got(); !bytes.Equal(got, back) {
			t.Errorf("the answer: %x", got)
		}
		a.dev.idxMu.RLock()
		left := len(a.dev.byIndex)
		a.dev.idxMu.RUnlock()
		if left != 1 {
			t.Errorf("%d session indexes for one session", left)
		}
	})
}

// An initiation nothing answered holds an ephemeral key and the state of
// its handshake. They go when it is given up, when the peer is removed and
// when the device is closed, and a response that comes after that is
// refused.
func TestUnansweredInitiationIsForgotten(t *testing.T) {
	for _, tc := range []struct {
		what string
		end  func(a *node)
		late bool // the response still finds the device
	}{
		{"given up", func(*node) { time.Sleep(wireguard.RekeyAttemptTime + 2*wireguard.RekeyTimeout) }, true},
		{"peer removed", func(a *node) { a.dev.SetPeers(nil) }, true},
		{"device closed", func(a *node) { a.dev.Close() }, false},
	} {
		t.Run(tc.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newMemNet()
				a, b := memPair(t, n, Options{}, Options{})
				defer a.dev.Close()
				defer b.dev.Close()
				var mu sync.Mutex
				var resp []byte // b's latest response, which doesn't arrive
				n.mu.Lock()
				n.via = func(from, to netip.AddrPort, m []byte) (netip.AddrPort, netip.AddrPort, bool) {
					if kindOf(m) != "response" {
						return from, to, true
					}
					mu.Lock()
					resp = m
					mu.Unlock()
					return from, to, false
				}
				n.mu.Unlock()
				p := a.dev.peer(b.key.Public())
				a.tun.in <- udpPacket(ipA, ipB, []byte("unanswered"))
				synctest.Wait()
				tc.end(a)
				synctest.Wait()
				mu.Lock()
				last := resp
				mu.Unlock()
				if last == nil {
					t.Fatal("b answered nothing")
				}
				if tc.late {
					a.conn.in <- memPacket{last, b.conn.addr}
					synctest.Wait()
				}
				if kp, err := p.hs.ConsumeResponse(last); err != wireguard.ErrUnexpectedState {
					t.Errorf("the state of the handshake is still there (session made: %v, %v)", kp != nil, err)
				}
				p.mu.Lock()
				made, pending, init := p.current != nil, p.pendingIndex, p.pendingInit
				p.mu.Unlock()
				if made || pending != 0 || init != nil {
					t.Errorf("session made: %v, index %d and message %v kept", made, pending, init != nil)
				}
				a.dev.idxMu.RLock()
				left := len(a.dev.byIndex)
				a.dev.idxMu.RUnlock()
				if left != 0 {
					t.Errorf("%d session indexes left", left)
				}
			})
		})
	}
}
