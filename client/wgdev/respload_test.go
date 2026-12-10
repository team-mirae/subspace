// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	crand "crypto/rand"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/crypto/blake2s"
	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Offsets in a handshake response: mac1 and mac2 are its last 32 bytes.
const (
	testRespMAC1 = wireguard.MessageResponseSize - 32
	testRespMAC2 = wireguard.MessageResponseSize - 16
)

func keyedMAC(key []byte, parts ...[]byte) []byte {
	h, err := blake2s.New128(key)
	if err != nil {
		panic(err)
	}
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func labelKey(label string, pub wireguard.PublicKey) []byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte(label))
	h.Write(pub[:])
	return h.Sum(nil)
}

// otherResponse is a handshake response to init that init's peer did not
// make: for the initiation's sender index and with a valid mac1 for to
// (which takes to's public key and nothing else), random otherwise.
func otherResponse(to wireguard.PublicKey, init []byte) []byte {
	m := make([]byte, wireguard.MessageResponseSize)
	m[0] = wireguard.MessageResponseType
	crand.Read(m[4:8])
	copy(m[8:12], init[4:8])
	crand.Read(m[12:testRespMAC1])
	copy(m[testRespMAC1:], keyedMAC(labelKey("mac1----", to), m[:testRespMAC1]))
	return m
}

// cookieOf opens the cookie reply from sent for m.
func cookieOf(t *testing.T, from wireguard.PublicKey, m, reply []byte) []byte {
	t.Helper()
	x, _ := chacha20poly1305.NewX(labelKey("cookie--", from))
	cookie, err := x.Open(nil, reply[8:32], reply[32:], m[testRespMAC1:testRespMAC2])
	if err != nil {
		t.Fatalf("the cookie reply does not open for the message it answers: %v", err)
	}
	return cookie
}

// inFlight is a pair on n whose a sent an initiation b never hears, so
// that it stays in flight. It returns that initiation; open lets later
// datagrams through to b.
func inFlight(t *testing.T, n *memNet) (a, b *node, init []byte, open func()) {
	t.Helper()
	a, b = memPair(t, n, Options{}, Options{})
	var mu sync.Mutex
	var inits [][]byte
	closed := true
	n.mu.Lock()
	n.via = func(from, to netip.AddrPort, m []byte) (netip.AddrPort, netip.AddrPort, bool) {
		mu.Lock()
		defer mu.Unlock()
		if from == a.conn.addr && kindOf(m) == "initiation" {
			inits = append(inits, m)
		}
		return from, to, !(closed && to == b.conn.addr)
	}
	n.mu.Unlock()
	a.tun.in <- udpPacket(ipA, ipB, []byte("hello"))
	synctest.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(inits) != 1 {
		t.Fatalf("%d initiations sent, want one", len(inits))
	}
	return a, b, inits[0], func() { mu.Lock(); closed = false; mu.Unlock() }
}

// arrive has msgs arrive at nd from from, a batch at a time so that none is
// lost to a full queue.
func arrive(nd *node, from netip.AddrPort, msgs ...[]byte) {
	for i, m := range msgs {
		nd.conn.in <- memPacket{m, from}
		if i%128 == 127 {
			synctest.Wait()
		}
	}
	synctest.Wait()
}

func drain(c *memConn) (got [][]byte) {
	for {
		select {
		case p := <-c.in:
			got = append(got, p.b)
		default:
			return got
		}
	}
}

// A response is worked on (two DH operations) before it can be told from
// one its peer did not make. Once more than loadThreshold have failed
// within loadWindow, a response needs a valid mac2 for its source, one
// without is answered with a cookie reply, and those with one have the
// share of the work their source has, as initiations do under load.
func TestFailedResponsesBringOnTheCookieCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b, init, _ := inFlight(t, n)
		defer a.dev.Close()
		defer b.dev.Close()
		apub := a.key.Public()
		other := n.listen("203.0.113.66:6666")
		if a.dev.respUnderLoad(time.Now(), false) {
			t.Fatal("under load before any response failed")
		}

		// A response for an index that is not the initiation's in flight,
		// or without a valid mac1, is not worked on and is no sign of load.
		wrong := otherResponse(apub, init)
		wrong[8] ^= 1
		copy(wrong[testRespMAC1:], keyedMAC(labelKey("mac1----", apub), wrong[:testRespMAC1]))
		nomac := otherResponse(apub, init)
		nomac[testRespMAC1] ^= 1
		for i := 0; i < 4*loadThreshold; i++ {
			arrive(a, other.addr, wrong, nomac)
		}
		if got := a.dev.respWorked.Load(); got != 0 || a.dev.respUnderLoad(time.Now(), false) {
			t.Fatalf("%d responses worked on that name no initiation in flight or have no valid mac1 (under load: %v)", got, a.dev.respUnderLoad(time.Now(), false))
		}

		const flood = 1000
		var msgs [][]byte
		for i := 0; i < flood; i++ {
			msgs = append(msgs, otherResponse(apub, init))
		}
		arrive(a, other.addr, msgs...)
		worked := a.dev.respWorked.Load()
		if worked != loadThreshold+1 {
			t.Fatalf("%d of %d failing responses were worked on, want %d and then the cookie check", worked, flood, loadThreshold+1)
		}
		replies := drain(other)
		if len(replies) != flood-(loadThreshold+1) {
			t.Fatalf("%d cookie replies for %d responses without a mac2 under load", len(replies), flood-(loadThreshold+1))
		}
		for _, r := range replies {
			if kindOf(r) != "cookie" {
				t.Fatalf("a response without a mac2 drew a %s", kindOf(r))
			}
		}

		// With the cookie its own address was sent, a source has its share
		// of the work and no more.
		cookie := cookieOf(t, apub, msgs[flood-1], replies[len(replies)-1])
		msgs = msgs[:0]
		for i := 0; i < flood; i++ {
			m := otherResponse(apub, init)
			copy(m[testRespMAC2:], keyedMAC(cookie, m[:testRespMAC2]))
			msgs = append(msgs, m)
		}
		arrive(a, other.addr, msgs...)
		with := a.dev.respWorked.Load() - worked
		if with == 0 || with > initSourceBurst {
			t.Fatalf("%d of %d failing responses with a valid mac2 from one source were worked on, want 1 to %d", with, flood, initSourceBurst)
		}
		if got := drain(other); len(got) != 0 {
			t.Fatalf("%d datagrams sent for responses with a valid mac2", len(got))
		}
		// None of it ended the handshake: the initiation is still the one
		// in flight.
		p := a.dev.peer(b.key.Public())
		p.mu.Lock()
		pending := p.pendingInit
		p.mu.Unlock()
		if len(pending) < 8 || string(pending[4:8]) != string(init[4:8]) {
			t.Fatal("the initiation is no longer in flight")
		}
	})
}

// While responses fail, the peer's own response is asked for a mac2 like
// any other: the peer takes the cookie reply, and its response to the next
// initiation carries the mac2 and completes the handshake. The responder
// here does what every WireGuard implementation does with a cookie reply to
// a response.
func TestHandshakeCompletesWhileResponsesFail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := memPair(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		apub := a.key.Public()
		other := netip.MustParseAddrPort("203.0.113.66:6666")
		const each = 4 * loadThreshold
		var mu sync.Mutex
		inits, withMAC2 := 0, 0
		n.mu.Lock()
		n.via = func(from, to netip.AddrPort, m []byte) (netip.AddrPort, netip.AddrPort, bool) {
			switch {
			case from == a.conn.addr && kindOf(m) == "initiation":
				mu.Lock()
				inits++
				mu.Unlock()
				// These reach a before the peer's response can.
				for i := 0; i < each; i++ {
					a.conn.in <- memPacket{otherResponse(apub, m), other}
				}
			case from == b.conn.addr && kindOf(m) == "response" && string(m[testRespMAC2:]) != string(make([]byte, 16)):
				mu.Lock()
				withMAC2++
				mu.Unlock()
			}
			return from, to, true
		}
		n.mu.Unlock()
		a.tun.in <- udpPacket(ipA, ipB, []byte("hello"))
		took, ok := deliveredWithin(3*wireguard.RekeyTimeout, b.tun)
		mu.Lock()
		defer mu.Unlock()
		if !ok {
			t.Fatalf("nothing delivered in %v (%d initiations, %d cookie replies, %d responses with a mac2)",
				3*wireguard.RekeyTimeout, inits, n.count(a.conn, "cookie"), withMAC2)
		}
		t.Logf("delivered after %v: %d initiations, %d cookie replies sent, %d responses worked on", took, inits, n.count(a.conn, "cookie"), a.dev.respWorked.Load())
		// Each initiation's window lets loadThreshold+1 failures through,
		// and then the peer's response once it has a mac2.
		if got, limit := a.dev.respWorked.Load(), uint64(inits*(loadThreshold+1)+1); got > limit {
			t.Fatalf("%d responses worked on for %d initiations with %d failing responses each, want at most %d", got, inits, each, limit)
		}
		if withMAC2 == 0 || n.count(b.conn, "response") < 2 {
			t.Fatalf("the peer sent %d responses, %d with a mac2: its response should have been asked for one", n.count(b.conn, "response"), withMAC2)
		}
	})
}
