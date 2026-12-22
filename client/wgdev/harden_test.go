// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"bytes"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/team-mirae/subspace/core/wireguard"
)

// Findings #99: the device counted every datagram whose first byte is 1 as
// an initiation, before looking at mac1. A thousand one-byte datagrams a
// second, from anyone, put it in cookie mode, and every real handshake
// then took a cookie reply and a retry five seconds later.
func TestJunkDoesNotCauseCookieMode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := memPair(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		junk := n.listen("203.0.113.5:999")
		shaped := make([]byte, wireguard.MessageInitiationSize)
		shaped[0] = wireguard.MessageInitiationType
		for range 1000 {
			junk.WriteToUDPAddrPort([]byte{1}, b.conn.addr)
			junk.WriteToUDPAddrPort(shaped, b.conn.addr)
		}
		synctest.Wait()
		start := time.Now()
		pkt := udpPacket(ipA, ipB, []byte("through the junk"))
		a.tun.in <- pkt
		synctest.Wait()
		if !bytes.Equal(b.tun.got(), pkt) {
			t.Fatal("the packet was not delivered after a burst of junk")
		}
		if d := time.Since(start); d != 0 {
			t.Fatalf("the first packet took %v", d)
		}
		if got := n.count(b.conn, "cookie"); got != 0 {
			t.Fatalf("%d cookie replies drawn by datagrams with no valid mac1", got)
		}
	})
}

// Someone who knows the node's public key can still put it under load:
// that is what cookies are for. The peer whose initiation then draws a
// cookie reply sends it again at once with the cookie, instead of at the
// next retry.
func TestCookieReplyIsRetriedAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b := memPair(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		outsider, _ := wireguard.GeneratePrivateKey(nil)
		local, _ := wireguard.NewLocal(outsider)
		hp := local.NewPeer(b.key.Public())
		flood := n.listen("203.0.113.5:999")
		for i := range loadThreshold + 20 {
			msg, err := hp.CreateInitiation(uint32(i + 1))
			if err != nil {
				t.Fatal(err)
			}
			flood.WriteToUDPAddrPort(msg, b.conn.addr)
		}
		synctest.Wait()
		if n.count(b.conn, "cookie") == 0 {
			t.Fatal("no cookie replies under a flood of initiations with a valid mac1")
		}
		n.reset()
		start := time.Now()
		pkt := udpPacket(ipA, ipB, []byte("under load"))
		a.tun.in <- pkt
		synctest.Wait()
		if !bytes.Equal(b.tun.got(), pkt) {
			t.Fatalf("under load the first packet was not delivered at once (after %v): the cookie reply waited for the retry timer", time.Since(start))
		}
		if d := time.Since(start); d >= time.Second {
			t.Fatalf("under load the first packet took %v", d)
		}
		if got := n.count(a.conn, "initiation"); got != 2 {
			t.Fatalf("%d initiations, want the first and one with the cookie", got)
		}
		// Not more than once per initiation: a cookie reply for the retry
		// (the load goes on) waits for the timer.
		p := a.dev.peer(b.key.Public())
		p.mu.Lock()
		retried := p.cookieRetried
		p.mu.Unlock()
		if retried {
			t.Fatal("the session is up, yet the peer is still marked as having retried for a cookie")
		}
	})
}

// relayRig is a device b with two peers, p and q, each also reachable
// through a relay under a virtual address.
type relayRig struct {
	n       *memNet
	b, p, q *node
	vp, vq  netip.AddrPort
	mu      sync.Mutex
	// as[x] is the address datagrams from node x arrive under at b (zero:
	// x's own).
	as map[*node]netip.AddrPort
}

func newRelayRig(t *testing.T) *relayRig {
	r := &relayRig{n: newMemNet(), as: map[*node]netip.AddrPort{},
		vp: netip.MustParseAddrPort("[fd73:7562:7370::1]:1"), vq: netip.MustParseAddrPort("[fd73:7562:7370::2]:1")}
	virtual := netip.MustParsePrefix("fd73:7562:7370::/48")
	r.p = r.n.node(t, "192.0.2.10:41820", netip.MustParseAddr("10.96.0.10"), Options{})
	r.q = r.n.node(t, "192.0.2.11:41820", netip.MustParseAddr("10.96.0.11"), Options{})
	r.b = r.n.node(t, "192.0.2.2:41820", ipB, Options{
		IsRelay: func(a netip.AddrPort) bool { return virtual.Contains(a.Addr()) },
		PeerOfRelayed: func(a netip.AddrPort) (wireguard.PublicKey, bool) {
			switch a {
			case r.vp:
				return r.p.key.Public(), true
			case r.vq:
				return r.q.key.Public(), true
			}
			return wireguard.PublicKey{}, false
		}})
	psk := wireguard.PresharedKey{5}
	r.b.dev.SetPeers([]PeerConfig{r.p.peerOf(psk, false), r.q.peerOf(psk, false)})
	r.p.dev.SetPeers([]PeerConfig{r.b.peerOf(psk, true)})
	r.q.dev.SetPeers([]PeerConfig{r.b.peerOf(psk, true)})
	r.n.via = func(from, to netip.AddrPort, _ []byte) (netip.AddrPort, netip.AddrPort, bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, x := range []*node{r.p, r.q} {
			if from == x.conn.addr && r.as[x].IsValid() {
				from = r.as[x]
			}
		}
		switch to { // what b sends to a virtual address, the relay carries
		case r.vp:
			to = r.p.conn.addr
		case r.vq:
			to = r.q.conn.addr
		}
		return from, to, true
	}
	return r
}

func (r *relayRig) arriveAs(x *node, a netip.AddrPort) {
	r.mu.Lock()
	r.as[x] = a
	r.mu.Unlock()
}

func (r *relayRig) endpoint(x *node) netip.AddrPort {
	for _, s := range r.b.dev.Stats() {
		if s.PublicKey == x.key.Public() {
			return s.Endpoint
		}
	}
	return netip.AddrPort{}
}

func (r *relayRig) close() {
	r.b.dev.Close()
	r.p.dev.Close()
	r.q.dev.Close()
}

// Findings #57: a relay names the sender of what it delivers, and the
// device found the session by its index and took the source address as
// given. A relay carrying q's packets could deliver them as p's: they
// decrypt as q's, and q's endpoint moved to p's relay address, so this
// node then sent q's traffic to p. A packet from a relay address is now
// accepted, and moves the endpoint, only for the peer the address stands
// for.
func TestRelayCannotMoveAPeersEndpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelayRig(t)
		defer r.close()
		send := func(from *node, text string) []byte {
			pkt := udpPacket(from.ip, ipB, []byte(text))
			from.tun.in <- pkt
			synctest.Wait()
			return pkt
		}
		// Both peers come up directly.
		for _, x := range []*node{r.p, r.q} {
			if pkt := send(x, "direct"); !bytes.Equal(r.b.tun.got(), pkt) {
				t.Fatal("no session over the direct path")
			}
		}
		// q moves to the relay: its packets arrive under its own relay
		// address, and its endpoint follows.
		r.arriveAs(r.q, r.vq)
		if pkt := send(r.q, "through the relay"); !bytes.Equal(r.b.tun.got(), pkt) {
			t.Fatal("a packet from the peer's own relay address was dropped")
		}
		if got := r.endpoint(r.q); got != r.vq {
			t.Fatalf("the endpoint is %v after a packet from the peer's relay address", got)
		}
		back := udpPacket(ipB, r.q.ip, []byte("reply"))
		r.b.tun.in <- back
		synctest.Wait()
		if !bytes.Equal(r.q.tun.got(), back) {
			t.Fatal("the reply through the relay did not arrive")
		}

		// The relay delivers q's packets as p's.
		r.arriveAs(r.q, r.vp)
		send(r.q, "relabelled")
		if got := r.b.tun.got(); got != nil {
			t.Fatal("a packet delivered under another peer's relay address was accepted")
		}
		if got := r.endpoint(r.q); got != r.vq {
			t.Fatalf("a relay moved q's endpoint to %v", got)
		}
		if got := r.endpoint(r.p); got != r.p.conn.addr {
			t.Fatalf("p's endpoint changed to %v", got)
		}
		// So with q's handshake: an initiation under p's relay address is
		// not answered, and moves nothing.
		r.n.reset()
		r.q.dev.SetPSK(r.b.key.Public(), wireguard.PresharedKey{5}, true)
		synctest.Wait()
		if got := r.n.count(r.b.conn, "response"); got != 0 {
			t.Fatalf("%d responses to an initiation delivered under another peer's relay address", got)
		}
		if r.endpoint(r.q) != r.vq || r.endpoint(r.p) != r.p.conn.addr {
			t.Fatal("an initiation under another peer's relay address moved an endpoint")
		}
		// An address that stands for nobody: nothing either.
		r.arriveAs(r.q, netip.MustParseAddrPort("[fd73:7562:7370::99]:1"))
		send(r.q, "from nobody's relay address")
		if r.b.tun.got() != nil {
			t.Fatal("a packet from a relay address that stands for no peer was accepted")
		}
		// Honest again: q's retry completes and traffic flows.
		r.arriveAs(r.q, r.vq)
		time.Sleep(wireguard.RekeyTimeout + time.Second)
		for r.b.tun.got() != nil {
		}
		if pkt := send(r.q, "honest again"); !bytes.Equal(r.b.tun.got(), pkt) {
			t.Fatal("no traffic after the relay delivered q's packets as q's again")
		}
	})
}

// Findings #101: every valid initiation got a response, and through a
// relay each is charged to this node's share of the relay's daily cap. A
// peer could draw 50 a second. Through a relay a peer gets a burst of
// three and then one a second; directly, as before.
func TestHandshakeAnswersThroughARelayAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelayRig(t)
		defer r.close()
		// q's key, in hands that send an initiation every 100 ms.
		local, _ := wireguard.NewLocal(r.q.key)
		hp := local.NewPeer(r.b.key.Public())
		hp.SetPresharedKey(wireguard.PresharedKey{5})
		flood := func(from netip.AddrPort, seconds int) int {
			r.n.reset()
			for i := range seconds * 10 {
				msg, err := hp.CreateInitiation(uint32(1000 + i))
				if err != nil {
					t.Fatal(err)
				}
				r.n.deliver(from, r.b.conn.addr, msg)
				time.Sleep(100 * time.Millisecond)
			}
			synctest.Wait()
			return r.n.count(r.b.conn, "response")
		}
		const seconds = 20
		if got, most := flood(r.vq, seconds), relayAnswerBurst+seconds+1; got > most {
			t.Fatalf("%d responses through the relay in %d s, want %d at most", got, seconds, most)
		} else if got < seconds-1 {
			t.Fatalf("only %d responses through the relay in %d s: an honest peer's retries would starve", got, seconds)
		}
		if got := flood(r.q.conn.addr, seconds); got < seconds*10-2 {
			t.Fatalf("%d of %d initiations answered over the direct path, which has no such limit", got, seconds*10)
		}
		// Another peer's allowance is its own.
		localP, _ := wireguard.NewLocal(r.p.key)
		hpP := localP.NewPeer(r.b.key.Public())
		hpP.SetPresharedKey(wireguard.PresharedKey{5})
		r.n.reset()
		msg, _ := hpP.CreateInitiation(7)
		r.n.deliver(r.vp, r.b.conn.addr, msg)
		synctest.Wait()
		if r.n.count(r.b.conn, "response") != 1 {
			t.Fatal("one peer's initiations used up another peer's answers")
		}
	})
}

// The hook the PQ manager's backoff hangs on: a valid initiation, once
// each, and nothing for junk or for replays.
func TestOnInitiation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		var mu sync.Mutex
		var seen []wireguard.PublicKey
		a, b := memPair(t, n, Options{}, Options{OnInitiation: func(k wireguard.PublicKey) {
			mu.Lock()
			seen = append(seen, k)
			mu.Unlock()
		}})
		defer a.dev.Close()
		defer b.dev.Close()
		var first []byte
		n.via = func(from, to netip.AddrPort, m []byte) (netip.AddrPort, netip.AddrPort, bool) {
			if kindOf(m) == "initiation" && first == nil {
				first = bytes.Clone(m)
			}
			return from, to, true
		}
		a.tun.in <- udpPacket(ipA, ipB, []byte("x"))
		synctest.Wait()
		mu.Lock()
		if len(seen) != 1 || seen[0] != a.key.Public() {
			t.Fatalf("OnInitiation called %d times for a peer's first handshake", len(seen))
		}
		mu.Unlock()
		// The same initiation again (a replay), and junk: no call.
		time.Sleep(time.Second)
		n.deliver(netip.MustParseAddrPort("203.0.113.9:9"), b.conn.addr, first)
		junk := make([]byte, wireguard.MessageInitiationSize)
		junk[0] = wireguard.MessageInitiationType
		n.deliver(netip.MustParseAddrPort("203.0.113.9:9"), b.conn.addr, junk)
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		if len(seen) != 1 {
			t.Fatalf("OnInitiation called for a replayed or forged initiation (%d calls)", len(seen))
		}
	})
}

// Findings P4: the device knows its interface's MTU and never pads a
// packet past it.
func TestPaddingStopsAtTheDeviceMTU(t *testing.T) {
	for _, tc := range []struct{ mtu, size, wire int }{
		{0, wireguard.DefaultMTU, wireguard.DefaultMTU + 32}, // the default: 1280
		{0, 1279, 1280 + 32},
		{0, 1265, 1280 + 32},
		{1420, 1420, 1420 + 32}, // was 1456: 1504 bytes on an IPv6 path
		{1420, 1419, 1420 + 32},
		{1420, 1400, 1408 + 32},
	} {
		synctest.Test(t, func(t *testing.T) {
			n := newMemNet()
			a, b := established(t, n, Options{MTU: tc.mtu}, Options{})
			defer a.dev.Close()
			defer b.dev.Close()
			n.reset()
			pkt := udpPacket(ipA, ipB, make([]byte, tc.size-28))
			a.tun.in <- pkt
			synctest.Wait()
			if !bytes.Equal(b.tun.got(), pkt) {
				t.Fatal("not delivered")
			}
			for _, e := range n.log {
				if e.kind == "data" && e.size != tc.wire {
					t.Fatalf("MTU %d: a %d-byte packet went out as a %d-byte datagram, want %d", tc.mtu, tc.size, e.size, tc.wire)
				}
			}
		})
	}
}

// Findings P11: a socket or a TUN whose reads keep failing. The socket's
// were tried again at once, for ever, and nobody was told.
func TestReadFailuresBackOffAndAreReported(t *testing.T) {
	for _, what := range []string{"socket", "TUN"} {
		synctest.Test(t, func(t *testing.T) {
			n := newMemNet()
			var fatal atomic.Int32
			var reason atomic.Value
			a, b := established(t, n, Options{OnFatal: func(err error) { fatal.Add(1); reason.Store(err.Error()) }}, Options{})
			defer a.dev.Close()
			defer b.dev.Close()
			reads := func() int64 {
				if what == "socket" {
					return a.conn.reads.Load()
				}
				return a.tun.reads.Load()
			}
			fail := func(on bool) {
				if what == "socket" {
					a.conn.fail(on)
				} else {
					a.tun.fail(on)
				}
			}
			before := reads()
			fail(true)
			time.Sleep(time.Minute)
			synctest.Wait()
			if got := reads() - before; got > 80 {
				t.Fatalf("%d reads of a dead %s in a minute", got, what)
			}
			if fatal.Load() != 1 {
				t.Fatalf("the owner was told %d times about the dead %s, want once", fatal.Load(), what)
			}
			if s, _ := reason.Load().(string); !bytes.Contains([]byte(s), []byte(what)) {
				t.Fatalf("the error doesn't say what failed: %q", s)
			}
			// It comes back: the device goes on, and says nothing more.
			fail(false)
			time.Sleep(2 * time.Second)
			pkt := udpPacket(ipB, ipA, []byte("after the failure"))
			b.tun.in <- pkt
			synctest.Wait()
			back := udpPacket(ipA, ipB, []byte("and back"))
			a.tun.in <- back
			synctest.Wait()
			if !bytes.Equal(a.tun.got(), pkt) || !bytes.Equal(b.tun.got(), back) {
				t.Fatalf("no traffic after the %s recovered", what)
			}
			if fatal.Load() != 1 {
				t.Fatal("reported again")
			}
		})
	}
}

// OnFatal's caller may close the device from it.
func TestOnFatalMayCloseTheDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		var nd *node
		closed := make(chan struct{})
		nd = n.node(t, "192.0.2.1:41820", ipA, Options{OnFatal: func(error) {
			nd.dev.Close()
			close(closed)
		}})
		nd.conn.fail(true)
		select {
		case <-closed:
		case <-time.After(time.Minute):
			t.Fatal("closing the device from OnFatal hangs")
		}
	})
}

// afterSleep returns t as the two clocks read after the system slept for d
// (whole seconds): the wall clock d further on, the monotonic clock where
// it was. See client/pq's helper of the same name.
func afterSleep(t time.Time, d time.Duration) time.Time {
	(*struct {
		wall uint64
		ext  int64
		loc  *time.Location
	})(unsafe.Pointer(&t)).wall += uint64(d/time.Second) << 30
	return t
}

// Findings P1: session ages were monotonic differences, and Go's monotonic
// clock stops while the system sleeps. A laptop woke with sessions it
// counted as young as when the lid closed, sent on them, and its peer,
// which had expired them long ago, dropped every packet until the
// laptop's own rekey timer ran out. Ages count the sleep now.
func TestSessionAgeCountsSleep(t *testing.T) {
	now := time.Now()
	if s := afterSleep(now, time.Hour); s.Sub(now) != 0 || s.Round(0).Sub(now.Round(0)) != time.Hour {
		t.Skip("time.Time is not laid out as afterSleep assumes: no way to simulate a sleep")
	}
	var slept atomic.Int64
	clock := func() time.Time { return afterSleep(time.Now(), time.Duration(slept.Load())) }
	n := newMemNet()
	a := n.nodeWithClock(t, "192.0.2.1:41820", ipA, Options{}, clock) // the laptop
	b := n.node(t, "192.0.2.2:41820", ipB, Options{})
	defer a.dev.Close()
	defer b.dev.Close()
	psk := wireguard.PresharedKey{3}
	a.dev.SetPeers([]PeerConfig{b.peerOf(psk, true)})
	b.dev.SetPeers([]PeerConfig{a.peerOf(psk, false)})
	deliver := func(what string) {
		t.Helper()
		pkt := udpPacket(ipA, ipB, []byte(what))
		a.tun.in <- pkt
		deadline := time.After(3 * time.Second)
		for {
			select {
			case got := <-b.tun.out:
				if bytes.Equal(got, pkt) {
					return
				}
			case <-deadline:
				t.Fatalf("%s: not delivered", what)
			}
		}
	}
	deliver("before the sleep")
	old := a.session(b)

	// An hour's sleep. b, awake, has dropped the session; a's monotonic
	// clock says it is a moment old. (The real pause keeps the handshakes
	// further apart than the 20 ms a responder insists on.)
	time.Sleep(50 * time.Millisecond)
	slept.Store(int64(time.Hour))
	wireguard.SimulateSleep(time.Hour)
	b.dev.DropSessions(a.key.Public())
	if n := a.dev.DropStaleSessions(); n != 1 {
		t.Fatalf("after an hour asleep DropStaleSessions ended %d sessions, want 1", n)
	}
	if _, err := old.Seal(nil, nil); err != wireguard.ErrWiped {
		t.Fatal("the session from before the sleep still holds its keys")
	}
	deliver("after the sleep")

	// And without anyone calling DropStaleSessions: the next packet finds
	// the session too old and handshakes, instead of sending into the void
	// until a timer says so.
	old = a.session(b)
	time.Sleep(50 * time.Millisecond)
	slept.Store(int64(3 * time.Hour))
	wireguard.SimulateSleep(2 * time.Hour)
	b.dev.DropSessions(a.key.Public())
	deliver("after a second sleep")
	if a.session(b) == old {
		t.Fatal("the laptop went on with a session from before the sleep")
	}
}

// Findings P6: finding the peer for an outbound packet scanned every peer.
// Single addresses, which is what a mesh has, are looked up in a map; wider
// prefixes are still matched longest first.
func TestRouteLookup(t *testing.T) {
	n := newMemNet()
	a := n.node(t, "192.0.2.1:41820", ipA, Options{})
	defer a.dev.Close()
	key := func(i byte) wireguard.PublicKey { return wireguard.PublicKey{1, i} }
	pfx := netip.MustParsePrefix
	a.dev.SetPeers([]PeerConfig{
		{PublicKey: key(1), AllowedIPs: []netip.Prefix{pfx("10.96.0.3/32"), pfx("fd00::3/128")}},
		{PublicKey: key(2), AllowedIPs: []netip.Prefix{pfx("10.96.0.0/16")}},
		{PublicKey: key(3), AllowedIPs: []netip.Prefix{pfx("10.96.7.0/24"), pfx("10.0.0.0/8")}},
		{PublicKey: key(4), AllowedIPs: []netip.Prefix{pfx("10.96.7.9/32")}},
	})
	for addr, want := range map[string]byte{
		"10.96.0.3": 1, "fd00::3": 1, "10.96.0.4": 2, "10.96.7.1": 3, "10.96.7.9": 4, "10.1.2.3": 3, "192.168.1.1": 0, "fd00::4": 0,
	} {
		p := a.dev.route(netip.MustParseAddr(addr))
		switch {
		case want == 0 && p != nil:
			t.Errorf("%s: routed to a peer, want none", addr)
		case want != 0 && (p == nil || p.key != key(want)):
			t.Errorf("%s: not routed to peer %d", addr, want)
		}
	}
	// A peer that goes takes its routes with it.
	a.dev.SetPeers([]PeerConfig{{PublicKey: key(2), AllowedIPs: []netip.Prefix{pfx("10.96.0.0/16")}}})
	if p := a.dev.route(netip.MustParseAddr("10.96.0.3")); p == nil || p.key != key(2) {
		t.Error("a removed peer's address is not routed by what is left")
	}
	if a.dev.route(netip.MustParseAddr("10.1.2.3")) != nil {
		t.Error("a removed peer's prefix is still routed")
	}
}

// stubConn keeps the last datagram written, in a buffer of its own, and
// never has anything to read.
type stubConn struct {
	memConn
	last []byte
}

func (c *stubConn) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) {
	c.last = append(c.last[:0], b...)
	return len(b), nil
}

// stubTUN counts what is written to it.
type stubTUN struct {
	memTUN
	writes int
}

func (t *stubTUN) Write(b []byte) (int, error) { t.writes++; return len(b), nil }

// hotPair is two devices with a session between them, whose sockets and
// TUNs do next to nothing: a sends to pa, and what it sent last is in
// ca.last, for b.
func hotPair(t *testing.T) (a, b *Device, pa *peer, ca *stubConn, tb *stubTUN) {
	t.Helper()
	mk := func(addr string) (*Device, *stubConn, *stubTUN, wireguard.PrivateKey) {
		k, _ := wireguard.GeneratePrivateKey(nil)
		c := &stubConn{memConn: memConn{addr: netip.MustParseAddrPort(addr), in: make(chan memPacket), done: make(chan struct{}), poke: make(chan struct{}, 1)}}
		tun := &stubTUN{memTUN: *newMemTUN()}
		d, err := NewWithOptions(k, c, tun, Options{Filter: func(wireguard.PublicKey, []byte, bool) bool { return true }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		return d, c, tun, k
	}
	a, ca, _, ka := mk("192.0.2.1:41820")
	b, cb, tb, kb := mk("192.0.2.2:41820")
	a.SetPeers([]PeerConfig{{PublicKey: kb.Public(), Endpoint: cb.addr, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ipB, 32)}}})
	b.SetPeers([]PeerConfig{{PublicKey: ka.Public(), AllowedIPs: []netip.Prefix{netip.PrefixFrom(ipA, 32)}}})
	pa = a.peer(kb.Public())
	wa, wb := &work{}, &work{}
	pkt := udpPacket(ipA, ipB, make([]byte, wireguard.DefaultMTU-28))
	// The handshake, by hand: each device's reader is idle.
	pa.send(pkt, wa, false) // queued; the initiation is in ca.last
	b.handleInitiation(bytes.Clone(ca.last), ca.addr)
	a.handleResponse(bytes.Clone(cb.last), cb.addr, wa) // sends the queued packet
	b.handleTransport(ca.last, ca.addr, wb)
	if tb.writes != 1 {
		t.Fatalf("the session did not come up (%d packets delivered)", tb.writes)
	}
	return a, b, pa, ca, tb
}

// Findings P6: each packet cost eight allocations and five copies across
// the two ends (a clone that only a queued packet needs, Seal and Open
// into new slices, a cipher state on the heap per call). On a session that
// is up, sending a packet and taking one in allocate nothing.
func TestHotPathDoesNotAllocate(t *testing.T) {
	_, b, pa, ca, tb := hotPair(t)
	wa, wb := &work{}, &work{}
	pkt := udpPacket(ipA, ipB, make([]byte, wireguard.DefaultMTU-28))
	allocs := testing.AllocsPerRun(500, func() {
		pa.send(pkt, wa, false)
		b.handleTransport(ca.last, ca.addr, wb)
	})
	if tb.writes < 500 {
		t.Fatalf("only %d packets delivered", tb.writes)
	}
	if allocs != 0 {
		t.Fatalf("a packet sent and received allocates %v times", allocs)
	}
}
