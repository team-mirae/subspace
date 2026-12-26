// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// testPair are two nodes on loopback that know each other.
func testPair(t *testing.T) (a, b *punchNode) {
	a, b = newPunchNode(t), newPunchNode(t)
	a.paths.SetPeers(map[Key][]netip.AddrPort{b.key: {b.addr}})
	b.paths.SetPeers(map[Key][]netip.AddrPort{a.key: {a.addr}})
	info := PeerInfo{Punch2: true}
	a.paths.SetPeerInfo(map[Key]PeerInfo{b.key: info})
	b.paths.SetPeerInfo(map[Key]PeerInfo{a.key: info})
	a.mayTest(nil)
	b.mayTest(nil)
	return a, b
}

func TestRouteIsTested(t *testing.T) {
	a, b := testPair(t)
	b.mayTest(func(k Key) bool { return k == a.key })
	for range 2 { // one after the other
		r, err := a.sock.TestRoute(context.Background(), b.key, b.addr, 300*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		if r.Up < 1e6 || r.Down < 1e6 || r.RTT <= 0 || r.RTTMin > r.RTT || r.RTTMax < r.RTT || r.SentUp == 0 || r.SentDown == 0 {
			t.Fatalf("%+v", r)
		}
	}
	// Latency alone.
	r, err := a.sock.TestRoute(context.Background(), b.key, b.addr, 0)
	if err != nil || r.RTT <= 0 || r.SentUp+r.SentDown != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	for _, n := range []*punchNode{a, b} {
		time.Sleep(20 * time.Millisecond)
		n.sock.tests.mu.Lock()
		if len(n.sock.tests.waiting) != 0 || n.sock.tests.sink != nil || n.sock.tests.own {
			t.Errorf("something is left of the tests: %+v", n.sock.tests.waiting)
		}
		n.sock.tests.mu.Unlock()
	}
}

// A test that is called off is no result, and the peer hears that it is over.
func TestRouteTestIsCalledOff(t *testing.T) {
	a, b := testPair(t)
	b.mayTest(func(Key) bool { return true })
	l := links(&testLink{delay: time.Millisecond, bps: 20e6, queue: 50 * time.Millisecond}) // slow enough to take the whole time
	to := linked(t, a, b, l(), l())
	for _, after := range []time.Duration{100 * time.Millisecond, 1200 * time.Millisecond, 3500 * time.Millisecond} { // pings, up, down
		ctx, cancel := context.WithTimeout(context.Background(), after)
		_, err := a.sock.TestRoute(ctx, b.key, to, 2*time.Second)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("called off after %v: %v", after, err)
		}
		// (The stops may be lost in the link's queue: a second of silence says
		// the same.)
		for end := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			b.sock.tests.mu.Lock()
			serving := b.sock.tests.serving
			b.sock.tests.mu.Unlock()
			if !serving {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("called off after %v, and the peer goes on", after)
			}
		}
	}
}

func TestRouteTestIsRefused(t *testing.T) {
	a, b := testPair(t)
	if _, err := a.sock.TestRoute(context.Background(), b.key, b.addr, 100*time.Millisecond); !errors.Is(err, ErrPathRefused) {
		t.Fatalf("with no policy: %v", err)
	}
	b.mayTest(func(Key) bool { return false })
	if _, err := a.sock.TestRoute(context.Background(), b.key, b.addr, 100*time.Millisecond); !errors.Is(err, ErrPathRefused) {
		t.Fatalf("not allowed: %v", err)
	}
	// Nobody there.
	dead := newRawPeer(t)
	if _, err := a.sock.TestRoute(context.Background(), b.key, dead.addr, 100*time.Millisecond); !errors.Is(err, ErrRouteSilent) {
		t.Fatalf("nobody there: %v", err)
	}
	if _, err := a.sock.TestRoute(context.Background(), Key{5}, b.addr, 0); err == nil {
		t.Fatal("no peer")
	}
}

// A node that is asked to send sends nothing before the salt of its answer comes
// back, and takes an ask once.
func TestRouteTestNeedsReports(t *testing.T) {
	n, r := newPunchNode(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	n.mayTest(func(Key) bool { return true })
	key := r.punchKey(n.key)
	now := time.Now()
	ask, err := relayproto.SealPathMsg(relayproto.PathKey(key, r.key), relayproto.PunchTag(key, relayproto.PunchEpochOf(now), r.key), uint64(now.UnixMilli()),
		relayproto.PathMsg{Kind: relayproto.PathAsk, Down: true, ID: 1, Millis: 5000})
	if err != nil {
		t.Fatal(err)
	}
	drain := func() (data, answers int) {
		buf := make([]byte, 2048)
		for {
			r.udp.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			m, _, err := r.udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				return data, answers
			}
			switch relayproto.Type(buf[:m]) {
			case relayproto.TypePathData:
				data++
			case relayproto.TypePathMsg:
				if m, err := relayproto.OpenPathMsg(buf[:m], relayproto.PathKey(key, n.key)); err == nil && m.Kind == relayproto.PathAnswer {
					answers++
				}
			}
		}
	}
	r.udp.WriteToUDPAddrPort(ask, n.addr)
	if data, answers := drain(); data != 0 || answers != 1 {
		t.Fatalf("%d datagrams and %d answers without a report, want none and 1", data, answers)
	}
	r.udp.WriteToUDPAddrPort(ask, n.addr)
	time.Sleep(saltWait)
	r.udp.WriteToUDPAddrPort(ask, n.addr)
	if data, answers := drain(); data+answers != 0 {
		t.Fatalf("a copy of the ask drew %d datagrams and %d answers", data, answers)
	}
}

func TestPathRate(t *testing.T) {
	var m []pathMark
	for i := range 101 {
		b := uint64(i) * 1000
		if i < 30 {
			b = uint64(i) * 10
		}
		m = append(m, pathMark{time.Duration(i) * 10 * time.Millisecond, b})
	}
	if r := pathRate(m); r < 799e3 || r > 801e3 {
		t.Errorf("%v bit/s, want 800,000", r)
	}
	if pathRate(nil) != 0 || pathRate(m[:1]) != 0 {
		t.Error("a rate out of nothing")
	}
}
