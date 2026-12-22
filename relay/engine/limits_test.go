// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"crypto/rand"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// Status answers on the TLS stream are paced per node like those over UDP,
// and from the same bucket. A node could draw one for every refused frame,
// at any rate, past the cap, its share and its rate (finding #95).
func TestStreamStatusPaced(t *testing.T) {
	h := newHarness(t, hopt{cap: 1000, share: 0.25})
	a := h.node("node-a")
	h.register(a)
	h.bind(a)
	// Two destinations in turn: a frame refused like the one just before it
	// draws no answer at all (TestOneAnswerPerBurst).
	var dsts [2][32]byte
	rand.Read(dsts[0][:])
	rand.Read(dsts[1][:])
	dst := dsts[0]
	frame := framed(relayproto.Data([16]byte{}, nil, 0, dst, relayproto.ChannelWG, nil))
	const sent = 2000
	batch := make([]byte, 0, sent*len(frame))
	for i := range sent {
		batch = append(batch, framed(relayproto.Data([16]byte{}, nil, 0, dsts[i%2], relayproto.ChannelWG, nil))...)
	}
	go a.conn.Write(batch)
	// The test clock stands still: only the burst is answered.
	got := 0
	for {
		a.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		f, err := readFrame(a.conn, relayproto.MaxStreamFrame, nil)
		if err != nil {
			break
		}
		expectStatus(t, f, nil, relayproto.StatusDenied, dsts[got%2])
		got++
	}
	if got != statusBurst {
		t.Fatalf("%d Status frames for %d refused frames, want the burst of %d", got, sent, statusBurst)
	}
	// One bucket for both transports: nothing is left for UDP either.
	h.sendUDP(a, a.data(dst, relayproto.ChannelWG, nil))
	noUDP(t, a.udp)
	// A second later a node is told again.
	h.clk.Add(time.Second)
	a.conn.Write(frame)
	a.conn.SetReadDeadline(time.Time{})
	expectStatus(t, readStream(t, a.conn), nil, relayproto.StatusDenied, dst)
	if h.egress() != 0 {
		t.Fatal("refused frames counted as egress")
	}
}

// Per-source limits live in a table of fixed size that a flood of sources
// can't fill: a source never seen before is not refused for that, and a
// source over its rate still is (finding #59).
func TestSourceLimiterCantFill(t *testing.T) {
	l := newSrcLimiter(sourceRate, sourceBurst, srcBuckets)
	now := time.Unix(1e9, 0)
	node := netip.MustParseAddr("203.0.113.7")
	if !l.allow(node, now, 1) {
		t.Fatal("first packet refused")
	}
	// Far more sources than the old table held (65536), one packet each:
	// none is refused for being new, and the node's packets still pass.
	for i := range uint32(500_000) {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		if !l.allow(a, now, 1) {
			t.Fatalf("new source %v refused (number %d)", a, i)
		}
		if i%1000 == 0 && !l.allow(node, now, 1) {
			t.Fatalf("a known source is refused during a flood (after %d sources)", i)
		}
	}
	// One source alone gets its burst and no more.
	one := newSrcLimiter(echoRate, echoBurst, srcBuckets)
	allowed := 0
	for range 3 * echoBurst {
		if one.allow(node, now, 1) {
			allowed++
		}
	}
	if allowed != echoBurst {
		t.Fatalf("one source got %d, want its burst of %d", allowed, echoBurst)
	}
	if one.allow(node, now.Add(time.Second/2), echoRate/2+1) || !one.allow(node, now.Add(time.Second/2), echoRate/2) {
		t.Fatal("refill is not rate x time")
	}
	// IPv6: the unit is the /64.
	x, y := netip.MustParseAddr("2001:db8:1:2::1"), netip.MustParseAddr("2001:db8:1:2:ffff::9")
	if sourceKey(x) != sourceKey(y) || sourceKey(x) == sourceKey(netip.MustParseAddr("2001:db8:1:3::1")) {
		t.Fatal("source key is not the /64")
	}
	if aggregateKey(x) != aggregateKey(netip.MustParseAddr("2001:db8:1:ffff::1")) || aggregateKey(x) == aggregateKey(netip.MustParseAddr("2001:db8:2::1")) ||
		aggregateKey(node).IsValid() {
		t.Fatal("aggregate key is not the IPv6 /48")
	}
}

// Echo answers have a budget for the whole relay: made-up sources, each
// inside its own pace, used to draw as many answers as there were sources
// (finding #102). A registered node's own address is outside the budget.
func TestEchoBudget(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a := h.node("node-a")
	h.register(a)
	h.bind(a)
	// Echoes from 5000 sources (never answered on the wire: 127.0.0.0/8
	// stays on this host). The test clock stands still.
	req := relayproto.Echo([12]byte{1})
	for i := range 5000 {
		h.r.handleUDP(req, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 9, byte(i >> 8), byte(i)}), 4000), nil)
	}
	h.r.mu.Lock()
	spent := h.r.echoAll.b.debt
	h.r.mu.Unlock()
	if spent != echoAllBurst {
		t.Fatalf("%v echoes answered for 5000 sources, want the budget of %d", spent, echoAllBurst)
	}
	// The budget is gone; a stranger gets no answer, the bound node does.
	stranger := h.node("stranger")
	h.sendUDP(stranger, req)
	noUDP(t, stranger.udp)
	h.sendUDP(a, req)
	if _, obs, err := relayproto.ParseEchoReply(readUDP(t, a.udp)); err != nil || obs != addrOf(a.udp) {
		t.Fatalf("echo of a bound node: %v %v", obs, err)
	}
	// ... within its own pace, as before.
	for range echoBurst + 5 {
		h.sendUDP(a, req)
	}
	answered := 0
	buf := make([]byte, 256)
	for {
		a.udp.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, _, err := a.udp.ReadFromUDPAddrPort(buf); err != nil {
			break
		}
		answered++
	}
	if answered != echoBurst-1 {
		t.Fatalf("bound node: %d more echoes answered, want %d", answered, echoBurst-1)
	}
	// The budget refills with time.
	h.clk.Add(time.Second)
	h.sendUDP(stranger, req)
	if _, _, err := relayproto.ParseEchoReply(readUDP(t, stranger.udp)); err != nil {
		t.Fatal(err)
	}
}

// New connections are paced per source, and per /48 for IPv6, before any
// handshake work is done for them (finding #102).
func TestAcceptPaced(t *testing.T) {
	r := New(Options{})
	now := time.Now()
	src := netip.MustParseAddr("198.51.100.7")
	open := func(a netip.Addr, at time.Time) bool {
		pc := r.preAcquire(a, nil, at)
		if pc == nil {
			return false
		}
		r.preRelease(pc) // its handshake is over at once
		return true
	}
	for i := range acceptBurst {
		if !open(src, now) {
			t.Fatalf("connection %d of the burst refused", i)
		}
	}
	if open(src, now) {
		t.Fatal("a source connected past its burst")
	}
	if !open(netip.MustParseAddr("198.51.100.8"), now) {
		t.Fatal("another source is refused too")
	}
	// The pace: acceptRate a second.
	n := 0
	for range 3 * acceptRate {
		if open(src, now.Add(time.Second)) {
			n++
		}
	}
	if n != acceptRate {
		t.Fatalf("%d connections in the next second, want %d", n, acceptRate)
	}
	// IPv6: every /64 has its own pace, the /48 they are in has one too.
	n = 0
	for i := range 4 * acceptSiteBurst {
		if open(netip.AddrFrom16([16]byte{0x20, 0x01, 0xd, 0xb8, 0, 1, byte(i >> 8), byte(i), 15: 1}), now) {
			n++
		}
	}
	if n != acceptSiteBurst {
		t.Fatalf("%d connections from one /48, want its burst of %d", n, acceptSiteBurst)
	}
	if !open(netip.MustParseAddr("2001:db8:2::1"), now) {
		t.Fatal("another /48 is refused too")
	}
}

// A full pre-handshake budget makes room at the expense of whoever holds
// most of it; it used to close the oldest connection, whoever's it was
// (finding #59). One /48 can't hold more than its part either.
func TestPreHandshakeEvictionIsFair(t *testing.T) {
	r := New(Options{})
	now := time.Now()
	// A node's connection, in its handshake, is the oldest of all.
	theirs, ours := net.Pipe()
	defer ours.Close()
	node := r.preAcquire(netip.MustParseAddr("203.0.113.7"), theirs, now)
	// Then others fill the budget: 31 sources with 8 connections each, and
	// single connections for the rest.
	var heavy []*preConn
	for s := range 31 {
		for range maxPerSource {
			pc := r.preAcquire(netip.AddrFrom4([4]byte{10, 0, 0, byte(s + 1)}), nil, now)
			if pc == nil {
				t.Fatal("slot refused")
			}
			heavy = append(heavy, pc)
		}
	}
	for i := 0; r.pre < maxPreHandshake; i++ {
		if r.preAcquire(netip.AddrFrom4([4]byte{10, 1, 0, byte(i + 1)}), nil, now) == nil {
			t.Fatal("slot refused")
		}
	}
	// Ten more arrive. Each takes a slot from a source that holds eight,
	// its oldest first; the node's handshake goes on.
	for i := range 10 {
		if r.preAcquire(netip.AddrFrom4([4]byte{10, 2, 0, byte(i + 1)}), nil, now) == nil {
			t.Fatal("a full budget refused a new source")
		}
	}
	if node.elem == nil {
		t.Fatal("the node's connection gave way to make room")
	}
	if r.pre != maxPreHandshake {
		t.Fatalf("%d slots in use, want %d", r.pre, maxPreHandshake)
	}
	gone := 0
	for _, pc := range heavy {
		if pc.elem == nil {
			gone++
		}
	}
	if gone != 10 || heavy[0].elem != nil {
		t.Fatalf("%d connections of the heavy sources gave way, want 10 (the very first: %v)", gone, heavy[0].elem == nil)
	}
	ours.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := ours.Read(make([]byte, 1)); err == nil || !isTimeout(err) {
		t.Fatalf("the node's connection was closed: %v", err)
	}

	// A /48 holds at most maxPerSite slots, however many /64s it uses.
	r2 := New(Options{})
	for i := range maxPerSite {
		if r2.preAcquire(netip.AddrFrom16([16]byte{0x20, 0x01, 0xd, 0xb8, 0, 1, 0, byte(i), 15: 1}), nil, now) == nil {
			t.Fatalf("slot %d of the /48 refused", i)
		}
	}
	if r2.preAcquire(netip.MustParseAddr("2001:db8:1:ffff::1"), nil, now) != nil {
		t.Fatal("a /48 took more than its part of the budget")
	}
	if r2.preAcquire(netip.MustParseAddr("2001:db8:2::1"), nil, now) == nil {
		t.Fatal("another /48 refused")
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
