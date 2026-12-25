// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/team-mirae/subspace/relay/state"
)

// Idle connects hold only the small pre-handshake budget, at most
// maxPerSource per address, and only for handshakeTimeout; registered
// nodes use the main budget (findings #18).
func TestPreHandshakeBudget(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a := h.node("node-a")
	h.register(a)
	h.r.connMu.Lock()
	pre, main := h.r.pre, len(h.r.conns)
	h.r.connMu.Unlock()
	if pre != 0 || main != 1 {
		t.Fatalf("registered node: pre-handshake %d, main %d", pre, main)
	}

	first := time.Now()
	var idle []net.Conn
	for range maxPerSource {
		c, err := net.Dial("tcp", h.tlsAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		idle = append(idle, c)
	}
	h.waitFor("idle connects counted", func(*state.Status) bool {
		h.r.connMu.Lock()
		defer h.r.connMu.Unlock()
		return h.r.pre == maxPerSource
	})
	// The source's share is used up by connections that have only just come:
	// the next connect is closed at once.
	c, err := net.Dial("tcp", h.tlsAddr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); time.Since(first) < preKeep && (err == nil || errors.Is(err, os.ErrDeadlineExceeded)) {
		t.Fatalf("connect beyond the per-source limit: %v", err)
	}
	c.Close()
	// Idle connects are dropped after the handshake timeout.
	start := time.Now()
	for _, c := range idle {
		c.SetReadDeadline(time.Now().Add(handshakeTimeout + 2*time.Second))
		if _, err := c.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("idle connect held past the handshake timeout")
		}
	}
	if d := time.Since(start); d > handshakeTimeout+time.Second {
		t.Fatalf("idle connects dropped after %v", d)
	}
	h.waitFor("pre-handshake slots released", func(*state.Status) bool {
		h.r.connMu.Lock()
		defer h.r.connMu.Unlock()
		return h.r.pre == 0
	})
	b := h.node("node-b")
	h.register(b)
}

// An address or a site (an IPv6 /48) that holds its share before the
// handshake makes room for its next connection with its own oldest, once that
// has had time for a handshake: connections that never say anything don't keep
// the nodes behind the same address out.
func TestShareMakesRoom(t *testing.T) {
	const ms = time.Millisecond
	start := time.Now()
	v4 := func(int) netip.Addr { return netip.MustParseAddr("192.0.2.1") }
	v6 := func(i int) netip.Addr { // the /64s of one /48, seven slots each
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 7: byte(i / 7), 15: byte(i)})
	}
	for name, c := range map[string]struct {
		share int
		addr  func(i int) netip.Addr
	}{"address": {maxPerSource, v4}, "site": {maxPerSite, v6}} {
		r := New(Options{})
		others := r.preAcquire(netip.MustParseAddr("198.51.100.1"), nil, start.Add(-time.Second))
		var conns []*preConn
		var far []net.Conn
		for i := range c.share {
			near, end := net.Pipe()
			defer end.Close()
			pc := r.preAcquire(c.addr(i), near, start.Add(time.Duration(i)*ms))
			if pc == nil {
				t.Fatalf("%s: slot %d refused", name, i)
			}
			conns, far = append(conns, pc), append(far, end)
		}
		next := c.addr(c.share)
		if r.preAcquire(next, nil, start.Add(preKeep-ms)) != nil {
			t.Fatalf("%s: a connection that had no time for its handshake made room", name)
		}
		node := r.preAcquire(next, nil, start.Add(preKeep))
		if node == nil {
			t.Fatalf("%s: refused, though the oldest connection is a second old", name)
		}
		held := 0
		for _, pc := range conns {
			if pc.elem != nil {
				held++
			}
		}
		if conns[0].elem != nil || held != c.share-1 || others.elem == nil || r.pre != c.share+1 {
			t.Fatalf("%s: the oldest is still held: %v; %d of the others are, and %d slots in all", name, conns[0].elem != nil, held, r.pre)
		}
		far[0].SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := far[0].Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("%s: the connection that made room was not closed: %v", name, err)
		}
	}
}

// Beside a neighbour that opens connections as fast as the relay takes them
// and says nothing on any, a node behind the same address gets in when it
// tries, and stays for long enough.
func TestSilentNeighbour(t *testing.T) {
	r := New(Options{})
	shared := netip.MustParseAddr("192.0.2.1")
	start := time.Now()
	type conn struct {
		pc *preConn
		at time.Duration
	}
	var silent []conn
	var node *preConn
	var nodeAt time.Duration
	in, tries := 0, 0
	for at := time.Duration(0); at < 30*time.Second; at += 50 * time.Millisecond {
		now := start.Add(at)
		// Each silent connection is dropped at the timeout, and renewed.
		for len(silent) > 0 && (silent[0].pc.elem == nil || at-silent[0].at >= handshakeTimeout) {
			r.preRelease(silent[0].pc)
			silent = silent[1:]
		}
		if len(silent) < maxPerSource {
			if pc := r.preAcquire(shared, nil, now); pc != nil {
				silent = append(silent, conn{pc, at})
			}
		}
		switch {
		case node == nil && at%time.Second == 0:
			tries++
			if node, nodeAt = r.preAcquire(shared, nil, now), at; node != nil {
				in++
			}
		case node != nil && at-nodeAt == 900*time.Millisecond:
			if node.elem == nil {
				t.Fatalf("after %v: the node's connection was closed in its handshake", at)
			}
			r.preRelease(node)
			node = nil
		}
	}
	// Not every time: the pace is one for the address, whoever connects.
	if in < tries/2 {
		t.Fatalf("the node got in %d times of %d", in, tries)
	}
}

// However many addresses of one allocation open connections and say nothing
// on them, a node elsewhere keeps its slot until its handshake is done. In a
// crowd from everywhere no pair of nodes goes first for sharing an allocation.
func TestOneAllocationsCrowd(t *testing.T) {
	start := time.Now()
	doc6 := func(i int) netip.Addr { // the /48s of 2001:db8::/32
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i >> 8), byte(i), 15: 1})
	}
	net4 := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}) }
	far6 := func(i int) netip.Addr { // a /32 of 3fff::/20 for each
		return netip.AddrFrom16([16]byte{0x3f, 0xff, byte(i >> 8), byte(i), 15: 1})
	}
	for name, crowd := range map[string]func(int) netip.Addr{"IPv6 /32": doc6, "IPv4 /16": net4} {
		r := New(Options{})
		for i := range maxPreHandshake {
			r.preAcquire(crowd(i), nil, start)
		}
		var nodes []*preConn
		for i := range 20 {
			nodes = append(nodes, r.preAcquire(far6(i), nil, start))
		}
		for i := range 5000 { // half of a handshake's three seconds
			at := start.Add(time.Duration(i) * 300 * time.Microsecond)
			if r.preAcquire(crowd(maxPreHandshake+i), nil, at) == nil {
				t.Fatalf("%s: connection %d of the crowd was refused", name, i)
			}
		}
		for i, pc := range nodes {
			if pc == nil || pc.elem == nil {
				t.Fatalf("%s: the slot of node %d went to the crowd", name, i)
			}
		}
		if r.pre != maxPreHandshake || len(r.preByWide) != 21 || r.preByWide[allocationKey(crowd(0))] != maxPreHandshake-20 {
			t.Fatalf("%s: %d slots held, %v by allocation", name, r.pre, r.preByWide)
		}
	}

	r := New(Options{})
	first := r.preAcquire(far6(0), nil, start)
	pair := []*preConn{r.preAcquire(doc6(0), nil, start), r.preAcquire(doc6(1), nil, start)}
	for i := 1; r.pre < maxPreHandshake; i++ {
		r.preAcquire(far6(i), nil, start)
	}
	r.preAcquire(net4(0), nil, start)
	if first.elem != nil || pair[0].elem == nil || pair[1].elem == nil {
		t.Fatalf("held: the oldest %v, the pair %v and %v", first.elem != nil, pair[0].elem != nil, pair[1].elem != nil)
	}
	for r.preList.Len() > 0 {
		r.preRelease(r.preList.Front().Value.(*preConn))
	}
	if r.pre != 0 || len(r.preBySrc) != 0 || len(r.preBySite) != 0 || len(r.preByWide) != 0 {
		t.Fatalf("with every slot given back %d are held, by %d sources, %d sites and %d allocations", r.pre, len(r.preBySrc), len(r.preBySite), len(r.preByWide))
	}
}

func TestConnectionBudgets(t *testing.T) {
	r := New(Options{})
	now := time.Now()
	var first *preConn
	for i := range maxPreHandshake {
		pc := r.preAcquire(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), nil, now)
		if pc == nil {
			t.Fatalf("pre-handshake slot %d refused", i)
		}
		if i == 0 {
			first = pc
		}
	}
	// A full budget doesn't lock a new source out: the oldest connection
	// still in its handshake gives way, and the budget stays at its size.
	theirs, ours := net.Pipe()
	defer ours.Close()
	second := r.preList.Front().Next().Value.(*preConn)
	second.c = theirs
	other := netip.MustParseAddr("192.0.2.1")
	if r.preAcquire(other, nil, now) == nil {
		t.Fatal("a full pre-handshake budget refused a new source")
	}
	if first.elem != nil || r.pre != maxPreHandshake || len(r.preBySrc) != maxPreHandshake {
		t.Fatalf("after making room: oldest still held %v, %d slots, %d sources", first.elem != nil, r.pre, len(r.preBySrc))
	}
	r.preRelease(first) // its handler gives the slot back again: counted once
	if r.pre != maxPreHandshake {
		t.Fatalf("an evicted slot was released twice: %d slots", r.pre)
	}
	// The connection that gave way is closed.
	if r.preAcquire(netip.MustParseAddr("192.0.2.2"), nil, now) == nil {
		t.Fatal("second new source refused")
	}
	ours.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := ours.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the evicted connection was not closed: %v", err)
	}
	// A full pre-handshake budget doesn't keep authenticated nodes out.
	for range maxConnsPerNode {
		if !r.mainAcquire("node-a") {
			t.Fatal("main slot refused")
		}
	}
	if r.mainAcquire("node-a") {
		t.Fatal("per-node connection limit exceeded")
	}
	if !r.mainAcquire("node-b") {
		t.Fatal("another node refused")
	}
	r.mainRelease("node-a")
	if !r.mainAcquire("node-a") {
		t.Fatal("released slot not reusable")
	}
	// One source still can't take more than its share (IPv6: per /64),
	// full budget or not.
	r2 := New(Options{})
	for i := range maxPerSource {
		a := netip.AddrFrom16([16]byte{0x20, 0x01, 0xd, 0xb8, 15: byte(i + 1)})
		if r2.preAcquire(a, nil, now) == nil {
			t.Fatal("v6 slot refused")
		}
	}
	if r2.preAcquire(netip.MustParseAddr("2001:db8::ffff"), nil, now) != nil {
		t.Fatal("per-/64 limit exceeded")
	}
}
