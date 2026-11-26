// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"errors"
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
	// The source's share is used up: the next connect is closed at once.
	c, err := net.Dial("tcp", h.tlsAddr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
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
