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
	for i := range maxPreHandshake {
		if !r.preAcquire(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})) {
			t.Fatalf("pre-handshake slot %d refused", i)
		}
	}
	other := netip.MustParseAddr("192.0.2.1")
	if r.preAcquire(other) {
		t.Fatal("pre-handshake budget exceeded")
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
	r.preRelease(netip.AddrFrom4([4]byte{10, 0, 0, 0}))
	if !r.preAcquire(other) {
		t.Fatal("released pre-handshake slot not reusable")
	}
	// IPv6 sources share a /64.
	r2 := New(Options{})
	for i := range maxPerSource {
		a := netip.AddrFrom16([16]byte{0x20, 0x01, 0xd, 0xb8, 15: byte(i + 1)})
		if !r2.preAcquire(sourceKey(a)) {
			t.Fatal("v6 slot refused")
		}
	}
	if r2.preAcquire(sourceKey(netip.MustParseAddr("2001:db8::ffff"))) {
		t.Fatal("per-/64 limit exceeded")
	}
}
