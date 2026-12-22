// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// Round 11: the session id is in clear in every UDP frame. Someone who saw
// it spent the session's failure budget with junk that named it, after
// which every frame naming the session was paid for by its source address,
// the node's own frames with a good MAC included; junk naming no session,
// sent from the node's public address (another host behind the same NAT
// needs no forged address for that), kept that budget empty, and the relay
// dropped the node's frames unchecked. Frames from the address the session
// is bound to are checked at a pace of their own.
func TestBoundAddressIsNotStarvedByItsSourcesBudget(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	ap := netip.MustParseAddrPort(a.udp.LocalAddr().String())
	// Junk naming a's session, from elsewhere: its failure budget is spent.
	off := netip.MustParseAddrPort("192.0.2.7:9999")
	for i := 0; i < failBurst+5; i++ {
		h.r.handleUDP(relayproto.Keepalive(a.session, make([]byte, 32), uint64(i+1)), off, nil)
	}
	// Junk naming no session from a's address, another port: its source's
	// budget is spent.
	neighbour := netip.AddrPortFrom(ap.Addr(), 1)
	junk := relayproto.Keepalive([16]byte{1}, make([]byte, 32), 1)
	for i := 0; i < sourceBurst+5; i++ {
		h.r.handleUDP(junk, neighbour, nil)
	}
	before := h.egress()
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("legit")))
	deadline := time.Now().Add(2 * time.Second)
	for h.egress() == before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if h.egress() == before {
		t.Fatal("the node's own frame from its bound address was dropped unchecked")
	}
	// Junk naming the session from the neighbour's port is still held to
	// the source's (empty) budget: it costs no MAC check.
	h.r.mu.Lock()
	g := h.r.bySession[a.session]
	fails := g.fail
	h.r.mu.Unlock()
	for i := 0; i < 50; i++ {
		h.r.handleUDP(relayproto.Keepalive(a.session, make([]byte, 32), uint64(1000+i)), neighbour, nil)
	}
	h.r.mu.Lock()
	after := h.r.bySession[a.session].fail
	h.r.mu.Unlock()
	if after != fails {
		t.Fatalf("junk from an address the session is not bound to was checked past both budgets: %+v -> %+v", fails, after)
	}
}
