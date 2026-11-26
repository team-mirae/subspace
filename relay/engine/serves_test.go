// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/relay/state"
)

// nodeIn is a node whose certificate names tranche.
func (h *harness) nodeIn(id, tranche string) *node {
	n := h.node(id)
	n.cert = h.ca.issueFor(h.t, id+".test", api.NodeIdentity{NodeID: id, OwnerID: "u1", TrancheID: tranche}.Subject(id+".test"), nil)
	return n
}

// ticketsFor signs a bundle made for one relay (by node id).
func (h *harness) ticketsFor(relay string, n *node, dsts ...[32]byte) api.SignedTickets {
	tk := api.Tickets{SrcNode: n.id, SrcKey: n.key[:], Issued: t0, Expires: t0.Add(48 * time.Hour), Relay: relay}
	for _, d := range dsts {
		tk.Dsts = append(tk.Dsts, d[:])
	}
	b, _ := json.Marshal(tk)
	return api.SignedTickets{Payload: b, Sig: ed25519.Sign(h.ticketKey, b)}
}

// A relay told which tranches it serves refuses nodes of the others, at
// registration and when the list changes. Leaving a relay out of a node's
// map was the only thing that kept the node off it (finding #103).
func TestServes(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	pub := h.ticketKey.Public().(ed25519.PublicKey)
	core, edge := h.nodeIn("node-core", "tr-core"), h.nodeIn("node-edge", "tr-edge")
	// No list: every tranche, as before.
	h.register(core, edge.key)
	h.register(edge, core.key)

	cfg, changed := h.r.Apply(api.RelaySyncResponse{TicketKey: pub, Enabled: true, Serves: []string{"tr-core", "tr-cloud"}})
	if !changed || !slices.Equal(cfg.Serves, []string{"tr-cloud", "tr-core"}) {
		t.Fatalf("cached config %+v changed=%v", cfg, changed)
	}
	// The edge node's live registration goes; the core node's stays.
	edge.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := readFrame(edge.conn, relayproto.MaxStreamFrame, nil); err == nil {
		t.Fatal("registration of a tranche no longer served is still open")
	}
	var s state.Status
	h.r.Snapshot(&s)
	if len(s.Registrations) != 1 || s.Registrations[0].NodeID != "node-core" || !slices.Equal(s.Serves, []string{"tr-cloud", "tr-core"}) {
		t.Fatalf("status after the list changed: %+v serves %v", s.Registrations, s.Serves)
	}
	// And it can't come back, valid certificate and tickets or not.
	if _, resp, err := h.dial(edge.cert, h.tickets(edge.id, edge.key, t0.Add(time.Hour), core.key)); err == nil || !strings.Contains(resp.Error, "tranche") {
		t.Fatalf("node of another tranche registered: %q %v", resp.Error, err)
	}
	h.register(core, edge.key)
	// What it sent to is gone with it: nothing to deliver to.
	h.bind(core)
	h.sendUDP(core, core.data(edge.key, relayproto.ChannelWG, []byte("x")))
	expectStatus(t, readUDP(t, core.udp), core.mac, relayproto.StatusNotRegistered, edge.key)

	// The list survives a restart with the cached configuration.
	r2 := New(Options{Config: cfg})
	r2.mu.Lock()
	ok := r2.servesLocked("tr-core") && !r2.servesLocked("tr-edge")
	r2.mu.Unlock()
	if !ok {
		t.Fatal("served tranches not restored from the cached config")
	}
	// An empty list again means all.
	if _, changed := h.r.Apply(api.RelaySyncResponse{TicketKey: pub, Enabled: true}); !changed {
		t.Fatal("clearing the list changed nothing")
	}
	h.register(edge, core.key)
}

// A ticket bundle made for one relay is refused by every other; one that
// names none (coordinators before v0.5.8) is good anywhere (finding #103).
func TestTicketsNameTheRelay(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a := h.node("node-a")
	var dst [32]byte
	dst[0] = 9
	if _, resp, err := h.dial(a.cert, h.ticketsFor("relay-node", a, dst)); err != nil {
		t.Fatalf("bundle for this relay refused: %q %v", resp.Error, err)
	}
	if _, resp, err := h.dial(a.cert, h.ticketsFor("", a, dst)); err != nil {
		t.Fatalf("bundle naming no relay refused: %q %v", resp.Error, err)
	}
	if _, resp, err := h.dial(a.cert, h.ticketsFor("another-relay", a, dst)); err == nil || resp.Error != "tickets are for another relay" {
		t.Fatalf("bundle for another relay: %q %v", resp.Error, err)
	}
	// After a renewal the relay is still the same node.
	renewed := h.ca.issue(t, "relay-node", nil, nil)
	h.r.SetCertificate(&renewed)
	if _, resp, err := h.dial(a.cert, h.ticketsFor("relay-node", a, dst)); err != nil {
		t.Fatalf("after renewal: %q %v", resp.Error, err)
	}
}
