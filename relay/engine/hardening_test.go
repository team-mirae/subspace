// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"math"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/relay/state"
)

// bundle signs tk with key.
func bundle(key ed25519.PrivateKey, tk api.Tickets) api.SignedTickets {
	b, _ := json.Marshal(tk)
	return api.SignedTickets{Payload: b, Sig: ed25519.Sign(key, b)}
}

// ticketsAt is a bundle for n issued at issued, valid for a day after t0.
func (h *harness) ticketsAt(n *node, issued time.Time, dsts ...[32]byte) api.SignedTickets {
	tk := api.Tickets{SrcNode: n.id, SrcKey: n.key[:], Issued: issued, Expires: t0.Add(48 * time.Hour)}
	for _, d := range dsts {
		tk.Dsts = append(tk.Dsts, d[:])
	}
	return bundle(h.ticketKey, tk)
}

// registerWith registers n with st, failing the test if it is refused.
func (h *harness) registerWith(n *node, st api.SignedTickets) {
	h.t.Helper()
	c, resp, err := h.dial(n.cert, st)
	if err != nil {
		h.t.Fatalf("register %s: %v", n.id, err)
	}
	n.conn, n.session, n.mac, n.ctr = c, [relayproto.SessionLen]byte(resp.Session), resp.Key, 0
	n.rx = relayproto.Replay{}
}

func delivered(t *testing.T, c *net.UDPConn) bool {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, _, err := c.ReadFromUDPAddrPort(make([]byte, 2048))
	return err == nil
}

// Junk sent from a forged copy of a node's address is charged to that
// address's budget; the node's own frames name its session and are paid
// for by the session, so they still get through.
func TestSpoofedSourceCantDrainNodeBudget(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	victim := a.udp.LocalAddr().(*net.UDPAddr).AddrPort()
	spoofed := netip.AddrPortFrom(victim.Addr(), 40000) // same IPv4 address, any port
	junk := append(relayproto.Magic[:], relayproto.TypeData, 0)
	for range sourceBurst + 1 {
		h.r.handleUDP(junk, spoofed, nil)
	}
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("hello")))
	if !delivered(t, b.udp) {
		t.Fatal("the node's authenticated Data was dropped after junk from a forged copy of its address")
	}
	// Echo from the node's bound address has its own pace, outside the
	// drained source budget.
	h.sendUDP(a, relayproto.Echo([12]byte{7}))
	if !delivered(t, a.udp) {
		t.Fatal("Echo from the bound address went unanswered")
	}
}

// A session's MAC failures beyond their pace leave its frames checked
// only within the budget of the address they come from: someone who knows
// the session id can't make the relay check MACs at any rate, and the
// node, from its own address, is still served.
func TestSessionMACFailuresPaced(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	attacker := netip.MustParseAddrPort("192.0.2.7:9")
	var forged [32]byte
	bad := relayproto.Data(a.session, forged[:], 1, b.key, relayproto.ChannelWG, []byte("x"))
	for range failBurst + sourceBurst + 10 {
		h.r.handleUDP(bad, attacker, nil)
	}
	h.r.mu.Lock()
	g := h.r.bySession[a.session]
	failing := !g.fail.has(failRate, failBurst, h.clk.Now().UnixNano(), 1)
	attackerOut := !h.r.sourceLim.allow(sourceKey(attacker.Addr()), h.clk.Now(), 1)
	h.r.mu.Unlock()
	if !failing || !attackerOut {
		t.Fatalf("failures not counted: session over its pace %v, attacker's source empty %v", failing, attackerOut)
	}
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("hello")))
	if !delivered(t, b.udp) {
		t.Fatal("the node's Data was dropped while its session's failures were over their pace")
	}
}

// A cap day more than a day after the clock's came from a clock that was
// wrong: it is not waited for (that would leave one day's cap until then),
// and the counter goes on under the clock's day with its bytes.
func TestCapDayFarAheadDistrusted(t *testing.T) {
	m := newMeter(9*time.Hour, 1000, state.Usage{Day: "2031-01-01", Bytes: 600})
	ahead := false
	m.onAhead = func(string, string) { ahead = true }
	now := t0
	if !m.take(now, 100) || m.u.Day != "2026-11-20" || m.u.Bytes != 700 || !ahead {
		t.Fatalf("far-ahead day kept: day %s, %d bytes, said %v", m.u.Day, m.u.Bytes, ahead)
	}
	refused := 0
	for range 30 {
		now = now.Add(24 * time.Hour)
		if !m.take(now, 100) {
			refused++
		}
	}
	if refused != 0 || m.u.Bytes != 100 {
		t.Fatalf("after 30 days: %d refused, day %s, %d bytes", refused, m.u.Day, m.u.Bytes)
	}
	// One day ahead is a clock stepped back across midnight: still kept.
	m = newMeter(9*time.Hour, 1000, state.Usage{Day: "2026-11-21", Bytes: 600})
	m.roll(t0)
	if m.u.Day != "2026-11-21" || m.u.Bytes != 600 {
		t.Fatalf("next day: %s, %d bytes", m.u.Day, m.u.Bytes)
	}
}

// Non-finite or out-of-range numbers are refused, never read as "no
// limit" or 0.
func TestNonFiniteLimits(t *testing.T) {
	for _, s := range []string{"NaN", "nanGB", "Inf", "+InfTB", "-1", "-InfB", "1e300GB"} {
		if c, err := ParseCap(s); err == nil {
			t.Errorf("ParseCap(%q) = %d, accepted", s, c)
		}
	}
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -1} {
		r := New(Options{Cap: 1000, NodeShare: v, NodeRate: v})
		if r.opt.NodeShare != DefaultNodeShare || r.opt.NodeRate != DefaultNodeRate {
			t.Errorf("New with %v: share %v, rate %v", v, r.opt.NodeShare, r.opt.NodeRate)
		}
	}
}

// The share of the cap is per owner: two nodes of one member use one
// share together.
func TestShareIsPerOwner(t *testing.T) {
	payload := []byte("0123456789")
	frame := len(relayproto.Deliver(testKey, 1, [32]byte{}, 1, payload))
	h := newHarness(t, hopt{cap: uint64(8 * frame), share: 0.25}) // 2 frames per owner
	owned := func(id, owner string) *node {
		n := h.node(id)
		n.cert = h.ca.issueFor(t, id+".test", api.NodeIdentity{NodeID: id, OwnerID: owner, TrancheID: "t1"}.Subject(id+".test"), nil)
		return n
	}
	a1, a2, b := owned("node-a1", "alice"), owned("node-a2", "alice"), owned("node-b", "bob")
	h.register(a1, b.key)
	h.register(a2, b.key)
	h.register(b, a1.key, a2.key)
	for _, n := range []*node{a1, a2, b} {
		h.bind(n)
	}
	h.sendUDP(a1, a1.data(b.key, relayproto.ChannelWG, payload))
	readUDP(t, b.udp)
	h.sendUDP(a2, a2.data(b.key, relayproto.ChannelWG, payload))
	readUDP(t, b.udp)
	h.sendUDP(a2, a2.data(b.key, relayproto.ChannelWG, payload))
	expectStatus(t, readUDP(t, a2.udp), a2.mac, relayproto.StatusLimitReached, b.key)
	// Another owner has its own.
	h.sendUDP(b, b.data(a1.key, relayproto.ChannelWG, payload))
	readUDP(t, a1.udp)
}

// A node can't register a bundle older than one it registered before: the
// newer one may allow less.
func TestOlderBundleRefused(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.registerWith(a, h.ticketsAt(a, t0.Add(-time.Minute)))
	h.registerWith(a, h.ticketsAt(a, t0, b.key)) // newer: fine
	if _, resp, _ := h.dial(a.cert, h.ticketsAt(a, t0.Add(-time.Minute), b.key)); resp.Error == "" {
		t.Fatal("an older bundle registered after a newer one")
	}
	// Even once the newer registration's connection is gone.
	a.conn.Close()
	h.waitFor("registration gone", func(s *state.Status) bool { return len(s.Registrations) == 0 })
	if _, resp, _ := h.dial(a.cert, h.ticketsAt(a, t0.Add(-time.Minute), b.key)); resp.Error == "" {
		t.Fatal("an older bundle registered after the newer one's connection closed")
	}
	h.registerWith(a, h.ticketsAt(a, t0, b.key)) // the same again: fine
}

// A pair the policy no longer allows is not relayed on the strength of the
// sender's older bundle: the destination's newer one leaves the sender out.
func TestPairDroppedByNewerBundle(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.registerWith(a, h.ticketsAt(a, t0.Add(-time.Hour), b.key))
	h.registerWith(b, h.ticketsAt(b, t0.Add(-time.Hour), a.key))
	h.bind(a)
	h.bind(b)
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("before")))
	readUDP(t, b.udp)
	// The pair is removed; b gets its new map and registers it. a keeps
	// its old bundle.
	h.registerWith(b, h.ticketsAt(b, t0))
	h.bind(b)
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("after")))
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusDenied, b.key)
	noUDP(t, b.udp)
	// A pair added: the sender's newer bundle lists it, the destination's
	// older one doesn't yet. That goes through.
	c := h.node("node-c")
	h.registerWith(c, h.ticketsAt(c, t0.Add(time.Minute), b.key))
	h.bind(c)
	h.sendUDP(c, c.data(b.key, relayproto.ChannelWG, []byte("new pair")))
	readUDP(t, b.udp)
}

// With RefuseAnyRelayTickets, a bundle that names no relay is refused and
// one made for this relay is not.
func TestRefuseAnyRelayTickets(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	h.r.opt.RefuseAnyRelayTickets = true
	a := h.node("node-a")
	if _, resp, _ := h.dial(a.cert, h.ticketsAt(a, t0)); resp.Error == "" {
		t.Fatal("a bundle naming no relay was accepted")
	}
	tk := api.Tickets{SrcNode: a.id, SrcKey: a.key[:], Issued: t0, Expires: t0.Add(time.Hour), Relay: "relay-node"}
	h.registerWith(a, bundle(h.ticketKey, tk))
}

// Rotating the ticket key: while the previous key overlaps, bundles under
// either register and registrations stay; once it is retired, those made
// under it are dropped and it registers nothing.
func TestTicketKeyRotation(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	oldPub := h.ticketKey.Public().(ed25519.PublicKey)
	newPub, newKey, _ := ed25519.GenerateKey(rand.Reader)
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key) // under the old key

	cfg, changed := h.r.Apply(api.RelaySyncResponse{TicketKey: newPub, PreviousTicketKeys: [][]byte{oldPub}, Enabled: true})
	if !changed || len(cfg.PreviousTicketKeys) != 1 {
		t.Fatalf("overlap config %+v, changed %v", cfg, changed)
	}
	if h.reg(a) == nil {
		t.Fatal("registration under the previous key dropped during the overlap")
	}
	h.register(b, a.key) // old key, still accepted
	c := h.node("node-c")
	tk := api.Tickets{SrcNode: c.id, SrcKey: c.key[:], Issued: t0, Expires: t0.Add(time.Hour)}
	h.registerWith(c, bundle(newKey, tk))

	// The overlap ends: a and b go, c stays.
	h.r.Apply(api.RelaySyncResponse{TicketKey: newPub, Enabled: true})
	for _, n := range []*node{a, b} {
		n.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := readFrame(n.conn, relayproto.MaxStreamFrame, nil); err == nil {
			t.Fatalf("%s: registration under the retired key still open", n.id)
		}
	}
	if h.reg(a) != nil || h.reg(b) != nil || h.reg(c) == nil {
		t.Fatal("wrong registrations after the old key was retired")
	}
	if _, resp, _ := h.dial(a.cert, h.tickets(a.id, a.key, t0.Add(time.Hour))); resp.Error != "bad ticket signature" {
		t.Fatalf("bundle under the retired key: %q", resp.Error)
	}
	// A restart from the cached configuration keeps the same keys.
	r2 := New(Options{Cap: 1, Config: state.Config{TicketKey: newPub, PreviousTicketKeys: [][]byte{oldPub}}})
	if len(r2.prevKeys) != 1 {
		t.Fatal("previous key not restored from the cache")
	}
}

// What a bundle under a retired ticket key said about when it was issued
// goes with that key: the bundles of the new key register, whatever time
// the old one named.
func TestRetiredTicketKeyLeavesNoIssueTime(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	oldPub := h.ticketKey.Public().(ed25519.PublicKey)
	newPub, newKey, _ := ed25519.GenerateKey(rand.Reader)
	a, b := h.node("node-a"), h.node("node-b")
	under := func(key ed25519.PrivateKey, src *node, srcKey [32]byte, issued time.Time) api.SignedTickets {
		return bundle(key, api.Tickets{SrcNode: src.id, SrcKey: srcKey[:], Issued: issued, Expires: t0.Add(1000 * time.Hour)})
	}
	// Under the old key, both register bundles dated far ahead.
	h.registerWith(a, under(h.ticketKey, a, a.key, t0.Add(500*time.Hour)))
	h.registerWith(b, under(h.ticketKey, b, b.key, t0.Add(500*time.Hour)))

	// While the old key overlaps, the newest bundle of either counts.
	h.r.Apply(api.RelaySyncResponse{TicketKey: newPub, PreviousTicketKeys: [][]byte{oldPub}, Enabled: true})
	if _, resp, _ := h.dial(a.cert, under(newKey, a, a.key, t0)); resp.Error == "" {
		t.Fatal("an older bundle registered during the overlap")
	}
	// Once it is retired, a bundle under the new key registers, and from
	// then on only that key's bundles count.
	h.r.Apply(api.RelaySyncResponse{TicketKey: newPub, Enabled: true})
	h.registerWith(a, under(newKey, a, a.key, t0))
	h.registerWith(b, under(newKey, b, b.key, t0.Add(time.Minute)))
	h.r.Apply(api.RelaySyncResponse{TicketKey: newPub, Enabled: true})
	if _, resp, _ := h.dial(b.cert, under(newKey, b, b.key, t0)); resp.Error == "" {
		t.Fatal("an older bundle registered after a newer one under the new key")
	}
}
