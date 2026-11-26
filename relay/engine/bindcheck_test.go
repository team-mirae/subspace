// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/relay/state"
)

// registerCaps registers n listing caps and returns what the relay took.
func (h *harness) registerCaps(n *node, caps []string, dsts ...[32]byte) []string {
	h.t.Helper()
	c, resp, err := h.dial(n.cert, h.tickets(n.id, n.key, t0.Add(48*time.Hour), dsts...), caps...)
	if err != nil {
		h.t.Fatalf("register %s: %v", n.id, err)
	}
	n.conn, n.session, n.mac, n.ctr = c, [relayproto.SessionLen]byte(resp.Session), resp.Key, 0
	n.rx = relayproto.Replay{}
	return resp.Caps
}

func addrOf(c *net.UDPConn) netip.AddrPort { return c.LocalAddr().(*net.UDPAddr).AddrPort() }

// bindCheck sends a BindCheck with nonce from sock and returns the BindAck
// that arrives there.
func (h *harness) bindCheck(n *node, sock *net.UDPConn, nonce [relayproto.NonceLen]byte) (confirmed bool, next [relayproto.NonceLen]byte) {
	h.t.Helper()
	if _, err := sock.WriteToUDPAddrPort(relayproto.BindCheck(n.session, n.mac, n.next(), nonce), h.udpAddr); err != nil {
		h.t.Fatal(err)
	}
	ctr, flags, next, obs, err := relayproto.ParseBindAck(readUDP(h.t, sock), n.mac)
	if err != nil || !n.rx.Accept(ctr) {
		h.t.Fatalf("BindAck: %v (counter %d)", err, ctr)
	}
	if obs != addrOf(sock) {
		h.t.Fatalf("BindAck reports %v, sent from %v", obs, addrOf(sock))
	}
	return flags&relayproto.BindConfirmed != 0, next
}

// boundAt is where the relay delivers to n over UDP ("" if nowhere).
func (h *harness) boundAt(n *node) string {
	var s state.Status
	h.r.Snapshot(&s)
	for _, g := range s.Registrations {
		if g.NodeID == n.id {
			return g.UDP
		}
	}
	return ""
}

// In a session that agreed on bind-check, an address gets deliveries only
// after a BindCheck from it echoed the nonce the relay sent there: a Bind
// used to attach whatever source address it claimed (finding #100).
func TestBindCheckConfirms(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	if caps := h.registerCaps(a, []string{api.RelayCapBindCheck, "something-newer"}, b.key); !slices.Equal(caps, []string{api.RelayCapBindCheck}) {
		t.Fatalf("relay took caps %v", caps)
	}
	h.register(b, a.key)
	h.bind(b)
	var zero [relayproto.NonceLen]byte

	// The first BindCheck knows no nonce: answered, nothing bound.
	ok, n1 := h.bindCheck(a, a.udp, zero)
	if ok || n1 == zero || h.boundAt(a) != "" {
		t.Fatalf("first BindCheck: confirmed %v, nonce %x, bound at %q", ok, n1, h.boundAt(a))
	}
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("early")))
	if _, _, p, _ := streamDeliver(readStream(t, a.conn)); string(p) != "early" {
		t.Fatalf("before the binding is confirmed: want delivery on the stream, got %q", p)
	}
	noUDP(t, a.udp)

	// The echo confirms; each BindAck brings the next nonce.
	ok, n2 := h.bindCheck(a, a.udp, n1)
	if !ok || n2 == n1 || h.boundAt(a) != addrOf(a.udp).String() {
		t.Fatalf("echoed nonce: confirmed %v, bound at %q", ok, h.boundAt(a))
	}
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("bound")))
	if _, _, p, err := a.parseDeliver(readUDP(t, a.udp)); err != nil || string(p) != "bound" {
		t.Fatalf("after the confirmation: %q %v", p, err)
	}

	// A nonce is good once: the one just used confirms nothing more.
	if ok, _ := h.bindCheck(a, a.udp, n1); ok {
		t.Fatal("an old nonce confirmed a binding")
	}

	// Bind and Keepalive do nothing in such a session: they would move the
	// binding without the check.
	eve, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer eve.Close()
	eve.WriteToUDPAddrPort(a.bindFrame(), h.udpAddr)
	eve.WriteToUDPAddrPort(a.keepalive(), h.udpAddr)
	time.Sleep(50 * time.Millisecond)
	if got := h.boundAt(a); got != addrOf(a.udp).String() {
		t.Fatalf("a Bind moved the binding to %s", got)
	}
}

// A node can't bind an address it doesn't receive at: the nonce goes there
// and nowhere else, and it only counts coming back from there.
func TestBindCheckSpoofedAddress(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.registerCaps(a, []string{api.RelayCapBindCheck}, b.key)
	h.register(b, a.key)
	h.bind(b)
	var zero [relayproto.NonceLen]byte
	// "victim" stands for an address a's BindCheck claims as its source.
	victim, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer victim.Close()
	victim.WriteToUDPAddrPort(relayproto.BindCheck(a.session, a.mac, a.next(), zero), h.udpAddr)
	// The victim gets one BindAck, no larger than the BindCheck. The nonce
	// in it is all that could confirm the address, and a isn't there to
	// read it (the test reads it in a's place to try what a can't).
	ack := readUDP(t, victim)
	if len(ack) > len(relayproto.BindCheck(a.session, a.mac, 1, zero)) {
		t.Fatalf("%d-byte BindAck to an unconfirmed address", len(ack))
	}
	_, _, nonce, _, err := relayproto.ParseBindAck(ack, a.mac)
	if err != nil {
		t.Fatal(err)
	}
	// Guessing doesn't confirm, and neither does the right nonce from
	// another address.
	victim.WriteToUDPAddrPort(relayproto.BindCheck(a.session, a.mac, a.next(), [relayproto.NonceLen]byte{1}), h.udpAddr)
	readUDP(t, victim)
	if ok, _ := h.bindCheck(a, a.udp, nonce); ok {
		t.Fatal("a nonce sent to one address confirmed another")
	}
	if got := h.boundAt(a); got != "" {
		t.Fatalf("bound at %s without a confirmation", got)
	}
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("for a")))
	if _, _, p, _ := streamDeliver(readStream(t, a.conn)); string(p) != "for a" {
		t.Fatalf("want delivery on the stream, got %q", p)
	}
	noUDP(t, victim)
}

// A node that moves keeps its deliveries: they go to the confirmed address
// until the new one is confirmed, and a binding nobody confirms any more
// goes stale like any other.
func TestBindCheckMoveAndFreshness(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.registerCaps(a, []string{api.RelayCapBindCheck}, b.key)
	h.register(b, a.key)
	h.bind(b)
	var zero [relayproto.NonceLen]byte
	_, n := h.bindCheck(a, a.udp, zero)
	ok, n := h.bindCheck(a, a.udp, n)
	if !ok {
		t.Fatal("not confirmed")
	}
	moved, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer moved.Close()
	// From the new address with the old address's nonce: not yet.
	ok, n = h.bindCheck(a, moved, n)
	if ok || h.boundAt(a) != addrOf(a.udp).String() {
		t.Fatalf("moved before the new address was confirmed (confirmed %v, bound at %s)", ok, h.boundAt(a))
	}
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("old")))
	if _, _, p, _ := a.parseDeliver(readUDP(t, a.udp)); string(p) != "old" {
		t.Fatalf("delivery while moving: %q", p)
	}
	if ok, n = h.bindCheck(a, moved, n); !ok || h.boundAt(a) != addrOf(moved).String() {
		t.Fatalf("new address not confirmed (bound at %s)", h.boundAt(a))
	}
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("new")))
	if _, _, p, _ := a.parseDeliver(readUDP(t, moved)); string(p) != "new" {
		t.Fatalf("delivery after moving: %q", p)
	}
	// An unconfirmed BindCheck doesn't keep a binding fresh.
	h.clk.Add(BindFresh - time.Second)
	if ok, _ := h.bindCheck(a, moved, zero); ok {
		t.Fatal("confirmed without the nonce")
	}
	h.clk.Add(2 * time.Second)
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("stale")))
	if _, _, p, _ := streamDeliver(readStream(t, a.conn)); string(p) != "stale" {
		t.Fatalf("stale binding: want delivery on the stream, got %q", p)
	}
	noUDP(t, moved)
}

// BindAcks go to whatever address a BindCheck names, so a node gets few.
func TestBindAckPaced(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a := h.node("node-a")
	h.registerCaps(a, []string{api.RelayCapBindCheck})
	var zero [relayproto.NonceLen]byte
	for range bindBurst + 10 { // the test clock stands still
		h.sendUDP(a, relayproto.BindCheck(a.session, a.mac, a.next(), zero))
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
	if answered != bindBurst {
		t.Fatalf("%d BindAcks, want the burst of %d", answered, bindBurst)
	}
}

// A relay told to insist on confirmed bindings still serves a node that
// can't confirm one, over its TLS stream: its Bind attaches nothing. That
// closes the way around the check (not listing the capability) once no old
// node is left.
func TestRequireBindCheck(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	h.r.opt.RequireBindCheck = true
	old, cur := h.node("node-old"), h.node("node-new")
	h.registerCaps(old, nil, cur.key)
	h.registerCaps(cur, []string{api.RelayCapBindCheck}, old.key)
	h.sendUDP(old, old.bindFrame())
	h.sendUDP(old, old.keepalive())
	_, n := h.bindCheck(cur, cur.udp, [relayproto.NonceLen]byte{})
	if ok, _ := h.bindCheck(cur, cur.udp, n); !ok {
		t.Fatal("a confirmed binding was refused")
	}
	if got := h.boundAt(old); got != "" {
		t.Fatalf("an unconfirmed binding at %s", got)
	}
	// Both directions still work: UDP in from the old node, the stream out
	// to it.
	h.sendUDP(old, old.data(cur.key, relayproto.ChannelWG, []byte("from old")))
	if _, _, p, err := cur.parseDeliver(readUDP(t, cur.udp)); err != nil || string(p) != "from old" {
		t.Fatalf("delivery from the old node: %q %v", p, err)
	}
	h.sendUDP(cur, cur.data(old.key, relayproto.ChannelWG, []byte("to old")))
	if _, _, p, _ := streamDeliver(readStream(t, old.conn)); string(p) != "to old" {
		t.Fatalf("delivery to the old node: want the stream, got %q", p)
	}
	noUDP(t, old.udp)
}

// Nodes and relays from before bind-check keep working: a node that lists
// no capability gets none and binds with Bind, and a BindCheck in its
// session is ignored.
func TestBindWithoutCapability(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	if caps := h.registerCaps(a, nil, b.key); len(caps) != 0 {
		t.Fatalf("caps %v for a node that listed none", caps)
	}
	if caps := h.registerCaps(b, []string{"not-a-capability"}, a.key); len(caps) != 0 {
		t.Fatalf("unknown capability taken: %v", caps)
	}
	h.sendUDP(a, relayproto.BindCheck(a.session, a.mac, a.next(), [relayproto.NonceLen]byte{}))
	noUDP(t, a.udp)
	if got := h.boundAt(a); got != "" {
		t.Fatalf("a BindCheck bound %s in a session without the capability", got)
	}
	h.bind(a)
	h.bind(b)
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("as before")))
	if _, _, p, _ := a.parseDeliver(readUDP(t, a.udp)); string(p) != "as before" {
		t.Fatalf("delivery: %q", p)
	}
}
