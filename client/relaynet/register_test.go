// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
)

// ownAddr is where a relay on this host sees the Manager's own socket.
func ownAddr(m *Manager) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(m.own.LocalAddr().(*net.UDPAddr).Port))
}

func registered(m *Manager, name string) func() bool {
	return func() bool {
		for _, s := range m.States() {
			if s.Name == name && s.Registered {
				return true
			}
		}
		return false
	}
}

// Every address a relay's name resolves to is dialled, and the UDP address
// used is one of the family the connection was made with. Only the first
// address was tried, for both (finding #126).
func TestDialsEveryAddress(t *testing.T) {
	ca := newTestCA(t)
	fr := startTestRelay(t, ca, true)
	m := newTestManager(t, ca)
	// The relay listens on 127.0.0.1 only; its name also has an IPv6
	// address, listed first, where nothing answers.
	m.cfg.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	info := fr.info("r")
	info.Endpoints[0].Host, info.Endpoints[1].Host = "r.relay.example", "r.relay.example"
	var dst Key
	m.Update([]api.Relay{info}, tickets("", time.Now(), time.Now().Add(time.Hour), dst))
	waitFor(t, "registration over the second address", registered(m, "r"))
	r := m.get("r")
	r.mu.Lock()
	got := r.udpAddr
	r.mu.Unlock()
	if want := fr.udpAddr(); got != want {
		t.Fatalf("UDP address %v, want the one of the connection's family %v", got, want)
	}
	waitFor(t, "the UDP path", func() bool { return m.States()[0].UDP })

	for _, c := range []struct {
		cands []string
		tcp   string
		want  string
	}{
		{[]string{"2001:db8::1", "192.0.2.1", "192.0.2.2"}, "192.0.2.2", "192.0.2.2"}, // the same host
		{[]string{"2001:db8::1", "192.0.2.1"}, "198.51.100.1", "192.0.2.1"},           // the same family
		{[]string{"192.0.2.1", "2001:db8::1"}, "2001:db8::9", "2001:db8::1"},
		{[]string{"2001:db8::1"}, "192.0.2.2", "2001:db8::1"}, // nothing better
		{[]string{"::ffff:192.0.2.1"}, "192.0.2.1", "192.0.2.1"},
	} {
		var cands []netip.Addr
		for _, s := range c.cands {
			cands = append(cands, netip.MustParseAddr(s))
		}
		if got := pickUDP(cands, netip.MustParseAddr(c.tcp)); got != netip.MustParseAddr(c.want) {
			t.Errorf("pickUDP(%v, %s) = %v, want %s", c.cands, c.tcp, got, c.want)
		}
	}
}

// A relay can't make a node register again and again: an Expires in the
// past brings the node back once per minReregister at most (it was once a
// second), and a relay that hangs up after every registration is retried
// with growing waits, like one that refuses them (finding #84).
func TestRelayCantForceReregistration(t *testing.T) {
	ca := newTestCA(t)
	fr := startTestRelay(t, ca, true)
	fr.expires = func() time.Time { return time.Now().Add(-time.Minute) }
	m := newTestManager(t, ca)
	var dst Key
	m.Update([]api.Relay{fr.info("r")}, tickets("", time.Now(), time.Now().Add(time.Hour), dst))
	waitFor(t, "registration", registered(m, "r"))
	time.Sleep(2500 * time.Millisecond)
	if n := len(fr.registrations()); n != 1 {
		t.Fatalf("%d registrations in 2.5 s with a relay that says each has expired, want 1", n)
	}
	if !registered(m, "r")() {
		t.Fatal("registration given up")
	}

	// Hanging up: the waits double from the first.
	fr2 := startTestRelay(t, ca, true)
	fr2.hangUp = true
	m2 := newTestManager(t, ca)
	m2.pace.firstBackoff = 40 * time.Millisecond
	m2.Update([]api.Relay{fr2.info("r")}, tickets("", time.Now(), time.Now().Add(time.Hour), dst))
	time.Sleep(1500 * time.Millisecond)
	// 40, 80, 160, 320, 640 ms: five or six registrations; a wait that
	// starts over each time would give more than thirty.
	if n := len(fr2.registrations()); n < 3 || n > 8 {
		t.Fatalf("%d registrations in 1.5 s with a relay that hangs up after each", n)
	}
}

// Nodes that lose their relay at the same moment (it restarts) come back
// spread out over the wait. In lockstep, those behind one address got in a
// few at a time, the others after a wait twice as long.
func TestNodesReturnSpreadOut(t *testing.T) {
	const nodes, wait = 12, 400 * time.Millisecond
	ca := newTestCA(t)
	var mu sync.Mutex
	var seen []time.Time // when nodes registered
	count := func(n int) func() bool {
		return func() bool { mu.Lock(); defer mu.Unlock(); return len(seen) == n }
	}
	var relays []*testRelay // one for each node: nothing holds any of them up
	for i := range nodes {
		fr := startTestRelay(t, ca, true)
		fr.expires = func() time.Time {
			mu.Lock()
			seen = append(seen, time.Now())
			mu.Unlock()
			return time.Now().Add(time.Hour)
		}
		m := newTestManager(t, ca)
		m.pace.firstBackoff = wait
		m.Update([]api.Relay{fr.info("r")}, tickets("", time.Now(), time.Now().Add(time.Hour), Key{}))
		waitFor(t, "registration", count(i+1))
		waitFor(t, "registration", registered(m, "r"))
		relays = append(relays, fr)
	}
	lost := time.Now()
	for _, fr := range relays {
		fr.mu.Lock()
		fr.cur.Close()
		fr.mu.Unlock()
	}
	waitFor(t, "every node to come back", count(2*nodes))
	mu.Lock()
	defer mu.Unlock()
	back := seen[nodes:]
	if d := back[0].Sub(lost); d < wait/2 {
		t.Errorf("the first was back after %v, want %v at the earliest", d, wait/2)
	}
	if d := back[nodes-1].Sub(back[0]); d < wait/8 {
		t.Errorf("all %d came back within %v of each other", nodes, d)
	}
}

// A map's relays register with their own ticket bundle when the map has
// one, else with the common one (finding #38).
func TestPerRelayTickets(t *testing.T) {
	ca := newTestCA(t)
	own, common := startTestRelay(t, ca, true), startTestRelay(t, ca, true)
	m := newTestManager(t, ca)
	var core, edge Key
	core[0], edge[0] = 1, 2
	now := time.Now()
	all := tickets("", now, now.Add(time.Hour), core, edge)
	forOwn := tickets("relay-own", now, now.Add(time.Hour), core)
	m.UpdateTickets([]api.Relay{own.info("own"), common.info("common")}, all, map[string]*api.SignedTickets{"own": forOwn})
	waitFor(t, "both registrations", func() bool { return registered(m, "own")() && registered(m, "common")() })
	if got := own.registrations()[0].Tickets; string(got.Payload) != string(forOwn.Payload) {
		t.Fatalf("the relay with its own bundle got %s", got.Payload)
	}
	if got := common.registrations()[0].Tickets; string(got.Payload) != string(all.Payload) {
		t.Fatalf("the relay without one got %s", got.Payload)
	}
	// Every registration lists what this node can do.
	if caps := own.registrations()[0].Caps; !slices.Contains(caps, api.RelayCapBindCheck) {
		t.Fatalf("registration caps %v", caps)
	}
	// A relay is offered only for peers its registered bundle names: the
	// relay would refuse the frame, having seen whom it was for.
	if got := m.Usable(core); len(got) != 2 {
		t.Fatalf("relays for a peer both bundles name: %v", got)
	}
	if got := m.Usable(edge); !slices.Equal(got, []string{"common"}) {
		t.Fatalf("relays for a peer only the common bundle names: %v", got)
	}
	// Without the common bundle only the relay that has its own stays.
	m.UpdateTickets([]api.Relay{own.info("own"), common.info("common")}, nil, map[string]*api.SignedTickets{"own": forOwn})
	if st := m.States(); len(st) != 1 || st[0].Name != "own" {
		t.Fatalf("relays kept without a bundle for them: %+v", st)
	}
	// Update, as before, registers the one bundle everywhere.
	m.Update([]api.Relay{own.info("own"), common.info("common")}, all)
	waitFor(t, "the common bundle at both", func() bool {
		a, b := own.registrations(), common.registrations()
		return string(a[len(a)-1].Tickets.Payload) == string(all.Payload) && len(b) == 2 && string(b[1].Tickets.Payload) == string(all.Payload)
	})
}

// A relay that lists the tranches it serves is used only for peers in one
// of them; a peer whose tranche isn't known goes through any relay, and so
// does everyone when a relay lists none (finding #38).
func TestUsableServes(t *testing.T) {
	m := managerWith(t, "aws", "cafe24")
	var core, edge, unknown Key
	core[0], edge[0], unknown[0] = 1, 2, 3
	m.relays["aws"].serves = []string{"core", "cloud"}
	both := []string{"aws", "cafe24"}
	// Before the daemon says who is in which tranche: as before.
	for _, k := range []Key{core, edge, unknown} {
		if got := m.Usable(k); !slices.Equal(got, both) {
			t.Fatalf("no tranches known: %v", got)
		}
	}
	m.SetPeerTranches(map[Key]string{core: "core", edge: "edge"})
	if got := m.Usable(core); !slices.Equal(got, both) {
		t.Fatalf("peer in a served tranche: %v", got)
	}
	if got := m.Usable(edge); !slices.Equal(got, []string{"cafe24"}) {
		t.Fatalf("peer in a tranche aws doesn't serve: %v", got)
	}
	if got := m.Usable(unknown); !slices.Equal(got, both) {
		t.Fatalf("peer of unknown tranche: %v", got)
	}
	// The list follows the map without a reconnection.
	fr := &relay{}
	*fr = relay{name: "aws", ident: "aws.relay.test", eps: []api.RelayEndpoint{{Transport: "tls", Host: "192.0.2.1", Port: 443}}}
	if !fr.sameConn(api.Relay{Name: "aws", Identity: "aws.relay.test", Priority: 7, Serves: []string{"x"}, Endpoints: fr.eps}) {
		t.Fatal("a change of priority or served tranches asks for a new connection")
	}
	if fr.sameConn(api.Relay{Name: "aws", Identity: "aws.relay.test", Endpoints: []api.RelayEndpoint{{Transport: "tls", Host: "192.0.2.2", Port: 443}}}) ||
		fr.sameConn(api.Relay{Name: "aws", Identity: "other.relay.test", Endpoints: fr.eps}) {
		t.Fatal("a new address or identity kept the connection")
	}
}

// A registration is kept while a new map's tickets allow what the
// registered ones allow and more than half their life is left. Every map
// used to cost a TLS connection and handshake per relay (W7).
func TestRegistrationKeptForSameTickets(t *testing.T) {
	ca := newTestCA(t)
	fr := startTestRelay(t, ca, true)
	m := newTestManager(t, ca)
	m.pace.minReregister = 50 * time.Millisecond
	relays := []api.Relay{fr.info("r")}
	var a, b Key
	a[0], b[0] = 1, 2
	now := time.Now()
	count := func() int { return len(fr.registrations()) }
	settled := func(want int, what string) {
		t.Helper()
		waitFor(t, what, func() bool { return count() >= want })
		time.Sleep(150 * time.Millisecond)
		if n := count(); n != want {
			t.Fatalf("%s: %d registrations, want %d", what, n, want)
		}
		if !registered(m, "r")() {
			t.Fatalf("%s: not registered", what)
		}
	}
	m.Update(relays, tickets("", now, now.Add(24*time.Hour), a, b))
	settled(1, "first map")
	// Five more maps: same peers, new times and signatures.
	for i := range 5 {
		at := now.Add(time.Duration(i+1) * time.Minute)
		m.Update(relays, tickets("", at, at.Add(24*time.Hour), b, a))
	}
	settled(1, "maps with the same peers")
	// A peer more, a peer less, another holder key or another relay named:
	// each is something the relay must be told.
	m.Update(relays, tickets("", now, now.Add(24*time.Hour), a))
	settled(2, "a peer less")
	var c Key
	c[0] = 3
	m.Update(relays, tickets("", now, now.Add(24*time.Hour), a, c))
	settled(3, "another peer")
	m.Update(relays, tickets("relay-r", now, now.Add(24*time.Hour), a, c))
	settled(4, "a bundle for this relay by name")
	other := tickets("relay-r", now, now.Add(24*time.Hour), a, c)
	var tk api.Tickets
	json.Unmarshal(other.Payload, &tk)
	tk.SrcKey = []byte("another key of thirty-two bytes!")
	other.Payload, _ = json.Marshal(tk)
	m.Update(relays, other)
	settled(5, "another key of this node")

	// With less than half the registered bundle's life left, the next map's
	// tickets are registered although they say the same.
	m.Update(relays, tickets("", now.Add(-20*time.Hour), now.Add(4*time.Hour), a))
	settled(6, "an old bundle")
	m.Update(relays, tickets("", now, now.Add(24*time.Hour), a))
	settled(7, "new tickets when the registered ones are past half their life")

	// A bundle kept for later is registered when that half is over, without
	// another map.
	at := time.Now()
	m.Update(relays, tickets("", at.Add(-time.Hour), at.Add(time.Hour+1600*time.Millisecond), b)) // half-time: 0.8 s from now
	settled(8, "a bundle near half its life")
	newer := tickets("", at, at.Add(24*time.Hour), b)
	m.Update(relays, newer)
	if n := count(); n != 8 {
		t.Fatalf("registered again before half-time: %d", n)
	}
	waitFor(t, "the newer bundle at half-time", func() bool {
		regs := fr.registrations()
		return len(regs) == 9 && string(regs[8].Tickets.Payload) == string(newer.Payload)
	})

	// Reregister (a renewed certificate) is not held back by any of this.
	m.Reregister()
	settled(10, "Reregister")
}

// Maps that arrive while a registration is being made don't each cost one
// more: the newest tickets are registered once.
func TestMapsDuringRegistration(t *testing.T) {
	ca := newTestCA(t)
	fr := startTestRelay(t, ca, true)
	m := newTestManager(t, ca)
	relays := []api.Relay{fr.info("r")}
	now := time.Now()
	var last *api.SignedTickets
	for i := range 6 {
		var k Key
		k[0] = byte(i + 1)
		last = tickets("", now, now.Add(time.Hour), k)
		m.Update(relays, last)
	}
	waitFor(t, "the newest tickets registered", func() bool {
		regs := fr.registrations()
		return len(regs) > 0 && string(regs[len(regs)-1].Tickets.Payload) == string(last.Payload)
	})
	time.Sleep(200 * time.Millisecond)
	regs := fr.registrations()
	n := 0
	for _, g := range regs {
		if string(g.Tickets.Payload) == string(last.Payload) {
			n++
		}
	}
	if n != 1 || len(regs) > 2 {
		t.Fatalf("%d registrations, %d of them with the newest tickets; want it registered once", len(regs), n)
	}
}

// A session with a relay that confirms bindings: one BindCheck per beat,
// answered by a BindAck that also says UDP works and what this node's
// mapping is. No Bind, no Echo (finding #100, W4).
func TestBindCheckSession(t *testing.T) {
	ca := newTestCA(t)
	fr := startTestRelay(t, ca, true)
	m := newTestManager(t, ca)
	var dst Key
	m.Update([]api.Relay{fr.info("r")}, tickets("", time.Now(), time.Now().Add(time.Hour), dst))
	waitFor(t, "registration", registered(m, "r"))
	own := ownAddr(m)
	// The first BindCheck has no nonce to echo; the relay's answer says so
	// and the second follows at once.
	waitFor(t, "the binding confirmed", func() bool { return fr.boundAt() == own })
	st := m.States()[0]
	if !st.UDP || st.Mapped != own.String() || st.RTT <= 0 {
		t.Fatalf("after the BindAcks: %+v, want UDP working and mapping %v", st, own)
	}
	if n := fr.seen(relayproto.TypeBindCheck); n != 2 {
		t.Fatalf("%d BindChecks to confirm a binding, want 2", n)
	}
	// A later beat: one BindCheck, confirmed at once.
	m.get("r").udpTick()
	waitFor(t, "the next beat", func() bool { return fr.seen(relayproto.TypeBindCheck) == 3 })
	time.Sleep(100 * time.Millisecond)
	if b, e, bc := fr.seen(relayproto.TypeBind), fr.seen(relayproto.TypeEcho), fr.seen(relayproto.TypeBindCheck); b != 0 || e != 0 || bc != 3 {
		t.Fatalf("a beat sent %d Bind, %d Echo, %d BindCheck in all; want 0, 0, 3", b, e, bc)
	}

	// Data goes over UDP on the strength of the BindAck alone.
	got := make(chan byte, 1)
	fr.mu.Lock()
	fr.onUDP = func(typ byte, _ netip.AddrPort) {
		if typ == relayproto.TypeData {
			select {
			case got <- typ:
			default:
			}
		}
	}
	fr.mu.Unlock()
	if err := m.Send("r", dst, relayproto.ChannelWG, []byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("Data didn't go over UDP")
	}
}

// A relay from before v0.5.8 takes no capability: the node binds with Bind
// and learns its mapping from an Echo, as before.
func TestBindWithOldRelay(t *testing.T) {
	ca := newTestCA(t)
	fr := startTestRelay(t, ca, false)
	m := newTestManager(t, ca)
	var dst Key
	m.Update([]api.Relay{fr.info("r")}, tickets("", time.Now(), time.Now().Add(time.Hour), dst))
	waitFor(t, "registration", registered(m, "r"))
	own := ownAddr(m)
	waitFor(t, "the binding", func() bool { return fr.boundAt() == own })
	waitFor(t, "the echo", func() bool { return m.States()[0].Mapped == own.String() })
	if b, e, bc := fr.seen(relayproto.TypeBind), fr.seen(relayproto.TypeEcho), fr.seen(relayproto.TypeBindCheck); b != 1 || e != 1 || bc != 0 {
		t.Fatalf("with an old relay: %d Bind, %d Echo, %d BindCheck; want 1, 1, 0", b, e, bc)
	}
	if !m.States()[0].UDP {
		t.Fatal("UDP path not confirmed by the echo")
	}
}

// An EchoReply carries no MAC. It counts only from the address of the
// relay the echo went to, and not at all for a relay whose BindAcks say the
// same with one (finding #36).
func TestEchoReplyFromRelayOnly(t *testing.T) {
	m := managerWith(t, "r")
	r := m.relays["r"]
	addr := netip.MustParseAddrPort("192.0.2.1:41900")
	r.udpAddr = addr
	lie := netip.MustParseAddrPort("203.0.113.66:6666")
	real := netip.MustParseAddrPort("198.51.100.4:41820")
	var tx [relayproto.TxIDLen]byte
	tx[0] = 7
	m.echoes[tx] = echoWait{r: r, sent: time.Now()}
	// Right transaction id, wrong sender: nothing, and the echo stays open.
	m.HandleUDP(relayproto.EchoReply(tx, lie), netip.MustParseAddrPort("203.0.113.66:41900"))
	m.HandleUDP(relayproto.EchoReply(tx, lie), netip.MustParseAddrPort("192.0.2.1:41901"))
	if r.mapped.IsValid() || !r.udpOK.IsZero() || len(m.echoes) != 1 {
		t.Fatalf("an EchoReply from another address was believed: mapped %v", r.mapped)
	}
	// From the relay's address (as a dual-stack socket reports it).
	m.HandleUDP(relayproto.EchoReply(tx, real), netip.MustParseAddrPort("[::ffff:192.0.2.1]:41900"))
	if r.mapped != real || r.udpOK.IsZero() || len(m.echoes) != 0 {
		t.Fatalf("the relay's EchoReply: mapped %v", r.mapped)
	}

	// A session that confirms bindings: the mapping comes from BindAcks,
	// MAC'd with the session key; an EchoReply changes nothing, whoever
	// sends it.
	key := make([]byte, 32)
	key[0] = 9
	r.key, r.bindCheck = key, true
	m.echoes[tx] = echoWait{r: r, sent: time.Now()}
	m.HandleUDP(relayproto.EchoReply(tx, lie), addr)
	if r.mapped != real {
		t.Fatalf("an EchoReply moved the mapping of a bind-check session to %v", r.mapped)
	}
	m.cfg.SendUDP = func([]byte, netip.AddrPort) error { return nil }
	nonce := [relayproto.NonceLen]byte{1}
	mapped := netip.MustParseAddrPort("198.51.100.4:50001")
	// Forged (another key), from elsewhere, then genuine, then replayed.
	m.HandleUDP(relayproto.BindAck(make([]byte, 32), 1, relayproto.BindConfirmed, nonce, lie), addr)
	m.HandleUDP(relayproto.BindAck(key, 1, relayproto.BindConfirmed, nonce, lie), netip.MustParseAddrPort("203.0.113.66:41900"))
	if r.mapped != real || r.nonce == nonce {
		t.Fatalf("a forged BindAck was believed: mapped %v", r.mapped)
	}
	m.HandleUDP(relayproto.BindAck(key, 1, relayproto.BindConfirmed, nonce, mapped), addr)
	if r.mapped != mapped || r.nonce != nonce {
		t.Fatalf("the relay's BindAck: mapped %v nonce %x", r.mapped, r.nonce)
	}
	m.HandleUDP(relayproto.BindAck(key, 1, relayproto.BindConfirmed, [relayproto.NonceLen]byte{2}, lie), addr)
	if r.mapped != mapped || r.nonce != nonce {
		t.Fatal("a replayed counter was accepted")
	}
	// A BindAck never arrives on the TLS stream.
	m.handleFrame(r, relayproto.BindAck(key, 5, relayproto.BindConfirmed, [relayproto.NonceLen]byte{3}, lie), false)
	if r.mapped != mapped {
		t.Fatal("a BindAck on the stream was believed")
	}
}

// A BindAck that says "not confirmed" is answered with the next BindCheck
// at once, but only a few times per beat: a relay can't keep a node
// sending.
func TestRebindBounded(t *testing.T) {
	m := managerWith(t, "r")
	r := m.relays["r"]
	addr := netip.MustParseAddrPort("192.0.2.1:41900")
	key := make([]byte, 32)
	r.udpAddr, r.key, r.bindCheck = addr, key, true
	sent := 0
	m.cfg.SendUDP = func(b []byte, to netip.AddrPort) error {
		if relayproto.Type(b) != relayproto.TypeBindCheck || to != addr {
			t.Errorf("sent type %#x to %v", relayproto.Type(b), to)
		}
		sent++
		return nil
	}
	r.udpTick()
	for i := range 20 {
		m.HandleUDP(relayproto.BindAck(key, uint64(i+1), 0, [relayproto.NonceLen]byte{byte(i + 1)}, addr), addr)
	}
	if sent != 1+maxRebinds {
		t.Fatalf("%d BindChecks in one beat, want %d", sent, 1+maxRebinds)
	}
	// The next beat starts over, with the newest nonce.
	r.udpTick()
	if sent != 2+maxRebinds || r.rebinds != 0 || r.nonce != ([relayproto.NonceLen]byte{20}) {
		t.Fatalf("next beat: %d sent, %d rebinds, nonce %x", sent, r.rebinds, r.nonce)
	}
}
