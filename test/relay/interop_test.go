// SPDX-License-Identifier: BSD-2-Clause

// Package relay runs the node's relay client (client/relaynet) against the
// relay itself (relay/engine) in one process, on loopback. Each side has
// its own tests against a stand-in for the other, since neither may import
// the other; this is where the two real halves of the protocol meet.
package relay

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/relay/engine"
	"github.com/team-mirae/subspace/relay/state"
)

// mesh is a CA (root, one intermediate), a ticket key and a relay.
type mesh struct {
	t       *testing.T
	pool    *x509.CertPool
	inter   *x509.Certificate
	interK  *ecdsa.PrivateKey
	tickets ed25519.PrivateKey
	relay   *engine.Relay
	info    api.Relay
	udp     netip.AddrPort
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newMesh(t *testing.T) *mesh {
	now := time.Now()
	ca := func(n int64, cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: cn}, IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	}
	rk, ik := newKey(t), newKey(t)
	rd, err := x509.CreateCertificate(rand.Reader, ca(1, "root"), ca(1, "root"), &rk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rd)
	id, err := x509.CreateCertificate(rand.Reader, ca(2, "inter"), root, &ik.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := x509.ParseCertificate(id)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	m := &mesh{t: t, pool: x509.NewCertPool(), inter: inter, interK: ik, tickets: priv}
	m.pool.AddCert(root)

	cert := m.cert("relay-1", "relay", "r1.relay.mesh.test")
	m.relay = engine.New(engine.Options{Cert: cert, Roots: m.pool, Cap: 1e9, NodeShare: 1,
		Config: state.Config{TicketKey: pub, Enabled: true}})
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go m.relay.ServeUDP(uc)
	go m.relay.ServeTLS(tl)
	t.Cleanup(func() { uc.Close(); tl.Close() })
	m.udp = uc.LocalAddr().(*net.UDPAddr).AddrPort()
	m.info = api.Relay{Name: "r1", NodeID: "relay-1", Identity: "r1.relay.mesh.test", Endpoints: []api.RelayEndpoint{
		{Transport: "tls", Host: "127.0.0.1", Port: uint16(tl.Addr().(*net.TCPAddr).Port)},
		{Transport: "udp", Host: "127.0.0.1", Port: m.udp.Port()}}}
	return m
}

// cert issues a node identity certificate.
func (m *mesh) cert(nodeID, tranche, fqdn string) *tls.Certificate {
	k := newKey(m.t)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: api.NodeIdentity{NodeID: nodeID, OwnerID: "u1", TrancheID: tranche}.Subject(fqdn),
		DNSNames: []string{fqdn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	d, err := x509.CreateCertificate(rand.Reader, tmpl, m.inter, &k.PublicKey, m.interK)
	if err != nil {
		m.t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(d)
	return &tls.Certificate{Certificate: [][]byte{d, m.inter.Raw}, PrivateKey: k, Leaf: leaf}
}

// node is a relaynet.Manager with a WireGuard key and what it was
// delivered.
type node struct {
	id  string
	key relaynet.Key
	m   *relaynet.Manager
	mu  sync.Mutex
	got []string
}

// newNode starts a node in tranche; sendUDP nil means its own socket.
func (m *mesh) node(id, tranche string, sendUDP func([]byte, netip.AddrPort) error) *node {
	n := &node{id: id}
	rand.Read(n.key[:])
	cert := m.cert(id, tranche, id+".core.mesh.test")
	mgr, err := relaynet.New(relaynet.Config{Self: n.key, Roots: m.pool, SendUDP: sendUDP,
		Cert:   func() (*tls.Certificate, error) { return cert, nil },
		IsPeer: func(relaynet.Key) bool { return true },
		Deliver: func(src relaynet.Key, ch byte, payload []byte) {
			n.mu.Lock()
			n.got = append(n.got, string(payload))
			n.mu.Unlock()
		}})
	if err != nil {
		m.t.Fatal(err)
	}
	m.t.Cleanup(mgr.Close)
	n.m = mgr
	return n
}

// bundle signs tickets for n to dsts, made for the relay with that node id
// ("": any relay, as coordinators before v0.5.8 issue them).
func (m *mesh) bundle(n *node, relay string, dsts ...*node) *api.SignedTickets {
	tk := api.Tickets{SrcNode: n.id, SrcKey: n.key[:], Issued: time.Now(), Expires: time.Now().Add(time.Hour), Relay: relay}
	for _, d := range dsts {
		tk.Dsts = append(tk.Dsts, d.key[:])
	}
	b, _ := json.Marshal(tk)
	return &api.SignedTickets{Payload: b, Sig: ed25519.Sign(m.tickets, b)}
}

func (n *node) state() relaynet.RelayState {
	if st := n.m.States(); len(st) == 1 {
		return st[0]
	}
	return relaynet.RelayState{}
}

func (n *node) received() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.got)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// egress is what the relay has forwarded today, in bytes.
func (m *mesh) egress() uint64 {
	var s state.Status
	m.relay.Snapshot(&s)
	return s.EgressBytes
}

// registration is the relay's view of a node ("" fields: not there).
func (m *mesh) registration(id string) (udp string, ok bool) {
	var s state.Status
	m.relay.Snapshot(&s)
	for _, g := range s.Registrations {
		if g.NodeID == id {
			return g.UDP, true
		}
	}
	return "", false
}

// A node and a relay of this version: the session confirms bindings, the
// node's mapping comes from the relay's BindAck, and frames go over UDP
// both ways, delivered in the compact form.
func TestBindCheckEndToEnd(t *testing.T) {
	m := newMesh(t)
	a, b := m.node("node-a", "core", nil), m.node("node-b", "core", nil)
	a.m.Update([]api.Relay{m.info}, m.bundle(a, "", b))
	b.m.Update([]api.Relay{m.info}, m.bundle(b, "", a))
	for _, n := range []*node{a, b} {
		waitFor(t, n.id+" bound at the relay", func() bool {
			udp, _ := m.registration(n.id)
			st := n.state()
			return udp != "" && st.Registered && st.UDP && st.Mapped == udp
		})
		if st := n.state(); st.Error != "" || st.RTT <= 0 {
			t.Fatalf("%s: %+v", n.id, st)
		}
	}
	// The binding the relay holds is the address the node was told it has.
	if udp, _ := m.registration("node-a"); !strings.HasPrefix(udp, "127.0.0.1:") {
		t.Fatalf("node-a bound at %q", udp)
	}
	for i, pair := range [][2]*node{{a, b}, {b, a}} {
		from, to := pair[0], pair[1]
		msg := "hello " + to.id
		if err := from.m.Send("r1", to.key, relayproto.ChannelWG, []byte(msg)); err != nil {
			t.Fatal(err)
		}
		waitFor(t, to.id+" to get a frame", func() bool { return slices.Contains(to.received(), msg) })
		var s state.Status
		m.relay.Snapshot(&s)
		// Counted as a UDP delivery each: counter and MAC, no stream framing.
		// Both ends take the compact form.
		if want := uint64((i + 1) * relayproto.CompactLen(0, relayproto.ChannelWG, []byte(msg), true)); s.EgressBytes != want {
			t.Fatalf("relay egress %d after %d deliveries, want %d (over UDP)", s.EgressBytes, i+1, want)
		}
	}
}

// A node whose UDP never arrives stays registered and reachable over its
// TLS stream, with or without the capability.
func TestStreamOnlyNode(t *testing.T) {
	m := newMesh(t)
	a := m.node("node-a", "core", nil)
	c := m.node("node-c", "core", func([]byte, netip.AddrPort) error { return nil }) // UDP goes nowhere
	a.m.Update([]api.Relay{m.info}, m.bundle(a, "", c))
	c.m.Update([]api.Relay{m.info}, m.bundle(c, "", a))
	waitFor(t, "both registered", func() bool {
		ua, okA := m.registration("node-a")
		_, okC := m.registration("node-c")
		return okA && okC && ua != "" && a.state().UDP && c.state().Registered
	})
	if udp, _ := m.registration("node-c"); udp != "" || c.state().UDP {
		t.Fatalf("a node without UDP is bound at %q", udp)
	}
	if err := a.m.Send("r1", c.key, relayproto.ChannelPQ, []byte("down the stream")); err != nil {
		t.Fatal(err)
	}
	if err := c.m.Send("r1", a.key, relayproto.ChannelWG, []byte("up the stream")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "frames both ways", func() bool {
		return slices.Contains(c.received(), "down the stream") && slices.Contains(a.received(), "up the stream")
	})
}

// A relay that serves some tranches refuses the nodes of others, and the
// node reports why; a bundle made for this relay registers, one made for
// another doesn't, and the node offers the relay only for the peers its
// bundle names (findings #38, #103).
func TestServesAndPerRelayTickets(t *testing.T) {
	m := newMesh(t)
	pub := m.tickets.Public().(ed25519.PublicKey)
	m.relay.Apply(api.RelaySyncResponse{TicketKey: pub, Enabled: true, Serves: []string{"core"}})
	core, core2, edge := m.node("node-core", "core", nil), m.node("node-core2", "core", nil), m.node("node-edge", "edge", nil)
	info := m.info
	info.Serves = []string{"core"} // tranche names in the map; ids in the relay's list (the same here)

	edge.m.Update([]api.Relay{info}, m.bundle(edge, "", core))
	waitFor(t, "the edge node's registration to be refused", func() bool { return strings.Contains(edge.state().Error, "tranche") })
	if _, ok := m.registration("node-edge"); ok || edge.state().Registered {
		t.Fatal("a node of a tranche the relay doesn't serve is registered")
	}

	// The map's bundle for this relay names only the core peer; the common
	// one names both.
	common := m.bundle(core, "", core2, edge)
	core.m.UpdateTickets([]api.Relay{info}, common, map[string]*api.SignedTickets{"r1": m.bundle(core, "relay-1", core2)})
	core.m.SetPeerTranches(map[relaynet.Key]string{core2.key: "core", edge.key: "edge"})
	core2.m.Update([]api.Relay{info}, m.bundle(core2, "", core))
	waitFor(t, "the core nodes' registrations", func() bool { return core.state().Registered && core2.state().Registered })
	if got := core.m.Usable(core2.key); !slices.Equal(got, []string{"r1"}) {
		t.Fatalf("relays for a served peer: %v", got)
	}
	if got := core.m.Usable(edge.key); len(got) != 0 {
		t.Fatalf("relays for a peer the relay doesn't serve: %v", got)
	}
	if err := core.m.Send("r1", core2.key, relayproto.ChannelWG, []byte("core to core")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a frame between served nodes", func() bool { return slices.Contains(core2.received(), "core to core") })

	// A bundle made for another relay is refused here.
	other := m.node("node-other", "core", nil)
	other.m.UpdateTickets([]api.Relay{info}, nil, map[string]*api.SignedTickets{"r1": m.bundle(other, "relay-2", core)})
	waitFor(t, "a bundle for another relay to be refused", func() bool { return strings.Contains(other.state().Error, "another relay") })
}

// A map with the same peers leaves the registration alone; one with another
// peer registers again over a second connection, and the new session is
// bound over UDP like the first (W7).
func TestRegistrationAcrossMaps(t *testing.T) {
	m := newMesh(t)
	a, b, c := m.node("node-a", "core", nil), m.node("node-b", "core", nil), m.node("node-c", "core", nil)
	expires := func() time.Time {
		var s state.Status
		m.relay.Snapshot(&s)
		for _, g := range s.Registrations {
			if g.NodeID == "node-a" {
				return g.Expires
			}
		}
		return time.Time{}
	}
	a.m.Update([]api.Relay{m.info}, m.bundle(a, "", b))
	b.m.Update([]api.Relay{m.info}, m.bundle(b, "", a))
	waitFor(t, "node-a bound", func() bool { udp, _ := m.registration("node-a"); return udp != "" && a.state().UDP })
	first := expires()
	for range 3 {
		time.Sleep(20 * time.Millisecond)
		a.m.Update([]api.Relay{m.info}, m.bundle(a, "", b)) // signed again, a little later
	}
	time.Sleep(200 * time.Millisecond)
	if got := expires(); !got.Equal(first) {
		t.Fatalf("registered again for a map with the same peers (expires %v, was %v)", got, first)
	}
	a.m.Update([]api.Relay{m.info}, m.bundle(a, "", b, c))
	waitFor(t, "the new bundle registered and bound", func() bool {
		udp, ok := m.registration("node-a")
		return ok && udp != "" && expires().After(first)
	})
	if len(a.m.Usable(c.key)) != 1 || !a.state().Registered {
		t.Fatalf("after the new registration: %+v", a.state())
	}
	if err := b.m.Send("r1", a.key, relayproto.ChannelWG, []byte("after")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a frame on the new session", func() bool { return slices.Contains(a.received(), "after") })
}
