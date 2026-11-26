// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/wireguard"
)

// replyOnly is a peer as the map lists one this node may not open
// connections to (v0.5.8): its id, keys and mesh addresses, nothing else.
func replyOnly(t *testing.T, id, ip string) api.Peer {
	t.Helper()
	p := testPeer(t, id, ip)
	return api.Peer{NodeID: p.NodeID, WGPublicKey: p.WGPublicKey, MLKEMStatic: p.MLKEMStatic, MeshIP4: p.MeshIP4}
}

// mayOpen is the inbound rule the coordinator makes for a peer that may
// open connections to this node.
func mayOpen(p api.Peer) api.InboundRule {
	return api.InboundRule{Peer: p.NodeID, Sources: []netip.Prefix{netip.PrefixFrom(p.MeshIP4, 32)},
		Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}}
}

// Persistent keepalives go only to peers that may open connections to this
// node, and only while it is behind NAT (findings W3). A peer this node may
// not open connections to comes without name, tranche, addresses or
// version, and is a peer all the same: its endpoint is the relay path until
// its handshake shows where it is, and its mesh address is its name.
func TestApplyPeers(t *testing.T) {
	d, ts := enrolledSession(t)
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	natted := false
	ts.behindNAT = func() bool { return natted }

	both := testPeer(t, "desk", "10.96.0.9")                                        // opens here, and is opened from here
	both.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("203.0.113.9:41820")} // (nothing in this test sends)
	out := testPeer(t, "db", "10.96.0.10")                                          // only opened from here
	out.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("203.0.113.10:41820"), netip.MustParseAddrPort("10.97.0.3:41820")}
	in := replyOnly(t, "node-7", "10.98.0.7") // only opens here
	m := testMap(1, both, out, in)
	m.Inbound = []api.InboundRule{mayOpen(both), mayOpen(in)}
	ts.apply(m)

	keepalives := func() map[string]time.Duration {
		got := map[string]time.Duration{}
		for _, p := range []api.Peer{both, out, in} {
			cfg, ok := ts.dp.peer(wgKey(p))
			if !ok {
				t.Fatalf("peer %s is not configured", p.NodeID)
			}
			got[p.NodeID] = cfg.Keepalive
		}
		return got
	}
	for id, ka := range keepalives() {
		if ka != 0 {
			t.Errorf("with a public address, peer %s has a keepalive of %v, want none", id, ka)
		}
	}
	// Behind NAT (the network changed): the same map applied again.
	natted = true
	ts.reapply()
	if got := keepalives(); got["desk"] != 25*time.Second || got["node-7"] != 25*time.Second || got["db"] != 0 {
		t.Errorf("behind NAT, keepalives %v; want 25s toward the peers that may open connections here (desk, node-7) and none toward db", got)
	}

	// Endpoints: a candidate where the map has one (not the one inside the
	// mesh), the relay path where it has none.
	if cfg, _ := ts.dp.peer(wgKey(out)); cfg.Endpoint != out.Endpoints[0] {
		t.Errorf("db's endpoint is %v, want its candidate %v", cfg.Endpoint, out.Endpoints[0])
	}
	if cfg, _ := ts.dp.peer(wgKey(in)); !relaynet.IsVirtual(cfg.Endpoint) {
		t.Errorf("the endpoint of a peer the map gives no address for is %v, want the relay path", cfg.Endpoint)
	}
	if cfg, _ := ts.dp.peer(wgKey(in)); !slices.Equal(cfg.AllowedIPs, []netip.Prefix{netip.MustParsePrefix("10.98.0.7/32")}) {
		t.Errorf("allowed IPs of the reply-only peer: %v", cfg.AllowedIPs)
	}

	// Status: the reply-only peer under its mesh address.
	st := d.Status()
	if len(st.Peers) != 3 {
		t.Fatalf("%d peers in the status, want 3", len(st.Peers))
	}
	for _, p := range st.Peers {
		if p.MeshIP != "10.98.0.7" {
			continue
		}
		if p.Name != "10.98.0.7" || p.FQDN != "" || p.Tranche != "" || p.MayOpen || p.Endpoint != "relay" {
			t.Errorf("status of the reply-only peer: %+v; want its mesh address for a name, no FQDN or tranche, and the relay for an endpoint", p)
		}
	}
	if st.Error != "" {
		t.Errorf("status error %q", st.Error)
	}
}

func TestOpensHere(t *testing.T) {
	a, b, c, e := testPeer(t, "a", "10.96.0.1"), testPeer(t, "b", "10.96.0.2"), testPeer(t, "c", "10.96.0.3"), testPeer(t, "e", "10.97.5.5")
	c.MeshIP6 = netip.MustParseAddr("fd7a:5ab::3")
	m := testMap(1, a, b, c, e)
	m.Inbound = []api.InboundRule{
		{Peer: "a"}, // by its id
		{Sources: []netip.Prefix{netip.MustParsePrefix("fd7a:5ab::3/128")}}, // by an address
		{Sources: []netip.Prefix{netip.MustParsePrefix("10.97.0.0/16")}},    // by a range
	}
	opens := opensHere(m)
	for _, tc := range []struct {
		p    api.Peer
		want bool
	}{{a, true}, {b, false}, {c, true}, {e, true}} {
		if got := opens(&tc.p); got != tc.want {
			t.Errorf("peer %s may open connections here: %v, want %v", tc.p.NodeID, got, tc.want)
		}
	}
	if opens := opensHere(testMap(1, a)); opens(&a) {
		t.Error("with no inbound rules a peer may open connections here")
	}
}

// The PQ exchange is given a peer's own addresses and the relay path; the
// relay path is not put first any more (findings #97).
func TestPQEndpoints(t *testing.T) {
	ap := netip.MustParseAddrPort
	relay := ap("[fd73:7562:7370::7]:2")
	cands := []netip.AddrPort{ap("203.0.113.7:41820"), ap("203.0.113.7:52011"), ap("192.168.1.10:41820"), ap("[2001:db8::2]:41820")}
	want := []netip.AddrPort{ap("203.0.113.7:41821"), ap("192.168.1.10:41821"), ap("[2001:db8::2]:41821"), relay}
	if got := pqEndpoints(cands, 41821, relay); !slices.Equal(got, want) {
		t.Errorf("PQ endpoints %v, want %v", got, want)
	}
	// A peer the map gives no PQ port or address for: the relay path, and
	// whatever its own messages show later.
	for _, got := range [][]netip.AddrPort{pqEndpoints(nil, 0, relay), pqEndpoints(cands, 0, relay), pqEndpoints(nil, 41821, relay)} {
		if !slices.Equal(got, []netip.AddrPort{relay}) {
			t.Errorf("PQ endpoints %v, want the relay path alone", got)
		}
	}
}

// tickets is a ticket bundle as a map carries it (the daemon doesn't check
// its signature: the relay does).
func tickets(t *testing.T, relay string, dsts ...api.Peer) *api.SignedTickets {
	t.Helper()
	now := time.Now()
	tk := api.Tickets{SrcNode: "node-laptop", SrcKey: make([]byte, 32), Issued: now, Expires: now.Add(time.Hour), Relay: relay}
	for _, p := range dsts {
		tk.Dsts = append(tk.Dsts, p.WGPublicKey)
	}
	b, err := json.Marshal(tk)
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	rand.Read(sig)
	return &api.SignedTickets{Payload: b, Sig: sig}
}

// A relay registers with its own ticket bundle when the map has one, and a
// relay with no bundle at all is not used (findings #38, #103).
func TestRelayTicketsPerRelay(t *testing.T) {
	_, ts := enrolledSession(t)
	db := testPeer(t, "db", "10.96.0.9")
	// Relays that nothing answers for: on loopback, port 1.
	relay := func(name string) api.Relay {
		return api.Relay{Name: name, NodeID: "relay-" + name, Identity: name + ".relay." + meshDomain,
			Endpoints: []api.RelayEndpoint{{Transport: "tls", Host: "127.0.0.1", Port: 1}}}
	}
	names := func() []string {
		var out []string
		for _, r := range ts.rel.States() {
			out = append(out, r.Name)
		}
		return out
	}
	m := testMap(1, db)
	m.Relays = []api.Relay{relay("aws"), relay("cafe24")}
	m.RelayTickets = map[string]*api.SignedTickets{"aws": tickets(t, "relay-aws", db)}
	ts.apply(m)
	if got := names(); !slices.Equal(got, []string{"aws"}) {
		t.Errorf("relays in use %v, want only aws: it has a bundle of its own, cafe24 has none and the map no common one", got)
	}
	// With the common bundle too (a coordinator that still serves relays
	// and clients from before v0.5.8): both.
	m = testMap(2, db)
	m.Relays = []api.Relay{relay("aws"), relay("cafe24")}
	m.Tickets = tickets(t, "", db)
	m.RelayTickets = map[string]*api.SignedTickets{"aws": tickets(t, "relay-aws", db)}
	ts.apply(m)
	if got := names(); !slices.Equal(got, []string{"aws", "cafe24"}) {
		t.Errorf("relays in use %v, want aws and cafe24", got)
	}
	// Failed closed: none.
	ts.apply(closedMap(m, time.Now()))
	if got := names(); len(got) != 0 {
		t.Errorf("relays in use after failing closed: %v", got)
	}
}

// A PSK that ended without a successor takes the sessions agreed under it
// along (findings #46): here, a peer whose static ML-KEM key changed.
func TestFailClosedDropsSessions(t *testing.T) {
	_, ts := enrolledSession(t)
	db, web := testPeer(t, "db", "10.96.0.9"), testPeer(t, "web", "10.96.0.10")
	ts.apply(testMap(1, db, web))
	changed := db
	changed.MLKEMStatic = make([]byte, len(db.MLKEMStatic))
	rand.Read(changed.MLKEMStatic)
	ts.apply(testMap(2, changed, web))
	dropped := func() []wireguard.PublicKey {
		ts.dp.mu.Lock()
		defer ts.dp.mu.Unlock()
		return slices.Clone(ts.dp.dropped)
	}
	eventually(t, 5*time.Second, "the sessions of the peer whose key changed were dropped", func() bool { return len(dropped()) > 0 })
	if got := dropped(); len(got) != 1 || got[0] != wgKey(db) {
		t.Fatalf("sessions dropped for %d peers, want only the one whose key changed", len(got))
	}

	// Where the sessions can't be dropped (the kernel refused to take the
	// peer back), the map is applied again: that puts the peer back.
	ts.applyTimes = applyTimes{first: 10 * time.Millisecond, most: 20 * time.Millisecond, closed: 20 * time.Millisecond}
	go ts.maintain(ts.ctx)
	ts.dp.setFail("drop", errTest)
	before := ts.dp.called("peers")
	again := web
	again.MLKEMStatic = make([]byte, len(web.MLKEMStatic))
	rand.Read(again.MLKEMStatic)
	ts.apply(testMap(3, changed, again))
	eventually(t, 5*time.Second, "the map was applied again after a peer's sessions couldn't be dropped", func() bool {
		return ts.dp.called("peers") >= before+2
	})
}

// A session of which a part can't go on (the device's socket, the PQ
// socket) is taken down and another started: at once if it had lasted,
// after a wait that grows if it hadn't (findings P11).
func TestSessionRestartsWhenAPartFails(t *testing.T) {
	pki := newMeshPKI(t)
	d := testDaemon(t)
	pki.enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(week))
	shortStartRetry(d, 30*time.Millisecond, 60*time.Millisecond, 150*time.Millisecond)
	var mu sync.Mutex
	var made []*testSession
	d.openSession = func() (*session, error) {
		// (The daemon's lock is held here; newTestSession takes it.)
		ch := make(chan *testSession, 1)
		go func() { ch <- newTestSession(t, d) }()
		d.mu.Unlock()
		ts := <-ch
		d.mu.Lock()
		mu.Lock()
		made = append(made, ts)
		mu.Unlock()
		return ts.session, nil
	}
	sessions := func() []*testSession {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(made)
	}
	if st, err := d.Up("", "", "", "", ""); err != nil || !st.Running {
		t.Fatalf("up: %v, running %v", err, st.Running)
	}
	first := sessions()[0]

	// It fails right away: taken down, and tried again after the wait.
	start := time.Now()
	first.links.failed(d, errors.New("wgdev: reading the socket: bad file descriptor"))
	if running(d) {
		t.Fatal("a session whose device died soon after it came up was replaced at once")
	}
	if st := d.Status(); !strings.Contains(st.Error, "stopped working") || !strings.Contains(st.Error, "bad file descriptor") {
		t.Errorf("status error %q while the tunnel is down after its device died", st.Error)
	}
	if !first.dp.closed {
		t.Error("the datapath of the session that failed was left open")
	}
	eventually(t, 5*time.Second, "another session was started", func() bool { return running(d) && len(sessions()) == 2 })
	if waited := time.Since(start); waited < 25*time.Millisecond {
		t.Errorf("the next session came %v after one that failed right away, want the wait", waited)
	}

	// The second one lasts, and then fails: replaced at once.
	time.Sleep(200 * time.Millisecond)
	second := sessions()[1]
	second.links.failed(d, errors.New("pq: reading the socket: bad file descriptor"))
	if !running(d) || len(sessions()) != 3 {
		t.Fatalf("a session that had lasted and failed was not replaced at once (%d sessions made, running %v)", len(sessions()), running(d))
	}
	if st := d.Status(); st.Error != "" {
		t.Errorf("status error %q with the new session up", st.Error)
	}
	// A failure reported for a session that is gone changes nothing.
	first.links.failed(d, errTest)
	second.links.failed(d, errTest)
	if !running(d) || len(sessions()) != 3 {
		t.Fatal("a failure reported by a session that was already replaced took the current one down")
	}
	// Down means down: a failure after it starts nothing.
	third := sessions()[2]
	d.Down()
	third.links.failed(d, errTest)
	never(t, 150*time.Millisecond, "a session was started after down", func() bool { return running(d) })
}

// What the device asks about a datagram's source: a virtual address is a
// relay path and one peer's; before the path selector exists nothing is.
func TestLinksRelayedSource(t *testing.T) {
	_, ts := enrolledSession(t)
	db := testPeer(t, "db", "10.96.0.9")
	ts.apply(testMap(1, db))
	l := ts.links
	virt := ts.paths.Virtual(relaynet.Key(wgKey(db)), relaynet.VirtualWGPort)
	direct := netip.MustParseAddrPort("203.0.113.7:41820")
	if !l.isRelay(virt) || l.isRelay(direct) {
		t.Errorf("isRelay: virtual address %v, direct address %v; want true and false", l.isRelay(virt), l.isRelay(direct))
	}
	if k, ok := l.peerOfRelayed(virt); !ok || k != wgKey(db) {
		t.Errorf("peerOfRelayed(%v) = %v, %v; want db's key", virt, k, ok)
	}
	if _, ok := l.peerOfRelayed(direct); ok {
		t.Error("a direct address nobody is held at stands for a peer")
	}
	// Another peer's virtual address is never this peer's.
	unknown := ts.paths.Virtual(relaynet.Key{9}, relaynet.VirtualWGPort)
	if k, ok := l.peerOfRelayed(unknown); ok && k == wgKey(db) {
		t.Error("another key's virtual address stands for db")
	}
	// Before there is a path selector: a virtual address is still a relay
	// path, and nobody's, so the device takes nothing from it.
	early := newLinks()
	if !early.isRelay(virt) || early.isRelay(direct) {
		t.Error("without a path selector, isRelay doesn't go by the virtual prefix alone")
	}
	if _, ok := early.peerOfRelayed(virt); ok {
		t.Error("without a path selector, a virtual address stands for a peer")
	}
	// The device's options carry all of it.
	o := l.deviceOptions(ts.d, nil, nil)
	if o.IsRelay == nil || o.PeerOfRelayed == nil || o.OnInitiation == nil || o.RotationDue == nil || o.OnFatal == nil || o.MTU != wireguard.DefaultMTU {
		t.Errorf("device options lack a hook: %+v", o)
	}
	o.OnInitiation(wgKey(db))
	if due := o.RotationDue(wgKey(db)); !due.IsZero() {
		t.Errorf("rotation due at %v for a peer without a PSK", due)
	}
}
