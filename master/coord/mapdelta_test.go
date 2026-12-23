// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// deltaClient is a node's client that takes maps as what changed in the one
// it holds, as the client in client/control does.
type deltaClient struct {
	w    *world
	n    *node
	req  api.SyncRequest
	held *api.SignedNetMap // the map it holds
	keys map[string][]byte // its peers' ML-KEM keys
}

func (w *world) deltaClient(n *node) *deltaClient {
	return &deltaClient{w: w, n: n, req: api.SyncRequest{WGPort: 51820, PQPort: 51821, Caps: []string{api.SyncCapKEMHash, api.SyncCapMapDelta},
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.168.1.10:51820")}}, keys: map[string][]byte{}}
}

// ask syncs and returns the answer without taking it: how it came ("whole",
// "changes", or "" with the status when it is no map), the signed map made
// of it, and its size.
func (d *deltaClient) ask() (how string, code int, sm *api.SignedNetMap, size int) {
	d.w.t.Helper()
	d.req.MapHash = nil
	if d.held != nil {
		d.req.MapHash = api.MapHash(d.held.Payload)
	}
	b, _ := json.Marshal(d.req)
	resp, err := d.n.client.Post(d.w.srv.URL+api.PathSync, "application/json", bytes.NewReader(b))
	if err != nil {
		d.w.t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", resp.StatusCode, nil, buf.Len()
	}
	if resp.Header.Get("Content-Type") == api.ContentTypeMapDelta {
		if sm, err = api.ApplyMapDelta(d.held.Payload, buf.Bytes(), 1<<20); err != nil {
			d.w.t.Fatalf("changes that don't apply to the map the request named: %v", err)
		}
		return "changes", resp.StatusCode, sm, buf.Len()
	}
	sm = &api.SignedNetMap{}
	if err := json.Unmarshal(buf.Bytes(), sm); err != nil {
		d.w.t.Fatal(err)
	}
	return "whole", resp.StatusCode, sm, buf.Len()
}

// take makes sm the map held and returns it, with how many of its peers'
// keys it named by hash.
func (d *deltaClient) take(sm *api.SignedNetMap) (m *api.NetMap, hashed int) {
	d.w.t.Helper()
	m, err := sm.Verify(d.n.result.CoordinatorKey)
	if err != nil {
		d.w.t.Fatal(err)
	}
	for _, p := range m.Peers {
		if len(p.MLKEMHash) != 0 {
			hashed++
		}
	}
	if missing := m.ResolveKEM(func(id string) []byte { return d.keys[id] }); len(missing) != 0 {
		d.w.t.Fatalf("the map names keys the node doesn't hold: %v", missing)
	}
	clear(d.keys)
	for _, p := range m.Peers {
		if !bytes.Equal(p.MLKEMStatic, d.w.nodeRow(p.NodeID).MLKEMStatic) {
			d.w.t.Fatalf("peer %s has another node's key", p.NodeID)
		}
		d.keys[p.NodeID] = p.MLKEMStatic
	}
	d.held, d.req.KnownVersion = sm, m.Version
	return m, hashed
}

// next asks, wants the answer to come as how, and takes it.
func (d *deltaClient) next(what, how string) (m *api.NetMap, size int) {
	d.w.t.Helper()
	got, code, sm, size := d.ask()
	if got != how || sm == nil {
		d.w.t.Fatalf("%s: %q (%d, %d bytes), want %q", what, got, code, size, how)
	}
	m, _ = d.take(sm)
	return m, size
}

// mover returns a function that gives a node another address with each call.
func (w *world) mover(n *node) func() netip.AddrPort {
	port := uint16(40000)
	return func() netip.AddrPort {
		port++
		a := netip.AddrPortFrom(netip.MustParseAddr("192.168.7.7"), port)
		w.syncWith(n, api.SyncRequest{WGPort: port, PQPort: port + 1, Endpoints: []netip.AddrPort{a}})
		return a
	}
}

func endpointsOf(m *api.NetMap, id string) []netip.AddrPort {
	for _, p := range m.Peers {
		if p.NodeID == id {
			return p.Endpoints
		}
	}
	return nil
}

// A client that lists map-delta is sent each map after the first as what
// changed in the one it names, and what it makes of that is the map the
// coordinator signed. A change of an address, a new peer, a revocation and a
// new lease all come this way. Nobody else gets one.
func TestMapDeltas(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 100 * time.Millisecond
	w.c.WithholdFromOldClients = true
	now := time.Now()
	w.setClock(func() time.Time { return now })
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	for _, name := range []string{"web1", "web2", "web3"} {
		w.sync(w.enroll(name, "edge"), 0)
	}
	move := w.mover(vps)
	move()
	d := w.deltaClient(mac)
	m1, _ := d.next("the first map", "whole")
	// Nothing changed: no map.
	if how, code, _, _ := d.ask(); code != http.StatusNoContent {
		t.Fatalf("nothing changed: %q, %d", how, code)
	}

	// A peer moves. (The map before had every key, this one none: a few
	// bytes per peer more, once.)
	at := move()
	m2, size := d.next("a peer moved", "changes")
	if e := endpointsOf(m2, vps.result.NodeID); len(e) == 0 || e[0] != at || len(m2.Peers) != len(m1.Peers) || m2.Version == m1.Version {
		t.Fatalf("the map made of the changes has vps at %v, want %v", e, at)
	}
	at = move()
	m3, size := d.next("a peer moved again", "changes")
	if e := endpointsOf(m3, vps.result.NodeID); len(e) == 0 || e[0] != at {
		t.Fatalf("the map made of the changes has vps at %v, want %v", e, at)
	}
	if change := size - len(d.held.Sig); change > 1200 {
		t.Errorf("one address changed: %d bytes besides the signature, of a map of %d", change, len(d.held.Payload))
	}

	// The lease is half over, and nothing else changed.
	now = now.Add(api.NetMapLeaseValid/2 + time.Minute)
	m4, size := d.next("the lease half over", "changes")
	if want := now.Add(api.NetMapLeaseValid); !m4.LeaseExpires.Equal(want.UTC()) || !m4.Issued.Equal(now.UTC()) {
		t.Fatalf("the renewed map: issued %v, lease to %v, want %v and %v", m4.Issued, m4.LeaseExpires, now, want)
	}
	if change := size - len(d.held.Sig); change > 1200 {
		t.Errorf("a new lease: %d bytes besides the signature", change)
	}

	// A peer joins: with its key. Another is quarantined: gone.
	pi := w.enroll("pi", "core")
	w.sync(pi, 0)
	m5, _ := d.next("a peer joined", "changes")
	if len(m5.Peers) != len(m4.Peers)+1 {
		t.Fatalf("%d peers after one joined %d", len(m5.Peers), len(m4.Peers))
	}
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	how, _, sm, _ := d.ask()
	m6, _ := d.take(sm)
	if how != "changes" || len(m6.Peers) != len(m5.Peers)-1 || endpointsOf(m6, vps.result.NodeID) != nil || len(m6.RevokedSerials) == 0 {
		t.Fatalf("a peer was quarantined: %q, %d peers of %d, revoked %v", how, len(m6.Peers), len(m5.Peers), m6.RevokedSerials)
	}
	// This node is: next to nothing is left of its map, and what is comes
	// whole or not, whichever is shorter; and back.
	w.setNodeStatus(mac.result.NodeID, model.NodeQuarantined)
	_, _, sm, _ = d.ask()
	if m, _ := d.take(sm); !m.Quarantined || len(m.Peers) != 0 {
		t.Fatalf("this node was quarantined: %+v", m)
	}
	w.setNodeStatus(mac.result.NodeID, model.NodeActive)
	_, _, sm, _ = d.ask()
	if m, hashed := d.take(sm); m.Quarantined || len(m.Peers) != len(m6.Peers) || hashed != 0 {
		t.Fatalf("this node is active again: %d peers, %d keys by hash (it held none)", len(m.Peers), hashed)
	}

	// What the client says is what counts. It asks for the map whole:
	// whole. It names a map nobody made: whole.
	w.setNodeStatus(vps.result.NodeID, model.NodeActive)
	held := d.held
	d.held = nil
	if how, _, _, _ := d.ask(); how != "whole" {
		t.Fatalf("a request that names no map: %q", how)
	}
	d.held = &api.SignedNetMap{Payload: []byte("no map")}
	if how, _, _, _ := d.ask(); how != "whole" {
		t.Fatalf("a request that names an unknown map: %q", how)
	}
	d.held = held

	// Another node's map is no map of this one's.
	other := w.deltaClient(pi)
	other.next("another node's first map", "whole")
	d.held = other.held
	if how, _, _, _ := d.ask(); how != "whole" {
		t.Fatalf("a request that names another node's map: %q", how)
	}

	// A client that doesn't list the capability gets maps whole, whatever
	// else it sends.
	old := w.deltaClient(pi)
	old.req.Caps = []string{api.SyncCapKEMHash}
	old.next("an older client's map", "whole")
	w.sync(w.enroll("late", "core"), 0)
	old.next("an older client's next map", "whole")

	// Each request says so for itself: a client put back to an older version
	// gets the next map whole, although the one it names was sent to the
	// version before it. The keys it holds still come by hash.
	_, _, sm, _ = d.ask()
	d.take(sm)
	move()
	d.next("a client that lists the capability", "changes")
	move()
	d.req.Caps = []string{api.SyncCapKEMHash}
	how, _, sm, _ = d.ask()
	if _, hashed := d.take(sm); how != "whole" || hashed == 0 {
		t.Fatalf("the same client, no longer listing it: %q, %d keys by hash", how, hashed)
	}
}

// A map that was sent and never arrived (the node had just gone to sleep):
// the next is made from the one the node does hold, and doesn't come with
// every key again. Older clients get theirs whole, with the keys by hash
// all the same.
func TestLostMap(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 100 * time.Millisecond
	w.c.ResendEvery = time.Minute
	now := time.Now()
	w.setClock(func() time.Time { return now })
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	w.sync(w.enroll("web1", "edge"), 0)
	move := w.mover(vps)
	move()
	now = now.Add(2 * api.NetMapLeaseValid) // everyone enrolled two days ago
	d := w.deltaClient(mac)
	d.next("the first map", "whole")
	move()
	if how, _, sm, _ := d.ask(); how != "changes" || sm == nil {
		t.Fatalf("the map that gets lost: %q", how)
	}
	// Not taken. The same again, and after another change.
	_, code, sm, _ := d.ask()
	if code != http.StatusOK {
		t.Fatalf("the lost map asked for again: %d", code)
	}
	d.take(sm)
	d.ask() // nothing new
	move()
	d.ask() // lost
	at := move()
	how, _, sm, _ := d.ask()
	m, hashed := d.take(sm)
	if e := endpointsOf(m, vps.result.NodeID); how != "changes" || hashed != 2 || len(e) == 0 || e[0] != at {
		t.Fatalf("after a lost map and another change: %q, %d keys by hash, vps at %v, want %v", how, hashed, e, at)
	}

	old := w.deltaClient(mac)
	old.req.Caps, old.keys = []string{api.SyncCapKEMHash}, d.keys
	old.req.KnownVersion = 1 // some map of before
	how, _, sm, _ = old.ask()
	if m, err := sm.Verify(mac.result.CoordinatorKey); how != "whole" || err != nil || len(m.Peers[0].MLKEMHash) == 0 || len(m.Peers[1].MLKEMHash) == 0 {
		t.Fatalf("an older client that lost a map: %q, %v; want it whole with the keys by hash", how, err)
	}
	// It doesn't have them after all: it gets them at once, although it was
	// sent this map a moment ago; and then not again for a while.
	old.req.NeedKEM = true
	_, code, sm, _ = old.ask()
	if code != http.StatusOK {
		t.Fatalf("a node that lacks a key named by hash: %d, want the keys at once", code)
	}
	if _, hashed := old.take(sm); hashed != 0 {
		t.Fatalf("%d keys by hash for a node that asked for them", hashed)
	}
	old.req.KnownVersion = 1
	if _, code, _, _ := old.ask(); code != http.StatusNoContent {
		t.Fatalf("the keys asked for again within the minute: %d, want 204", code)
	}
}

// After a restart the coordinator has none of the maps nodes hold. The
// first one goes out whole, but with keys only for the peers that enrolled
// within a day: a node that holds a map holds the keys of the others. (A
// node that holds none gets them all.) The next is changes again.
func TestMapAfterRestart(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 100 * time.Millisecond
	now := time.Now()
	w.setClock(func() time.Time { return now })
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	w.sync(w.enroll("web1", "edge"), 0)
	move := w.mover(vps)
	move()
	d := w.deltaClient(mac)
	d.next("the first map", "whole")
	now = now.Add(2 * api.NetMapLeaseValid)
	pi := w.enroll("pi", "core") // the store's clock is the test's
	_, _, sm, _ := d.ask()
	d.take(sm)

	w2 := w.restart()
	w2.mover(vps)()
	w2.sync(pi, 0)
	d.w = w2
	how, _, sm, _ := d.ask()
	m, hashed := d.take(sm)
	if how != "whole" || hashed != 2 || len(m.Peers) != 3 {
		t.Fatalf("the first map after a restart: %q, %d of %d keys by hash; want it whole, with the key of the one new peer", how, hashed, len(m.Peers))
	}
	for _, p := range m.Peers {
		if p.NodeID == pi.result.NodeID && len(p.MLKEMHash) != 0 {
			t.Fatal("the key of a peer that enrolled just now is named by hash")
		}
	}
	w2.mover(pi)()
	d.next("the one after it", "changes")

	// The guess was wrong: the node lacks a key. It asks, and has it.
	w3 := w2.restart()
	d.w = w3
	delete(d.keys, vps.result.NodeID)
	_, _, sm, _ = d.ask()
	if m, _ := sm.Verify(mac.result.CoordinatorKey); len(m.ResolveKEM(func(id string) []byte { return d.keys[id] })) != 1 {
		t.Fatal("the map after a restart doesn't name vps's key by hash")
	}
	d.req.NeedKEM = true
	_, code, sm, _ := d.ask()
	if code != http.StatusOK {
		t.Fatalf("asked for the keys: %d", code)
	}
	if _, hashed := d.take(sm); hashed != 0 {
		t.Fatalf("asked for the keys: %d still by hash", hashed)
	}
	d.req.NeedKEM = false

	// A node whose map ran out while it slept holds none that counts
	// (known_version 0), but names it: it has the keys, and what changed is
	// enough for it.
	d.req.KnownVersion = 0
	d.next("a node whose lease ran out", "changes")
	// One that holds nothing at all gets everything.
	fresh := w3.deltaClient(mac)
	how, _, sm, _ = fresh.ask()
	if _, hashed := fresh.take(sm); how != "whole" || hashed != 0 {
		t.Fatalf("a node that holds no map: %q, %d keys by hash", how, hashed)
	}
}

// The policy's changes reach a node that takes deltas exactly as they reach
// one that doesn't, whatever happens and in whatever order: after every
// step both hold a map that says the same.
func TestMapDeltasSayTheSame(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 50 * time.Millisecond
	now := time.Now()
	w.setClock(func() time.Time { return now })
	mac, vps, web := w.enroll("mac", "core"), w.enroll("vps", "cloud"), w.enroll("web1", "edge")
	d := w.deltaClient(vps)
	moveMac, moveWeb := w.mover(mac), w.mover(web)
	same := func(step string) {
		t.Helper()
		if _, code, sm, _ := d.ask(); code == http.StatusOK {
			d.take(sm)
		}
		// The whole map of this moment, for the same node (asked for by
		// another client of its; it changes what the coordinator thinks the
		// node holds, which the hash in the next request puts right).
		whole, code := w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, Endpoints: d.req.Endpoints})
		if code != http.StatusOK {
			t.Fatalf("%s: the whole map: %d", step, code)
		}
		got, err := d.held.Verify(vps.result.CoordinatorKey)
		if err != nil {
			t.Fatal(err)
		}
		got.ResolveKEM(func(id string) []byte { return d.keys[id] })
		for _, m := range []*api.NetMap{got, whole} {
			m.Version, m.Issued, m.LeaseExpires, m.Tickets, m.RelayTickets = 0, time.Time{}, time.Time{}, nil, nil
			for i := range m.Peers {
				m.Peers[i].MLKEMHash = nil // resolved into the key
			}
		}
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(whole)
		if !bytes.Equal(a, b) {
			t.Fatalf("%s: the map made of changes (%d bytes) and the whole one (%d) differ", step, len(a), len(b))
		}
	}
	same("the start")
	moveMac()
	same("mac moved")
	moveWeb()
	moveMac()
	same("web and mac moved")
	w.setNodeStatus(web.result.NodeID, model.NodeQuarantined)
	same("web quarantined")
	ends := now.Add(time.Hour)
	if err := w.c.Store.Update(host, "pinhole.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Pinholes, model.Pinhole{ID: db.NewID(), FromNodeID: vps.result.NodeID, ToNodeID: mac.result.NodeID,
			Ports: []model.PortRange{{Proto: "tcp", From: 5000, To: 5000}}, Reason: "test pinhole", CreatedBy: w.alice.ID, CreatedAt: now, ExpiresAt: ends})
	}); err != nil {
		t.Fatal(err)
	}
	same("a pinhole")
	now = ends.Add(time.Second)
	w.touch(1) // what RunExpiries does at that moment: every waiting sync looks again
	same("the pinhole over")
	w.setNodeStatus(web.result.NodeID, model.NodeActive)
	same("web back")
	now = now.Add(api.NetMapLeaseValid)
	same("a day later")
}

// Many syncs at once, for the race detector.
func TestMapDeltasConcurrently(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 30 * time.Millisecond
	var nodes []*node
	for _, name := range []string{"a", "b", "c", "d"} {
		nodes = append(nodes, w.enroll(name, "core"))
	}
	var wg sync.WaitGroup
	for i, n := range nodes {
		d := w.deltaClient(n)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 12 {
				d.req.WGPort = uint16(42000 + 100*i + j/2)
				if _, code, sm, _ := d.ask(); code == http.StatusOK && j%5 != 4 { // some get lost
					d.take(sm)
				}
			}
		}()
	}
	wg.Wait()
}
