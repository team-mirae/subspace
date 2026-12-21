// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// answer is what a sync was answered.
type answer struct {
	m    *api.NetMap
	code int
	took time.Duration
}

// waiting starts a sync of a node that holds the map of version known, and
// returns once it waits.
func (w *world) waiting(n *node, known uint64) <-chan answer {
	done := make(chan answer, 1)
	go func() {
		start := time.Now()
		m, code := w.sync(n, known)
		done <- answer{m, code, time.Since(start)}
	}()
	time.Sleep(50 * time.Millisecond)
	return done
}

func (w *world) commit(what string, fn func(tx *store.Tx) error) {
	w.t.Helper()
	if err := w.c.Store.Update(host, "test", fn); err != nil {
		w.t.Fatalf("%s: %v", what, err)
	}
}

func (w *world) changeNode(id string, fn func(n *model.Node)) {
	w.t.Helper()
	w.commit("change a node", func(tx *store.Tx) error {
		n, _ := store.Get(tx, db.Nodes, id)
		fn(&n)
		return store.Put(tx, db.Nodes, n)
	})
}

// A view takes over who may talk to whom from the one before it (round 12).
// So for each way there is to take something away from a node: the map that
// the node is sent next is without it, whatever routine commits and changes
// of live state were in between, and a node that waits is sent that map at
// once.
func TestWhatIsTakenAwayLeavesTheNextMap(t *testing.T) {
	w := setup(t)
	bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, EnrollTranches: []string{w.edge.ID, w.cloud.ID}, CreatedAt: time.Now()}
	group := model.Group{ID: db.NewID(), Name: "friends"}
	w.commit("bob", func(tx *store.Tx) error {
		if err := store.Insert(tx, db.Groups, group); err != nil {
			return err
		}
		return store.Insert(tx, db.Users, bob)
	})
	bobKey := w.registerKey("bob")
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	mw, gate := w.enrollGate("mw1")
	box := w.enrollWith("box-1", "edge", func(code string) error {
		sess, u := w.sessionAs("bob", bobKey)
		_, err := w.approve(sess, u, code)
		return err
	})
	w.c.LongPoll = 10 * time.Second
	clock := w.fakeClock()
	stop := make(chan struct{})
	defer close(stop)
	go w.c.RunExpiries(stop)

	setPolicy := func(rules ...policy.Rule) {
		p := policy.Default()
		p.Rules = append(p.Rules, rules...)
		w.commit("policy", func(tx *store.Tx) error {
			return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: p})
		})
	}
	web := []model.PortRange{{Proto: "tcp", From: 80, To: 80}}
	toBob := policy.Rule{From: "user:" + w.alice.ID, To: "user:" + bob.ID, Ports: web}
	setUser := func(id, status string) {
		w.commit("user", func(tx *store.Tx) error {
			u, _ := store.Get(tx, db.Users, id)
			u.Status = status
			return store.Put(tx, db.Users, u)
		})
	}
	setGroup := func(members ...string) {
		w.commit("group", func(tx *store.Tx) error {
			g := group
			g.Members = members
			return store.Put(tx, db.Groups, g)
		})
	}
	pinhole := func(life time.Duration) string {
		id := db.NewID()
		w.commit("pinhole", func(tx *store.Tx) error {
			return store.Insert(tx, db.Pinholes, model.Pinhole{ID: id, FromNodeID: vps.result.NodeID, ToNodeID: mac.result.NodeID, Ports: web,
				Reason: "a test's", CreatedBy: w.alice.ID, CreatedAt: clock.Now(), ExpiresAt: clock.Now().Add(life)})
		})
		return id
	}
	route := func(gateNode string, review time.Duration) model.Route {
		return w.addRoute(fmt.Sprintf("site%d", time.Now().UnixNano()%1e9), gate, vps, func(r *model.Route) {
			r.ReviewAt = clock.Now().Add(review)
			if gateNode != "" {
				r.GateNodeID, r.GateTrancheID = gateNode, ""
			}
		})
	}
	later := func(d time.Duration) {
		clock.step(d)
		// Any commit has RunExpiries look at the clock again: one that by
		// itself has every answer taken over.
		w.changeNode(box.result.NodeID, func(n *model.Node) { n.LastCredentialID = db.NewID() })
	}
	sees := func(peer string) func(m *api.NetMap) bool {
		return func(m *api.NetMap) bool { p := peerNamed(m, peer); return p != nil && p.MayOpen }
	}
	admits := func(peer *node) func(m *api.NetMap) bool {
		return func(m *api.NetMap) bool {
			return slices.ContainsFunc(m.Inbound, func(r api.InboundRule) bool { return r.Peer == peer.result.NodeID })
		}
	}
	var id string
	var rt model.Route
	var addr netip.Addr

	for _, c := range []struct {
		what       string
		node       *node // whose map has it
		has        func(m *api.NetMap) bool
		give, take func()
		restore    func()
	}{
		{"a peer that is quarantined", mac, sees("vps"), func() {},
			func() { w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined) }, func() { w.setNodeStatus(vps.result.NodeID, model.NodeActive) }},
		{"a peer that is disabled", mac, sees("vps"), func() {},
			func() { w.setNodeStatus(vps.result.NodeID, model.NodeDisabled) }, func() { w.setNodeStatus(vps.result.NodeID, model.NodeActive) }},
		{"a peer given to another user", mac, sees("vps"), func() {},
			func() { w.changeNode(vps.result.NodeID, func(n *model.Node) { n.OwnerUserID = bob.ID }) },
			func() { w.changeNode(vps.result.NodeID, func(n *model.Node) { n.OwnerUserID = w.alice.ID }) }},
		{"what a node's own scope leaves out", mac, sees("vps"), func() {},
			func() {
				w.changeNode(mac.result.NodeID, func(n *model.Node) { n.RestrictScope = "node:" + box.result.NodeID })
			},
			func() { w.changeNode(mac.result.NodeID, func(n *model.Node) { n.RestrictScope = "" }) }},
		{"the connections of a peer whose scope leaves the node out", vps, admits(mac), func() {},
			func() {
				w.changeNode(mac.result.NodeID, func(n *model.Node) { n.RestrictScope = "node:" + box.result.NodeID })
			},
			func() { w.changeNode(mac.result.NodeID, func(n *model.Node) { n.RestrictScope = "" }) }},
		{"an exit that is one no longer", mac, func(m *api.NetMap) bool { return peerNamed(m, "vps").Exit },
			func() { w.changeNode(vps.result.NodeID, func(n *model.Node) { n.ExitUsers = []string{w.alice.ID} }) },
			func() { w.changeNode(vps.result.NodeID, func(n *model.Node) { n.ExitUsers = nil }) }, nil},
		{"what a rule gave that is gone", mac, sees("box-1"), func() { setPolicy(toBob) }, func() { setPolicy() }, nil},
		{"the ports a rule has no longer", mac, func(m *api.NetMap) bool { return len(peerNamed(m, "box-1").Ports) == 2 },
			func() {
				r := toBob
				r.Ports = append(slices.Clone(web), model.PortRange{Proto: "udp", From: 53, To: 53})
				setPolicy(r)
			}, func() { setPolicy(toBob) }, func() { setPolicy() }},
		{"what a group gave its former member", mac, sees("box-1"),
			func() {
				setGroup(w.alice.ID)
				setPolicy(policy.Rule{From: "group:" + group.ID, To: "user:" + bob.ID, Ports: web})
			},
			func() { setGroup() }, func() { setPolicy() }},
		{"the nodes of a suspended user", mac, sees("box-1"), func() { setPolicy(toBob) },
			func() { setUser(bob.ID, model.UserSuspended) }, func() { setUser(bob.ID, model.UserActive); setPolicy() }},
		{"a pinhole that is taken back", mac, admits(vps), func() { id = pinhole(time.Hour) },
			func() { w.commit("pinhole", func(tx *store.Tx) error { return store.Delete(tx, db.Pinholes, id) }) }, nil},
		{"a pinhole that ends", mac, admits(vps), func() { pinhole(time.Hour) }, func() { later(61 * time.Minute) }, nil},
		{"a route that is switched off", vps, admits(mw), func() { rt = route("", 24*time.Hour) },
			func() {
				rt.Status = model.RouteDisabled
				w.commit("route", func(tx *store.Tx) error { return store.Put(tx, db.Routes, rt) })
			}, nil},
		{"a route of one gate that is past its review", vps, admits(mw), func() { route(mw.result.NodeID, time.Hour) }, func() { later(61 * time.Minute) }, nil},
		{"a peer whose keys expire", mac, sees("vps"),
			func() {
				w.changeNode(vps.result.NodeID, func(n *model.Node) { n.KeyExpiresAt = clock.Now().Add(time.Hour) })
			},
			func() { later(61 * time.Minute) },
			func() {
				w.changeNode(vps.result.NodeID, func(n *model.Node) { n.KeyExpiresAt = clock.Now().Add(100 * day) })
			}},
		{"certificates that are revoked now", mac, func(m *api.NetMap) bool {
			return !slices.Contains(m.RevokedSerials, w.nodeRow(box.result.NodeID).CertSerial)
		}, func() {},
			func() {
				w.changeNode(box.result.NodeID, func(n *model.Node) { n.RetireCerts(clock.Now(), clock.Now().Add(ca.LeafLifetime)) })
			}, nil},
		{"the name a relay had", mac, func(m *api.NetMap) bool { return len(m.Relays) == 1 && m.Relays[0].Name == "aws" },
			func() {
				id = w.enrollRelay("aws").result.NodeID
				w.updateRelay(id, func(r *model.Relay) {
					r.Status, r.Endpoints = model.RelayActive, []model.RelayEndpoint{{Transport: "udp", Host: "192.0.2.10", Port: 443}}
				})
			}, func() { w.changeNode(id, func(n *model.Node) { n.Name = "aws2" }) }, nil},
		{"a relay that is quarantined", mac, func(m *api.NetMap) bool { return len(m.Relays) == 1 }, func() {},
			func() { w.setNodeStatus(id, model.NodeQuarantined) }, nil},
		{"the address a peer had before it moved", mac, func(m *api.NetMap) bool {
			return slices.ContainsFunc(m.Peers, func(p api.Peer) bool { return p.MeshIP4 == addr })
		},
			func() { addr = w.nodeRow(vps.result.NodeID).MeshIP4 },
			func() {
				w.commit("demote", func(tx *store.Tx) error {
					n, _ := store.Get(tx, db.Nodes, vps.result.NodeID)
					t, _ := store.Get(tx, db.Tranches, w.edge.ID)
					ip, err := coord.AllocIP4(tx, t)
					if err != nil {
						return err
					}
					coord.HoldIP4(&n, tx.Now())
					n.TrancheID, n.MeshIP4 = t.ID, ip
					return store.Put(tx, db.Nodes, n)
				})
			}, nil},
		{"a peer that is deleted", mac, sees("vps"), func() {},
			func() {
				w.commit("delete", func(tx *store.Tx) error {
					n, _ := store.Get(tx, db.Nodes, vps.result.NodeID)
					for _, r := range store.List(tx, db.Routes) {
						if err := store.Delete(tx, db.Routes, r.ID); err != nil {
							return err
						}
					}
					for _, p := range store.List(tx, db.Pinholes) {
						if err := store.Delete(tx, db.Pinholes, p.ID); err != nil {
							return err
						}
					}
					if err := coord.RetireNode(tx, n); err != nil {
						return err
					}
					return store.Delete(tx, db.Nodes, n.ID)
				})
			}, nil},
	} {
		t.Run(c.what, func(t *testing.T) {
			w.t = t
			clock.step(2 * time.Minute) // the map pacing goes by this clock too
			c.give()
			for _, n := range []*node{mac, vps, mw, box} { // everybody's answers are kept from here on
				w.sync(n, 0)
			}
			// Commits that change no map, and one node's live state: what
			// is known is taken over from view to view.
			for i := range 3 {
				w.changeNode(box.result.NodeID, func(n *model.Node) { n.LastCredentialID, n.LastCredentialAt = db.NewID(), clock.Now() })
				w.syncWith(box, api.SyncRequest{WGPort: uint16(40000 + i), PQPort: 40001})
			}
			held, code := w.sync(c.node, 0)
			if code != http.StatusOK || !c.has(held) {
				t.Fatalf("the map before: %d, %+v", code, held)
			}
			done := w.waiting(c.node, held.Version)
			w.changeNode(box.result.NodeID, func(n *model.Node) { n.LastCredentialID, n.LastCredentialAt = db.NewID(), clock.Now() })
			c.take()
			a := <-done
			if a.code == http.StatusNoContent {
				t.Fatal("the node that waited was told that nothing changed")
			}
			if a.code != http.StatusOK || c.has(a.m) || a.took > 5*time.Second {
				t.Fatalf("the node that waited was answered %d after %v, still with it: %v", a.code, a.took, a.m != nil && c.has(a.m))
			}
			if m, _ := w.sync(c.node, 0); m == nil || c.has(m) {
				t.Fatal("the next map still has it")
			}
			if c.restore != nil {
				c.restore()
			}
		})
	}
	w.t = t
}

// What a map says of a peer can rest on a node that is not in the map: an
// address of the peer's that only the other node confirmed. When that node
// has nothing to do with the peer any more, the address goes from the maps
// of nodes that never knew it.
func TestAnAddressOnlyAGoneNodeConfirmedLeavesTheMap(t *testing.T) {
	w := setup(t)
	bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, EnrollTranches: []string{w.cloud.ID}, CreatedAt: time.Now()}
	p := policy.Default()
	p.Rules = append(p.Rules, policy.Rule{From: "user:" + bob.ID, To: "user:" + w.alice.ID, Ports: []model.PortRange{{Proto: "tcp", From: 80, To: 80}}})
	w.commit("bob", func(tx *store.Tx) error {
		if err := store.Insert(tx, db.Users, bob); err != nil {
			return err
		}
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: p})
	})
	bobKey := w.registerKey("bob")
	mac, web := w.enroll("mac", "core"), w.enroll("web1", "edge")
	box := w.enrollWith("box-1", "cloud", func(code string) error {
		sess, u := w.sessionAs("bob", bobKey)
		_, err := w.approve(sess, u, code)
		return err
	})
	mapping := netip.MustParseAddrPort("198.51.100.7:40009")
	w.from(web, "198.51.100.7:50000")
	w.syncWith(web, api.SyncRequest{WGPort: 51820, PQPort: 51821, NAT: "unknown", Mapped: []netip.AddrPort{mapping}})
	w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51821, Observed: []api.ObservedEndpoint{{Peer: web.result.NodeID, Addr: mapping}}})
	has := func(m *api.NetMap) bool { return slices.Contains(peerNamed(m, "web1").Endpoints, mapping) }
	w.sync(box, 0)
	held, _ := w.sync(box, 0)
	if len(held.Peers) != 1 || !has(held) {
		t.Fatalf("box's map: want web1 alone, with the address mac confirmed: %+v", held.Peers)
	}
	w.c.LongPoll = 5 * time.Second
	done := w.waiting(box, held.Version)
	w.changeNode(mac.result.NodeID, func(n *model.Node) { n.RestrictScope = "node:" + box.result.NodeID })
	if a := <-done; a.code != http.StatusOK || has(a.m) || a.took > 2*time.Second {
		t.Fatalf("box was answered %d after %v, with the address still there: %v", a.code, a.took, a.m != nil && has(a.m))
	}
}

// An operator's DNS record under the name of a node is for those who may
// reach that node. Which record that is changes when a node takes or gives
// up a name, in the maps of nodes that know neither (customDNS).
func TestRecordsUnderANodesNameFollowTheName(t *testing.T) {
	w := setup(t)
	bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, EnrollTranches: []string{w.edge.ID}, CreatedAt: time.Now()}
	w.commit("bob", func(tx *store.Tx) error { return store.Insert(tx, db.Users, bob) })
	bobKey := w.registerKey("bob")
	mac := w.enroll("mac", "core")
	w.enroll("web1", "edge") // has mac resolve names of the edge zone
	box := w.enrollWith("box-1", "edge", func(code string) error {
		sess, u := w.sessionAs("bob", bobKey)
		_, err := w.approve(sess, u, code)
		return err
	})
	name := "db.box-1.edge." + w.c.Deploy.MeshDomain
	w.commit("record", func(tx *store.Tx) error {
		return store.Insert(tx, db.DNSRecords, model.DNSRecord{Name: name, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7")},
			CreatedBy: "test", CreatedAt: time.Now(), UpdatedBy: "test", UpdatedAt: time.Now()})
	})
	rename := func(to string) {
		w.changeNode(box.result.NodeID, func(n *model.Node) { n.HoldName(to, time.Now(), time.Now().Add(time.Hour)); n.Name = to })
	}
	has := func(m *api.NetMap) bool {
		return slices.ContainsFunc(m.DNS, func(r api.DNSRecord) bool { return r.Name == name })
	}
	w.sync(mac, 0)
	held, _ := w.sync(mac, 0)
	if peerNamed(held, "web1") == nil || peerNamed(held, "box-1") != nil || has(held) {
		t.Fatalf("mac's map: want web1 and nothing of box-1: %+v, %+v", held.Peers, held.DNS)
	}
	w.c.LongPoll = 5 * time.Second
	for _, step := range []struct {
		to   string
		want bool
	}{{"box-2", true}, {"box-1", false}} {
		done := w.waiting(mac, held.Version)
		rename(step.to)
		a := <-done
		if a.code != http.StatusOK || has(a.m) != step.want || a.took > 2*time.Second {
			t.Fatalf("the node is %s now: mac was answered %d after %v, and has the record: %v", step.to, a.code, a.took, a.m != nil && has(a.m))
		}
		held = a.m
	}
}

// What a mesh commits all day changes no map: renewed certificates, their
// first use, service certificates, key approvals. A node that waits waits
// on, and not one map is built (round 12: every commit had every waiting
// sync build its node's whole map).
func TestRoutineCommitsBuildNoMaps(t *testing.T) {
	w := setup(t)
	clock := w.fakeClock()
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	clock.step(4 * day) // renewal is due
	for _, n := range []*node{mac, vps} {
		w.sync(n, 0)
	}
	held, _ := w.sync(mac, 0)
	w.c.LongPoll = 700 * time.Millisecond
	done := w.waiting(mac, held.Version)
	_, before := w.c.Counts()
	views, _ := w.c.Counts()
	for _, n := range []*node{vps, mac} {
		cr, code := w.renew(n)
		if code != http.StatusOK {
			t.Fatalf("renew: %d", code)
		}
		if code := post(t, w.with(n, cr).client, w.srv.URL+api.PathGateConfig, struct{}{}, nil); code != http.StatusForbidden && code != http.StatusOK {
			t.Fatalf("the first use of a renewed certificate: %d", code)
		}
		if code, _ := w.serviceCert(n, n.name); code != http.StatusOK {
			t.Fatalf("service certificate: %d", code)
		}
		w.changeNode(n.result.NodeID, func(n *model.Node) { n.LastCredentialID, n.LastCredentialAt = db.NewID(), clock.Now() })
	}
	if a := <-done; a.code != http.StatusNoContent {
		t.Fatalf("mac's sync through commits that change no map: %d, want 204", a.code)
	}
	if _, after := w.c.Counts(); after != before {
		t.Errorf("%d maps were built for commits that change none", after-before)
	}
	if after, _ := w.c.Counts(); after == views {
		t.Error("no view was made: the test shows nothing")
	}
}
