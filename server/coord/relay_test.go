// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/coord"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/hostctl"
	"github.com/team-mirae/subspace/server/store"
)

// enrollRelay enrolls a relay, approved by the admin (registering the
// admin's key on first use).
func (w *world) enrollRelay(name string) *node {
	w.t.Helper()
	if w.adminKey == nil {
		w.adminKey = w.registerKey("admin")
	}
	return w.enrollWith(name, model.RelayTrancheName, func(code string) error {
		sess, u := w.sessionAs("admin", w.adminKey)
		_, err := w.c.ApproveEnrollment(sess, u, code)
		return err
	})
}

func (w *world) nodeRow(id string) model.Node {
	var n model.Node
	w.c.Store.View(func(v *store.View) error { n, _ = store.Get(v, db.Nodes, id); return nil })
	return n
}

func (w *world) updateRelay(id string, fn func(r *model.Relay)) {
	w.t.Helper()
	if err := w.c.Store.Update(host, "relay.set", func(tx *store.Tx) error {
		r, _ := store.Get(tx, db.Relays, id)
		fn(&r)
		return store.Put(tx, db.Relays, r)
	}); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) setNodeStatus(id, status string) {
	w.c.Store.Update(host, "node.status", func(tx *store.Tx) error {
		n, _ := store.Get(tx, db.Nodes, id)
		n.Status = status
		return store.Put(tx, db.Nodes, n)
	})
}

func (w *world) relaySync(n *node, req api.RelaySyncRequest) (api.RelaySyncResponse, int) {
	var resp api.RelaySyncResponse
	code := post(w.t, n.client, w.srv.URL+api.PathRelaySync, req, &resp)
	return resp, code
}

func hasPeer(m *api.NetMap, name string) bool {
	return slices.ContainsFunc(m.Peers, func(p api.Peer) bool { return p.Name == name })
}

// A store from before milestome 8 (core/cloud/edge, no relay tranche) gets
// the relay tranche, its intermediate and the ticket key at startup, once.
func TestRelayMigration(t *testing.T) {
	w := setupWith(t, false)
	mac := w.enroll("mac", "core")
	if w.c.CA.TicketKey() != nil {
		t.Fatal("ticket key before migration")
	}
	if m, _ := w.sync(mac, 0); m.Tickets != nil || len(m.Relays) != 0 {
		t.Fatal("tickets without a ticket key")
	}
	if err := w.c.EnsureRelay(host); err != nil {
		t.Fatal(err)
	}
	seq := w.c.Store.Seq()
	if err := w.c.EnsureRelay(host); err != nil || w.c.Store.Seq() != seq {
		t.Fatalf("second migration changed the store: %v", err)
	}
	var rt model.Tranche
	w.c.Store.View(func(v *store.View) error {
		ts := store.Filter(v, db.Tranches, func(t *model.Tranche) bool { return t.Relay })
		if len(ts) != 1 {
			t.Fatalf("%d relay tranches", len(ts))
		}
		rt = ts[0]
		return nil
	})
	if rt.Name != "relay" || !rt.Exposed || rt.Routable || rt.Subnet4.IsValid() || rt.Level != coord.RelayTrancheLevel {
		t.Fatalf("relay tranche: %+v", rt)
	}
	if _, ok := w.c.CA.IntermediateExpiry()[rt.ID]; !ok {
		t.Fatal("no relay intermediate")
	}
	if _, ok := w.c.CA.SSHCA("user", rt.ID); ok {
		t.Fatal("relay tranche has an SSH CA")
	}
	// The key survives a reload (sealed in the store).
	a2, err := coord.LoadAuthority(w.c.Store, w.c.KEK)
	if err != nil || a2.TicketKey() == nil || !a2.TicketKey().Equal(w.c.CA.TicketKey()) {
		t.Fatalf("ticket key after reload: %v", err)
	}
	if m, _ := w.sync(mac, 0); m.Tickets == nil {
		t.Fatal("no tickets after migration")
	}
}

func TestRelayEnrollment(t *testing.T) {
	w := setup(t)
	w.adminKey = w.registerKey("admin")
	aws := w.enrollWith("aws", "relay", func(code string) error {
		// A member can't approve a relay, even one allowed to enroll elsewhere.
		sess, u := w.session()
		if _, err := w.c.ApproveEnrollment(sess, u, code); err == nil || !strings.Contains(err.Error(), "only admins") {
			t.Fatalf("member approved a relay: %v", err)
		}
		sess, u = w.sessionAs("admin", w.adminKey)
		_, err := w.c.ApproveEnrollment(sess, u, code)
		return err
	})
	if aws.result.FQDN != "aws.relay.subspace.teammirae.dev" {
		t.Fatal(aws.result.FQDN)
	}
	leaf, _ := x509.ParseCertificate(aws.result.CertChain[0])
	inter, _ := x509.ParseCertificate(aws.result.CertChain[1])
	if !slices.Equal(leaf.DNSNames, []string{"aws.relay.subspace.teammirae.dev"}) ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		t.Fatalf("relay cert: %v %v", leaf.DNSNames, leaf.ExtKeyUsage)
	}
	if !slices.Equal(inter.PermittedDNSDomains, []string{"relay.subspace.teammirae.dev"}) {
		t.Fatalf("relay intermediate constrained to %v", inter.PermittedDNSDomains)
	}
	cafe := w.enrollRelay("cafe24")
	w.c.Store.View(func(v *store.View) error {
		svcs := store.Filter(v, db.Users, func(u *model.User) bool { return u.Username == db.RelayServiceUser })
		if len(svcs) != 1 {
			t.Fatalf("%d svc-relay users", len(svcs))
		}
		svc := svcs[0]
		if !slices.Equal(svc.Roles, []string{model.RoleMember}) || len(store.Filter(v, db.Credentials, func(c *model.Credential) bool { return c.UserID == svc.ID })) != 0 {
			t.Fatalf("svc-relay: %+v", svc)
		}
		for _, n := range []*node{aws, cafe} {
			nd, _ := store.Get(v, db.Nodes, n.result.NodeID)
			rl, ok := store.Get(v, db.Relays, nd.ID)
			if nd.OwnerUserID != svc.ID || nd.MeshIP4.IsValid() || !ok || rl.Status != model.RelayDisabled || len(rl.Endpoints) != 0 {
				t.Fatalf("relay %s: node %+v relay %+v", n.name, nd, rl)
			}
		}
		return nil
	})
	// svc-relay can never sign in: no keys, no admin role.
	if _, _, err := w.c.Auth.NewRegistrationLink(host, db.RelayServiceUser, 0); err == nil {
		t.Fatal("registration link for svc-relay")
	}
	if err := w.c.Store.Update(host, "user.admin", func(tx *store.Tx) error {
		u := store.Filter(tx, db.Users, func(u *model.User) bool { return u.Username == db.RelayServiceUser })[0]
		u.Roles = []string{model.RoleAdmin}
		return store.Put(tx, db.Users, u)
	}); err == nil {
		t.Fatal("svc-relay made admin")
	}
	// Relays are not mesh peers: no node map, no service certificates.
	if _, code := w.sync(aws, 0); code != http.StatusForbidden {
		t.Fatalf("relay node sync: %d", code)
	}
	if code := post(t, aws.client, w.srv.URL+api.PathServiceCert, api.ServiceCertRequest{Name: "x", PublicKey: aws.result.CertChain[0]}, nil); code == 200 {
		t.Fatal("relay got a service certificate")
	}
	// Relays renew like other nodes, keeping their relay identity.
	w.c.Now = func() time.Time { return time.Now().Add(4 * 24 * time.Hour) }
	var cr api.CertResponse
	if code := post(t, aws.client, w.srv.URL+api.PathRenew, api.RenewRequest{}, &cr); code != 200 {
		t.Fatalf("relay renew: %d", code)
	}
	if l, _ := x509.ParseCertificate(cr.CertChain[0]); l.DNSNames[0] != "aws.relay.subspace.teammirae.dev" {
		t.Fatal(l.DNSNames)
	}
}

func TestRelaysInMaps(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	web := w.enroll("web", "edge")
	aws := w.enrollRelay("aws")
	w.sync(vps, 0)
	w.sync(web, 0)
	mm, _ := w.sync(mac, 0)
	if len(mm.Relays) != 0 {
		t.Fatal("disabled relay in a map")
	}
	ticketKey := w.c.CA.TicketKey().Public().(ed25519.PublicKey)
	checkTickets := func(n *node, m *api.NetMap) {
		t.Helper()
		if m.Tickets == nil {
			t.Fatalf("%s: no tickets", n.name)
		}
		tk, err := m.Tickets.Verify(ticketKey)
		if err != nil {
			t.Fatal(err)
		}
		self := w.nodeRow(n.result.NodeID)
		if tk.SrcNode != self.ID || !bytes.Equal(tk.SrcKey, self.WGPublicKey) || !tk.Expires.Equal(m.LeaseExpires) || tk.Expires.After(m.Issued.Add(api.NetMapLeaseValid)) {
			t.Fatalf("%s tickets: %+v", n.name, tk)
		}
		var want [][]byte
		for _, p := range m.Peers {
			want = append(want, p.WGPublicKey)
		}
		if len(tk.Dsts) != len(want) {
			t.Fatalf("%s: %d tickets for %d peers", n.name, len(tk.Dsts), len(want))
		}
		for _, k := range want {
			if !slices.ContainsFunc(tk.Dsts, func(d []byte) bool { return bytes.Equal(d, k) }) {
				t.Fatalf("%s: peer key missing from tickets", n.name)
			}
		}
	}
	for _, n := range []*node{mac, vps, web} {
		m, _ := w.sync(n, 0)
		if hasPeer(m, "aws") {
			t.Fatalf("relay is a peer of %s", n.name)
		}
		checkTickets(n, m) // web's include mac, a reply-only peer
	}

	// Configured and active: in every map, and the map version moves.
	w.updateRelay(aws.result.NodeID, func(r *model.Relay) {
		r.Status, r.Priority = model.RelayActive, 10
		r.Endpoints = []model.RelayEndpoint{{Transport: "udp", Host: "203.0.113.1", Port: 41900}, {Transport: "tls", Host: "203.0.113.1", Port: 443}}
	})
	m2, code := w.sync(mac, mm.Version)
	if code != 200 || m2.Version <= mm.Version || len(m2.Relays) != 1 {
		t.Fatalf("after relay change: %d %+v", code, m2)
	}
	r := m2.Relays[0]
	if r.Name != "aws" || r.NodeID != aws.result.NodeID || r.Identity != "aws.relay.subspace.teammirae.dev" || r.Priority != 10 || len(r.Endpoints) != 2 || r.Endpoints[0].Port != 41900 {
		t.Fatalf("relay in map: %+v", r)
	}
	if hasPeer(m2, "aws") {
		t.Fatal("active relay is a peer")
	}

	// Serves limits which tranches get it.
	w.updateRelay(aws.result.NodeID, func(r *model.Relay) { r.Serves = []string{w.cloud.ID} })
	if m, _ := w.sync(mac, 0); len(m.Relays) != 0 {
		t.Fatal("core node got a relay that serves only cloud")
	}
	if m, _ := w.sync(vps, 0); len(m.Relays) != 1 {
		t.Fatal("cloud node didn't get its relay")
	}
	// A quarantined node gets neither relays nor tickets.
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	if m, _ := w.sync(vps, 0); !m.Quarantined || len(m.Relays) != 0 || m.Tickets != nil {
		t.Fatalf("quarantined map: relays %v tickets %v", m.Relays, m.Tickets)
	}
	// A disabled relay node drops out even if its record is active.
	w.updateRelay(aws.result.NodeID, func(r *model.Relay) { r.Serves = nil })
	w.setNodeStatus(aws.result.NodeID, model.NodeDisabled)
	if m, _ := w.sync(mac, 0); len(m.Relays) != 0 {
		t.Fatal("disabled relay node in a map")
	}
}

func TestRelaySync(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	aws := w.enrollRelay("aws")
	if _, code := w.relaySync(mac, api.RelaySyncRequest{}); code != http.StatusForbidden {
		t.Fatalf("mesh node relay sync: %d", code)
	}
	report := api.RelaySyncRequest{Day: "2026-11-20", EgressBytes: 500_000_000, CapBytes: 1_000_000_000, Registrations: 2, Version: "test"}
	resp, code := w.relaySync(aws, report)
	if code != 200 || !bytes.Equal(resp.TicketKey, w.c.CA.TicketKey().Public().(ed25519.PublicKey)) || resp.Enabled || len(resp.Denylist) != 0 || resp.Version == 0 {
		t.Fatalf("relay sync: %d %+v", code, resp)
	}
	w.c.Store.View(func(v *store.View) error {
		u := w.c.RelayUsages(v)[aws.result.NodeID]
		row, ok := store.Get(v, db.RelayUsage, aws.result.NodeID)
		if u.Report.EgressBytes != report.EgressBytes || u.LastSeen.IsZero() || !ok || row.Report.Registrations != 2 {
			t.Fatalf("usage: %+v persisted %v %+v", u, ok, row)
		}
		return nil
	})

	// Unchanged: the poll waits, then answers 204.
	w.c.LongPoll = 300 * time.Millisecond
	report.KnownVersion = resp.Version
	start := time.Now()
	if _, code := w.relaySync(aws, report); code != http.StatusNoContent || time.Since(start) < 250*time.Millisecond {
		t.Fatalf("idle relay poll: %d after %v", code, time.Since(start))
	}
	// A quarantine wakes a waiting relay within moments.
	w.c.LongPoll = 30 * time.Second
	type res struct {
		r    api.RelaySyncResponse
		took time.Duration
	}
	done := make(chan res)
	go func() {
		start := time.Now()
		r, _ := w.relaySync(aws, report)
		done <- res{r, time.Since(start)}
	}()
	time.Sleep(300 * time.Millisecond)
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	got := <-done
	vpsKey := w.nodeRow(vps.result.NodeID).WGPublicKey
	macKey := w.nodeRow(mac.result.NodeID).WGPublicKey
	if got.took > 5*time.Second || got.r.Version == resp.Version || len(got.r.Denylist) != 1 || !bytes.Equal(got.r.Denylist[0], vpsKey) {
		t.Fatalf("woken relay poll: took %v, %+v", got.took, got.r)
	}
	// Suspending a user denies all their nodes; enabling the relay shows.
	w.c.Store.Update(host, "user.suspend", func(tx *store.Tx) error {
		u, _ := store.Get(tx, db.Users, w.alice.ID)
		u.Status = model.UserSuspended
		return store.Put(tx, db.Users, u)
	})
	w.updateRelay(aws.result.NodeID, func(r *model.Relay) {
		r.Status, r.Endpoints = model.RelayActive, []model.RelayEndpoint{{Transport: "udp", Host: "203.0.113.1", Port: 41900}}
	})
	r3, _ := w.relaySync(aws, report)
	if !r3.Enabled || len(r3.Denylist) != 2 || !slices.ContainsFunc(r3.Denylist, func(k []byte) bool { return bytes.Equal(k, macKey) }) {
		t.Fatalf("after suspend: %+v", r3)
	}
	// A disabled relay node may not sync at all.
	w.setNodeStatus(aws.result.NodeID, model.NodeDisabled)
	if _, code := w.relaySync(aws, report); code != http.StatusForbidden {
		t.Fatalf("disabled relay sync: %d", code)
	}
}

// Each relay gets a ticket bundle of its own: made for that relay, and
// listing only the peers in the tranches it serves (findings #38, #103).
// With the one bundle for every relay, a relay kept for edge was shown an
// edge node's core peers, and a node could register the bundle at a relay
// it had been left out of. The relay is told which tranches it serves.
// The bundle for any relay is still sent, for relays and clients from
// before v0.5.8.
func TestRelayTicketsPerRelay(t *testing.T) {
	w := setup(t)
	mac, vps, web := w.enroll("mac", "core"), w.enroll("vps", "cloud"), w.enroll("web", "edge")
	all, low := w.enrollRelay("all"), w.enrollRelay("low")
	w.updateRelay(all.result.NodeID, func(r *model.Relay) {
		r.Status, r.Priority, r.Endpoints = model.RelayActive, 0, []model.RelayEndpoint{{Transport: "tls", Host: "203.0.113.1", Port: 443}}
	})
	w.updateRelay(low.result.NodeID, func(r *model.Relay) {
		r.Status, r.Priority, r.Endpoints = model.RelayActive, 10, []model.RelayEndpoint{{Transport: "tls", Host: "203.0.113.2", Port: 443}}
		r.Serves = []string{w.edge.ID, w.cloud.ID}
	})
	ticketKey := w.c.CA.TicketKey().Public().(ed25519.PublicKey)
	key := func(n *node) []byte { return w.nodeRow(n.result.NodeID).WGPublicKey }
	has := func(tk *api.Tickets, n *node) bool {
		return slices.ContainsFunc(tk.Dsts, func(d []byte) bool { return bytes.Equal(d, key(n)) })
	}
	open := func(st *api.SignedTickets) *api.Tickets {
		t.Helper()
		if st == nil {
			t.Fatal("no ticket bundle")
		}
		tk, err := st.Verify(ticketKey)
		if err != nil {
			t.Fatal(err)
		}
		return tk
	}

	// web (edge) uses both relays. Its peers: mac (core, reply-only) and vps.
	wm, _ := w.sync(web, 0)
	if len(wm.Relays) != 2 || wm.Relays[0].Name != "all" || wm.Relays[1].Name != "low" {
		t.Fatalf("web's relays: %+v", wm.Relays)
	}
	if len(wm.Relays[0].Serves) != 0 || !slices.Equal(wm.Relays[1].Serves, []string{"cloud", "edge"}) {
		t.Fatalf("serves in web's map: %v and %v, want none (all) and [cloud edge]", wm.Relays[0].Serves, wm.Relays[1].Serves)
	}
	legacy := open(wm.Tickets)
	if legacy.Relay != "" || !has(legacy, mac) || !has(legacy, vps) || len(legacy.Dsts) != 2 {
		t.Fatalf("the bundle for any relay: %+v", legacy)
	}
	if len(wm.RelayTickets) != 2 {
		t.Fatalf("%d per-relay bundles for 2 relays", len(wm.RelayTickets))
	}
	forAll, forLow := open(wm.RelayTickets["all"]), open(wm.RelayTickets["low"])
	if forAll.Relay != all.result.NodeID || !has(forAll, mac) || !has(forAll, vps) || len(forAll.Dsts) != 2 {
		t.Fatalf("bundle for the relay that serves all: %+v", forAll)
	}
	// The relay kept away from core is not shown web's core peer.
	if forLow.Relay != low.result.NodeID || has(forLow, mac) || !has(forLow, vps) || len(forLow.Dsts) != 1 {
		t.Fatalf("bundle for the relay that serves cloud and edge: relay %q, %d destinations (core peer among them: %v)", forLow.Relay, len(forLow.Dsts), has(forLow, mac))
	}
	for _, tk := range []*api.Tickets{legacy, forAll, forLow} {
		if tk.SrcNode != web.result.NodeID || !bytes.Equal(tk.SrcKey, key(web)) || !tk.Expires.Equal(wm.LeaseExpires) {
			t.Fatalf("ticket bundle: %+v", tk)
		}
	}
	// mac (core) isn't served by "low": no bundle for it, and the relay
	// isn't in its map.
	mm, _ := w.sync(mac, 0)
	if len(mm.Relays) != 1 || len(mm.RelayTickets) != 1 || mm.RelayTickets["low"] != nil {
		t.Fatalf("mac's relays %+v, bundles %d", mm.Relays, len(mm.RelayTickets))
	}

	// The relays are told what they serve, by tranche id (what node
	// certificates carry), and a change is a new configuration.
	ra, _ := w.relaySync(all, api.RelaySyncRequest{})
	rl, code := w.relaySync(low, api.RelaySyncRequest{})
	want := []string{w.cloud.ID, w.edge.ID}
	slices.Sort(want)
	if code != http.StatusOK || len(ra.Serves) != 0 || !slices.Equal(rl.Serves, want) {
		t.Fatalf("serves in relay sync: %v and %v, want none and %v", ra.Serves, rl.Serves, want)
	}
	w.updateRelay(low.result.NodeID, func(r *model.Relay) { r.Serves = []string{w.edge.ID} })
	rl2, code := w.relaySync(low, api.RelaySyncRequest{KnownVersion: rl.Version})
	if code != http.StatusOK || rl2.Version == rl.Version || !slices.Equal(rl2.Serves, []string{w.edge.ID}) {
		t.Fatalf("after changing what the relay serves: %d %+v", code, rl2)
	}
	// And web's map changes with it: vps is no longer reachable there.
	wm2, code := w.sync(web, wm.Version)
	if code != http.StatusOK || len(open(wm2.RelayTickets["low"]).Dsts) != 0 || !slices.Equal(wm2.Relays[1].Serves, []string{"edge"}) {
		t.Fatalf("web's map after the relay's serves changed: %d", code)
	}
	// A quarantined node gets no bundles at all.
	w.setNodeStatus(web.result.NodeID, model.NodeQuarantined)
	if m, _ := w.sync(web, 0); m.Tickets != nil || len(m.RelayTickets) != 0 {
		t.Fatal("a quarantined node got tickets")
	}
}

// A deleted node's WireGuard key stays on the relays' denylist until the
// tickets it was last issued have run out, a map lease after the deletion
// (finding #50): it is in no snapshot any more, so nothing else named its
// key, and it could keep registering at relays for up to a day.
func TestDeletedNodeDeniedAtRelays(t *testing.T) {
	w := setup(t)
	w.enroll("mac", "core")
	vps, old := w.enroll("vps", "cloud"), w.enroll("old", "cloud")
	aws := w.enrollRelay("aws")
	w.enrollRelay("gone")
	var mu sync.Mutex
	now := time.Now()
	w.setClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	step := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	denied := func(n *node, key []byte) bool {
		t.Helper()
		resp, code := w.relaySync(aws, api.RelaySyncRequest{})
		if code != http.StatusOK {
			t.Fatalf("relay sync: %d", code)
		}
		return slices.ContainsFunc(resp.Denylist, func(k []byte) bool { return bytes.Equal(k, key) })
	}
	oldKey, vpsKey := w.nodeRow(old.result.NodeID).WGPublicKey, w.nodeRow(vps.result.NodeID).WGPublicKey
	if denied(old, oldKey) {
		t.Fatal("an active node's key is denied")
	}
	del := func(name string) {
		t.Helper()
		if out := hostctl.Execute(w.c, hostctl.Request{Cmd: "node delete", Args: []string{name}, Caller: "test"}); out.Error != "" {
			t.Fatal(out.Error)
		}
	}
	del("old")
	if !denied(old, oldKey) {
		t.Fatal("a deleted node's key is not on the relay's denylist")
	}
	step(api.NetMapLeaseValid - time.Minute)
	if !denied(old, oldKey) {
		t.Fatal("the key left the denylist before the node's last tickets ran out")
	}
	step(2 * time.Minute)
	if denied(old, oldKey) {
		t.Fatal("the key is still denied after the node's last tickets ran out")
	}
	// The next deletion prunes the row, and leaves its own. A relay leaves
	// none: its WireGuard key is a placeholder.
	del("vps")
	del("gone")
	w.c.Store.View(func(v *store.View) error {
		rows := store.List(v, db.Tombstones)
		if len(rows) != 1 || !bytes.Equal(rows[0].WGPublicKey, vpsKey) || rows[0].NodeName != "vps" {
			t.Fatalf("tombstones after the next deletions: %+v", rows)
		}
		return nil
	})
	if !denied(vps, vpsKey) {
		t.Fatal("the second deleted node's key is not denied")
	}
}

// A relay's configuration version is a digest of the configuration: the
// same after a coordinator restart when nothing changed, and another when
// something did. As a counter restarted from the store sequence (until
// v0.5.7) it could come out equal to the one a relay held for an earlier
// configuration: here two keys expire with no commit, which put the counter
// two ahead of the store, and the quarantine after the restart then landed
// on the held number. The relay was told "unchanged" and kept forwarding
// for the quarantined node (finding #108).
func TestRelayConfigVersionAcrossRestart(t *testing.T) {
	w := setup(t)
	a, b, x := w.enroll("a", "cloud"), w.enroll("b", "cloud"), w.enroll("x", "cloud")
	aws := w.enrollRelay("aws")
	var mu sync.Mutex
	now := time.Now()
	w.c.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	step := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	if err := w.c.Store.Update(host, "test.expiry", func(tx *store.Tx) error {
		for i, n := range []*node{a, b} {
			r, _ := store.Get(tx, db.Nodes, n.result.NodeID)
			r.KeyExpiresAt = now.Add(time.Duration(i+1) * 10 * time.Minute)
			if err := store.Put(tx, db.Nodes, r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	w.c.LongPoll = 100 * time.Millisecond
	rep := api.RelaySyncRequest{Day: "2026-11-26", Version: "v0.5.7"}
	cfg, code := w.relaySync(aws, rep)
	if code != http.StatusOK || len(cfg.Denylist) != 0 {
		t.Fatalf("first relay sync: %d, %d keys denied", code, len(cfg.Denylist))
	}
	for i := range 2 {
		step(11 * time.Minute)
		rep.KnownVersion = cfg.Version
		if cfg, code = w.relaySync(aws, rep); code != http.StatusOK || len(cfg.Denylist) != i+1 || cfg.Version == rep.KnownVersion {
			t.Fatalf("after key expiry %d: %d, %d keys denied, version %d (was %d)", i+1, code, len(cfg.Denylist), cfg.Version, rep.KnownVersion)
		}
	}
	rep.KnownVersion = cfg.Version

	// The coordinator restarts. Nothing changed: the relay holds the
	// current configuration, and is told so.
	w2 := w.restart()
	if _, code := w2.relaySync(aws, rep); code != http.StatusNoContent {
		t.Fatalf("unchanged configuration after a restart: %d, want 204", code)
	}
	// Now x is quarantined: one commit, as many as the version counter was
	// ahead of the store.
	w2.setNodeStatus(x.result.NodeID, model.NodeQuarantined)
	got, code := w2.relaySync(aws, rep)
	if code != http.StatusOK || len(got.Denylist) != 3 || got.Version == rep.KnownVersion {
		t.Fatalf("after a restart and a quarantine: %d, %d keys denied, version %d (the relay holds %d); the relay must get the new denylist",
			code, len(got.Denylist), got.Version, rep.KnownVersion)
	}
}

// A node's candidates are what it reported (in its order, not sorted), its
// own mappings if its NAT keeps them, and the address its syncs come from
// with its WireGuard port. What a peer says it saw confirms one of the
// node's own reports and never adds an address or a port (finding #36: on
// a shared public address a peer could offer its own mapping as the
// node's, and it was tried before the real one).
func TestObservedEndpoints(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	ap := netip.MustParseAddrPort
	w.from(vps, "203.0.113.9:33333") // vps's NAT, as the coordinator sees it
	report := func(nat string, mapped ...string) {
		t.Helper()
		req := api.SyncRequest{WGPort: 51820, PQPort: 51821, NAT: nat,
			Endpoints: []netip.AddrPort{ap("192.168.1.10:51820"), ap("127.0.0.1:9"), ap("0.0.0.0:51820"), ap("[fe80::1]:51820"), ap("10.0.0.5:51820")}}
		for _, m := range mapped {
			req.Mapped = append(req.Mapped, ap(m))
		}
		if _, code := w.syncWith(vps, req); code != http.StatusOK {
			t.Fatalf("vps sync: %d", code)
		}
	}
	// What mac says it saw of vps.
	observed := api.SyncRequest{WGPort: 51820, PQPort: 51821, Observed: []api.ObservedEndpoint{
		{Peer: vps.result.NodeID, Addr: ap("198.51.100.66:41820")}, // an address vps never reported
		{Peer: vps.result.NodeID, Addr: ap("203.0.113.9:40000")},   // vps's public address, a port vps never reported
		{Peer: vps.result.NodeID, Addr: ap("127.0.0.1:9")},         // loopback
		{Peer: vps.result.NodeID, Addr: ap("203.0.113.9:41000")},   // the mapping vps reports below
		{Peer: vps.result.NodeID, Addr: ap("203.0.113.9:41000")},   // twice
		{Peer: "nosuchnode", Addr: ap("203.0.113.8:1")},
	}}
	candidates := func() []netip.AddrPort {
		t.Helper()
		m, code := w.syncWith(mac, observed)
		if code != http.StatusOK {
			t.Fatalf("mac sync: %d", code)
		}
		for _, p := range m.Peers {
			if p.Name == "vps" {
				return p.Endpoints
			}
		}
		t.Fatal("vps is not among mac's peers")
		return nil
	}
	check := func(what string, want ...string) {
		t.Helper()
		var w []netip.AddrPort
		for _, s := range want {
			w = append(w, ap(s))
		}
		if got := candidates(); !slices.Equal(got, w) {
			t.Fatalf("%s: vps's candidates %v, want %v", what, got, w)
		}
	}
	own := []string{"192.168.1.10:51820", "10.0.0.5:51820"}

	// An endpoint-independent NAT: the mapping is offered on vps's word,
	// ahead of the public address with the WireGuard port. mac's
	// observations add nothing: not the foreign address, not the other port.
	report("endpoint-independent", "203.0.113.9:41000")
	check("NAT keeps mappings", append(own, "203.0.113.9:41000", "203.0.113.9:51820")...)

	// A mapping on another host than the one vps's syncs come from is not
	// offered, whatever a relay's echo said and whatever a peer "confirms".
	report("endpoint-independent", "198.51.100.66:41820")
	check("mapping on a foreign address", append(own, "203.0.113.9:51820")...)

	// A NAT not known to keep mappings: the mapping isn't offered on vps's
	// word, but a peer that reached vps there shows it holds. It comes
	// after vps's own candidates.
	report("unknown", "203.0.113.9:41000")
	check("mapping a peer confirms", append(own, "203.0.113.9:51820", "203.0.113.9:41000")...)
	// Without the confirmation it isn't there.
	observed.Observed = observed.Observed[:2]
	check("unconfirmed mapping, NAT unknown", append(own, "203.0.113.9:51820")...)
	report("symmetric", "203.0.113.9:4000", "203.0.113.9:4001")
	check("symmetric NAT", append(own, "203.0.113.9:51820")...)

	// Mapped and NAT are kept for diagnostics and shown in node list.
	report("endpoint-independent", "203.0.113.9:41000")
	if ni := w.c.NAT()[vps.result.NodeID]; ni.NAT != "endpoint-independent" || len(ni.Mapped) != 1 {
		t.Fatalf("NAT state: %+v", ni)
	}
	out := hostctl.Execute(w.c, hostctl.Request{Cmd: "node list", Caller: "test"})
	if out.Error != "" || !strings.Contains(out.Output, "NAT") || !strings.Contains(out.Output, "endpoint-independent") {
		t.Fatalf("node list: %s %s", out.Output, out.Error)
	}
}

// A peer this node may not open connections to is in its map with what
// answering needs and nothing more (finding #37): an edge or gate host
// used to be told the name, tranche, addresses, ports and client version
// of every core machine of its users, kept current as they roamed.
func TestReplyOnlyPeers(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 100 * time.Millisecond
	mac, web := w.enroll("mac", "core"), w.enroll("web", "edge")
	ap := netip.MustParseAddrPort
	full := api.SyncRequest{WGPort: 51820, PQPort: 51821, SSHPort: 41822, ClientVersion: "v0.5.8", Instance: "aaaa1111aaaa1111",
		Endpoints: []netip.AddrPort{ap("192.168.77.10:51820")}}
	w.syncWith(mac, full)
	webReport := api.SyncRequest{WGPort: 51820, PQPort: 51821, SSHPort: 41822, ClientVersion: "v0.5.8", Instance: "bbbb2222bbbb2222",
		Endpoints: []netip.AddrPort{ap("192.168.88.10:51820")}}
	wm, code := w.syncWith(web, webReport)
	if code != http.StatusOK || len(wm.Peers) != 1 {
		t.Fatalf("web's map: %d, %d peers", code, len(wm.Peers))
	}
	row := w.nodeRow(mac.result.NodeID)
	p := wm.Peers[0]
	if p.MayOpen || p.NodeID != row.ID || !bytes.Equal(p.WGPublicKey, row.WGPublicKey) || !bytes.Equal(p.MLKEMStatic, row.MLKEMStatic) || p.MeshIP4 != row.MeshIP4 {
		t.Fatalf("web needs mac's keys and mesh address to answer it: %+v", p)
	}
	bare := func(p api.Peer) bool {
		return p.Name == "" && p.FQDN == "" && p.Tranche == "" && len(p.Endpoints) == 0 && p.PQPort == 0 && p.SSHPort == 0 && p.ClientVersion == "" && len(p.Ports) == 0 && p.Instance == ""
	}
	if !bare(p) {
		t.Fatalf("web learns more of mac than answering needs: name %q fqdn %q tranche %q endpoints %v pq %d ssh %d version %q ports %v",
			p.Name, p.FQDN, p.Tranche, p.Endpoints, p.PQPort, p.SSHPort, p.ClientVersion, p.Ports)
	}
	raw, _ := json.Marshal(wm)
	for _, leak := range []string{"mac.core", `"mac"`, `"core"`, "192.168.77.10", "aaaa1111"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Errorf("web's map mentions %s", leak)
		}
	}
	// web still accepts what mac may open, and mac still sees all of web.
	if len(wm.Inbound) != 1 || wm.Inbound[0].Peer != row.ID {
		t.Fatalf("web's inbound rules: %+v", wm.Inbound)
	}
	mm, _ := w.syncWith(mac, full)
	if q := mm.Peers[0]; !q.MayOpen || q.Name != "web" || q.Tranche != "edge" || len(q.Endpoints) == 0 || q.PQPort != 51821 || q.SSHPort != 41822 || q.ClientVersion != "v0.5.8" {
		t.Fatalf("mac's entry for web: %+v", q)
	}
	// mac roams: nothing for web to be told.
	w.from(mac, "198.51.100.7:40000")
	moved := full
	moved.Endpoints = []netip.AddrPort{ap("10.20.30.40:51820")}
	w.syncWith(mac, moved)
	webReport.KnownVersion = wm.Version
	if _, code := w.syncWith(web, webReport); code != http.StatusNoContent {
		t.Fatalf("web was sent a map when mac moved: %d", code)
	}
}

// That takes two nodes that send a session token (v0.5.8): the one without
// the other's address can't start the key exchange after it starts over,
// and the token is what has the other start it. A pair with an older client
// in it is told what v0.5.7 told it, until the coordinator is started with
// -withhold-from-old-clients.
func TestReplyOnlyPeersAndOldClients(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 100 * time.Millisecond
	mac, old := w.enroll("mac", "core"), w.enroll("old", "core")
	web, kiosk := w.enroll("web", "edge"), w.enroll("kiosk", "edge")
	ap := netip.MustParseAddrPort
	report := func(version, instance, ep string) api.SyncRequest {
		return api.SyncRequest{WGPort: 51820, PQPort: 51821, SSHPort: 41822, ClientVersion: version, Instance: instance,
			Endpoints: []netip.AddrPort{ap(ep)}}
	}
	w.syncWith(mac, report("v0.5.8", "aaaa1111aaaa1111", "192.168.77.10:51820"))
	w.syncWith(old, report("v0.5.7", "", "192.168.77.11:51820"))
	w.syncWith(kiosk, report("v0.5.7", "", "192.168.88.11:51820"))
	wm, _ := w.syncWith(web, report("v0.5.8", "bbbb2222bbbb2222", "192.168.88.10:51820"))
	km, _ := w.syncWith(kiosk, report("v0.5.7", "", "192.168.88.11:51820"))
	entry := func(m *api.NetMap, of *node) api.Peer {
		t.Helper()
		for _, p := range m.Peers {
			if p.NodeID == of.result.NodeID {
				return p
			}
		}
		t.Fatalf("%s's map has no entry for %s", m.Self.Name, of.result.NodeID)
		return api.Peer{}
	}
	isBare := func(p api.Peer) bool {
		return p.Name == "" && p.FQDN == "" && p.Tranche == "" && len(p.Endpoints) == 0 && p.PQPort == 0 && p.SSHPort == 0 && p.ClientVersion == ""
	}
	asBefore := func(p api.Peer, name, version string) bool {
		return p.Name == name && p.Tranche == "core" && len(p.Endpoints) != 0 && p.PQPort == 51821 && p.SSHPort == 41822 && p.ClientVersion == version
	}
	// What tells the operator when no older client is left (node list).
	if v := w.c.ClientVersions(); v[mac.result.NodeID] != "v0.5.8" || v[old.result.NodeID] != "v0.5.7" || v[kiosk.result.NodeID] != "v0.5.7" || len(v) != 4 {
		t.Fatalf("client versions as reported: %v", v)
	}
	// Both send a token: keys and mesh addresses only.
	if p := entry(wm, mac); p.MayOpen || !isBare(p) {
		t.Fatalf("web (v0.5.8) is told more of mac (v0.5.8) than answering needs: %+v", p)
	}
	// One of the two is older: as v0.5.7 had it, without what only the
	// peers that may open connections get.
	for _, c := range []struct {
		what    string
		p       api.Peer
		name, v string
	}{
		{"web (v0.5.8) of old (v0.5.7)", entry(wm, old), "old", "v0.5.7"},
		{"kiosk (v0.5.7) of mac (v0.5.8)", entry(km, mac), "mac", "v0.5.8"},
		{"kiosk (v0.5.7) of old (v0.5.7)", entry(km, old), "old", "v0.5.7"},
	} {
		if c.p.MayOpen || !asBefore(c.p, c.name, c.v) || len(c.p.Ports) != 0 || c.p.Instance != "" {
			t.Errorf("%s: %+v, want the entry v0.5.7 sent (name, tranche, addresses, ports, version), no ports to open and no token", c.what, c.p)
		}
	}
	// And nobody resolves the name of a node it may not open connections to.
	for _, m := range []*api.NetMap{wm, km} {
		for _, r := range m.DNS {
			if strings.HasPrefix(r.Name, "mac.") || strings.HasPrefix(r.Name, "old.") {
				t.Errorf("%s resolves %s", m.Self.Name, r.Name)
			}
		}
	}
	// The older node is updated: its entries for the token-sending nodes
	// above it lose what they had, at once.
	km2, code := w.syncWith(kiosk, report("v0.5.8", "cccc3333cccc3333", "192.168.88.11:51820"))
	if code != http.StatusOK {
		t.Fatalf("kiosk's sync after its update: %d", code)
	}
	if p := entry(km2, mac); !isBare(p) {
		t.Errorf("kiosk, updated, is still told of mac: %+v", p)
	}
	if p := entry(km2, old); !asBefore(p, "old", "v0.5.7") {
		t.Errorf("kiosk, updated, lost old's entry, and old (v0.5.7) can't be told that kiosk started over: %+v", p)
	}
	// With -withhold-from-old-clients every such entry is bare.
	w.c.WithholdFromOldClients = true
	w.syncWith(mac, report("v0.5.8", "aaaa1111aaaa1111", "192.168.77.12:51820")) // a change, so maps are built again
	wm3, _ := w.syncWith(web, report("v0.5.8", "bbbb2222bbbb2222", "192.168.88.10:51820"))
	km3, _ := w.syncWith(kiosk, report("v0.5.8", "cccc3333cccc3333", "192.168.88.11:51820"))
	for what, p := range map[string]api.Peer{"web of mac": entry(wm3, mac), "web of old": entry(wm3, old), "kiosk of mac": entry(km3, mac), "kiosk of old": entry(km3, old)} {
		if p.MayOpen || !isBare(p) {
			t.Errorf("withholding from old clients too, %s: %+v", what, p)
		}
	}
}

// Revoked certificates reach relays (relay sync) as they reach nodes (map):
// quarantining a node revokes its certificate everywhere.
func TestRevokedSerialsShared(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	aws := w.enrollRelay("aws")
	serial := w.nodeRow(vps.result.NodeID).CertSerial
	if serial == "" {
		t.Fatal("no serial recorded")
	}
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	resp, code := w.relaySync(aws, api.RelaySyncRequest{})
	if code != 200 || !slices.Contains(resp.RevokedSerials, serial) {
		t.Fatalf("relay sync revocations: %d %v", code, resp.RevokedSerials)
	}
	m, _ := w.sync(mac, 0)
	if !slices.Contains(m.RevokedSerials, serial) {
		t.Fatalf("map revocations: %v", m.RevokedSerials)
	}
}

// A relay's usage report is an audited commit that re-sends every map: a
// relay that keeps changing the day or cap count gets one such commit a
// minute, a day that isn't a date is refused, and the calls themselves are
// rate limited.
func TestRelaySyncCannotFloodTheStore(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 20 * time.Millisecond
	// The clock moves by an offset: assigning Now while a connection's
	// handshake reads it is a race.
	var skew atomic.Int64
	w.c.Now = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	aws := w.enrollRelay("aws")
	if _, code := w.relaySync(aws, api.RelaySyncRequest{Day: "2026-11-24"}); code != http.StatusOK {
		t.Fatalf("first relay sync: %d", code)
	}
	seq := w.c.Store.Seq()
	for i := 0; i < 20; i++ {
		day := "2026-11-25"
		if i%2 == 1 {
			day = "2026-11-26"
		}
		w.relaySync(aws, api.RelaySyncRequest{Day: day, CapReached: uint64(i)})
	}
	if got := w.c.Store.Seq() - seq; got != 0 {
		t.Fatalf("20 reports within a minute made %d commits, want 0", got)
	}
	if _, code := w.relaySync(aws, api.RelaySyncRequest{Day: strings.Repeat("x", 4096)}); code != http.StatusBadRequest {
		t.Fatalf("a day that isn't a date: %d, want 400", code)
	}
	// A minute later the new day is written, once.
	skew.Store(int64(61 * time.Second))
	w.relaySync(aws, api.RelaySyncRequest{Day: "2026-11-25", CapReached: 1})
	w.relaySync(aws, api.RelaySyncRequest{Day: "2026-11-26", CapReached: 2})
	if got := w.c.Store.Seq() - seq; got != 1 {
		t.Fatalf("after a minute: %d commits, want 1", got)
	}
	// Past the burst the calls are refused.
	skew.Store(int64(2 * time.Hour))
	refused := 0
	for i := 0; i < 40; i++ {
		if _, code := w.relaySync(aws, api.RelaySyncRequest{Day: "2026-11-26", CapReached: 2}); code == http.StatusTooManyRequests {
			refused++
		}
	}
	if refused < 5 {
		t.Fatalf("40 relay syncs at once: %d refused, want about 10", refused)
	}
}

// A node that starts over (a daemon restart) holds no PSKs, and towards
// peers it may only answer it has no address to start an exchange from
// (finding #37). Its session token reaches the peers that may open
// connections to it, as a change of their maps, so they start one; the
// peers it may only answer are told nothing new about it.
func TestPeerInstanceTellsOfARestart(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 100 * time.Millisecond
	mac, web := w.enroll("mac", "core"), w.enroll("web", "edge")
	ap := netip.MustParseAddrPort
	report := func(instance, ep string) api.SyncRequest {
		return api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.8", Instance: instance,
			Endpoints: []netip.AddrPort{ap(ep)}}
	}
	w.syncWith(web, report("aaaa1111", "192.168.88.10:51820"))
	mm, code := w.syncWith(mac, report("cccc3333", "192.168.77.10:51820"))
	if code != http.StatusOK || len(mm.Peers) != 1 || !mm.Peers[0].MayOpen || mm.Peers[0].Instance != "aaaa1111" {
		t.Fatalf("mac's entry for web: %d %+v", code, mm.Peers)
	}
	wm, _ := w.syncWith(web, report("aaaa1111", "192.168.88.10:51820"))
	if len(wm.Peers) != 1 || wm.Peers[0].MayOpen || wm.Peers[0].Instance != "" {
		t.Fatalf("web's entry for mac (it may only answer it): %+v", wm.Peers)
	}

	// web's daemon restarts: same addresses, a new token. mac is sent a map.
	again := report("bbbb2222", "192.168.88.10:51820")
	w.syncWith(web, again)
	kept := report("cccc3333", "192.168.77.10:51820")
	kept.KnownVersion = mm.Version
	mm2, code := w.syncWith(mac, kept)
	if code != http.StatusOK || mm2.Peers[0].Instance != "bbbb2222" {
		t.Fatalf("mac after web's restart: %d %+v", code, mm2)
	}
	// mac's restart is nothing web is told.
	wm2, _ := w.syncWith(web, again)
	restarted := report("dddd4444", "192.168.77.10:51820")
	restarted.KnownVersion = mm2.Version
	w.syncWith(mac, restarted)
	again.KnownVersion = wm2.Version
	if _, code := w.syncWith(web, again); code != http.StatusNoContent {
		t.Fatalf("web was sent a map when mac restarted: %d", code)
	}
	// A token is a short lowercase word; anything else isn't passed on.
	junk := report("Not A Token\x1b[2J", "192.168.88.10:51820")
	w.syncWith(web, junk)
	mm3, _ := w.sync(mac, 0)
	if mm3.Peers[0].Instance != "" {
		t.Fatalf("a malformed token reached mac's map: %q", mm3.Peers[0].Instance)
	}
}
