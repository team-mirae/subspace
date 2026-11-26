// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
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

// Peer-observed addresses join a node's candidates after what it reported
// (in its order, not sorted) and before the coordinator-observed address,
// but only at a host the node is already known at: an observer contributes
// a port (the NAT mapping it saw), never an address of its choosing.
func TestObservedEndpoints(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	ap := netip.MustParseAddrPort
	w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51821,
		Endpoints: []netip.AddrPort{ap("192.168.1.10:51820"), ap("127.0.0.1:9"), ap("0.0.0.0:51820"), ap("[fe80::1]:51820"), ap("10.0.0.5:51820")},
		Mapped:    []netip.AddrPort{ap("203.0.113.9:51820")}, NAT: "endpoint-independent"})
	vreq := api.SyncRequest{WGPort: 51820, PQPort: 51821, Observed: []api.ObservedEndpoint{
		{Peer: mac.result.NodeID, Addr: ap("198.51.100.66:41820")}, // not an address of mac's: ignored
		{Peer: mac.result.NodeID, Addr: ap("203.0.113.9:40000")},   // mac's mapped address, another port
		{Peer: mac.result.NodeID, Addr: ap("127.0.0.1:9")},         // loopback: ignored
		{Peer: mac.result.NodeID, Addr: ap("203.0.113.9:40000")},   // duplicate
		{Peer: "nosuchnode", Addr: ap("203.0.113.8:1")},
	}}
	vm, _ := w.syncWith(vps, vreq)
	var got []netip.AddrPort
	for _, p := range vm.Peers {
		if p.Name == "mac" {
			got = p.Endpoints
		}
	}
	// Then its relay-observed mapping (endpoint-independent NAT); last the
	// coordinator-observed address (the test client's) + WG port.
	want := []netip.AddrPort{ap("192.168.1.10:51820"), ap("10.0.0.5:51820"), ap("203.0.113.9:40000"), ap("203.0.113.9:51820"), ap("127.0.0.1:51820")}
	if !slices.Equal(got, want) {
		t.Fatalf("mac candidates %v, want %v", got, want)
	}
	// Behind a symmetric NAT the mappings are per destination: not offered.
	w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51821,
		Endpoints: []netip.AddrPort{ap("192.168.1.10:51820"), ap("10.0.0.5:51820")},
		Mapped:    []netip.AddrPort{ap("203.0.113.9:4000"), ap("203.0.113.9:4001")}, NAT: "symmetric"})
	vm, _ = w.syncWith(vps, vreq)
	for _, p := range vm.Peers {
		if p.Name == "mac" {
			got = p.Endpoints
		}
	}
	want = []netip.AddrPort{ap("192.168.1.10:51820"), ap("10.0.0.5:51820"), ap("203.0.113.9:40000"), ap("127.0.0.1:51820")}
	if !slices.Equal(got, want) {
		t.Fatalf("mac candidates behind a symmetric NAT %v, want %v", got, want)
	}
	w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51821,
		Endpoints: []netip.AddrPort{ap("192.168.1.10:51820"), ap("10.0.0.5:51820")},
		Mapped:    []netip.AddrPort{ap("203.0.113.9:51820")}, NAT: "endpoint-independent"})
	// Mapped and NAT are kept for diagnostics and shown in node list.
	if ni := w.c.NAT()[mac.result.NodeID]; ni.NAT != "endpoint-independent" || len(ni.Mapped) != 1 {
		t.Fatalf("NAT state: %+v", ni)
	}
	out := hostctl.Execute(w.c, hostctl.Request{Cmd: "node list", Caller: "test"})
	if out.Error != "" || !strings.Contains(out.Output, "NAT") || !strings.Contains(out.Output, "endpoint-independent") {
		t.Fatalf("node list: %s %s", out.Output, out.Error)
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
	now := time.Now()
	w.c.Now = func() time.Time { return now.Add(61 * time.Second) }
	w.relaySync(aws, api.RelaySyncRequest{Day: "2026-11-25", CapReached: 1})
	w.relaySync(aws, api.RelaySyncRequest{Day: "2026-11-26", CapReached: 2})
	if got := w.c.Store.Seq() - seq; got != 1 {
		t.Fatalf("after a minute: %d commits, want 1", got)
	}
	// Past the burst the calls are refused.
	w.c.Now = func() time.Time { return now.Add(2 * time.Hour) }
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
