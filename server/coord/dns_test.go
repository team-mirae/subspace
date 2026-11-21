// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

func answers(m *api.NetMap, name string) []string {
	var out []string
	for _, r := range m.DNS {
		if r.Name == name {
			out = append(out, r.Addr.String())
		}
	}
	return out
}

// Operator-defined records keep the split-horizon rule: a node learns
// nothing about nodes it may not reach. core may open cloud and edge;
// cloud may open edge; edge opens nothing.
func TestCustomDNSVisibility(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	web := w.enroll("web", "edge")
	ip := func(n *node) string { return w.nodeRow(n.result.NodeID).MeshIP4.String() }
	md := "subspace.teammirae.dev"
	put := func(r model.DNSRecord) {
		t.Helper()
		now := time.Now()
		r.CreatedBy, r.CreatedAt, r.UpdatedBy, r.UpdatedAt = "host:test", now, "host:test", now
		if err := w.c.Store.Update(host, "dns.set", func(tx *store.Tx) error { return store.Put(tx, db.DNSRecords, r) }); err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
	}
	put(model.DNSRecord{Name: "db.cloud." + md, Nodes: []string{vps.result.NodeID}})
	put(model.DNSRecord{Name: "secret." + md, Nodes: []string{mac.result.NodeID}})
	put(model.DNSRecord{Name: "printer." + md, Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.50")}, Tranches: []string{w.core.ID}})
	put(model.DNSRecord{Name: "nas.mac.core." + md, Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.9")}})
	put(model.DNSRecord{Name: "both." + md, Nodes: []string{mac.result.NodeID, web.result.NodeID}, Addrs: []netip.Addr{netip.MustParseAddr("2001:db8::1")}})

	mm, _ := w.sync(mac, 0)
	vm, _ := w.sync(vps, 0)
	wm, _ := w.sync(web, 0)
	for _, c := range []struct {
		m    *api.NetMap
		who  string
		name string
		want []string
	}{
		{mm, "mac", "db.cloud." + md, []string{ip(vps)}},
		{vm, "vps", "db.cloud." + md, []string{ip(vps)}},
		{wm, "web", "db.cloud." + md, nil}, // edge doesn't see the cloud zone
		{mm, "mac", "secret." + md, []string{ip(mac)}},
		{vm, "vps", "secret." + md, nil}, // vps may not reach mac
		{mm, "mac", "printer." + md, []string{"192.168.1.50"}},
		{vm, "vps", "printer." + md, nil}, // limited to core
		{mm, "mac", "nas.mac.core." + md, []string{"192.168.1.9"}},
		{vm, "vps", "nas.mac.core." + md, nil}, // under a node vps can't reach
		{mm, "mac", "both." + md, []string{ip(mac), ip(web), "2001:db8::1"}},
		{vm, "vps", "both." + md, []string{ip(web), "2001:db8::1"}}, // mac dropped
		{wm, "web", "both." + md, []string{ip(web), "2001:db8::1"}},
	} {
		if got := answers(c.m, c.name); !slices.Equal(got, c.want) {
			t.Errorf("%s: %s = %v, want %v", c.who, c.name, got, c.want)
		}
	}
	// Overrides of outside names go to every node (or only the tranches
	// given), and don't make the mesh domain a search domain.
	put(model.DNSRecord{Name: "ad.daum.net", Addrs: []netip.Addr{netip.IPv4Unspecified()}})
	put(model.DNSRecord{Name: "intranet.example.com", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.7")}, Tranches: []string{w.core.ID}})
	mm, _ = w.sync(mac, 0)
	vm, _ = w.sync(vps, 0)
	wm, _ = w.sync(web, 0)
	for _, m := range []*api.NetMap{mm, vm, wm} {
		if got := answers(m, "ad.daum.net"); !slices.Equal(got, []string{"0.0.0.0"}) {
			t.Errorf("ad.daum.net = %v", got)
		}
	}
	if answers(mm, "intranet.example.com") == nil || answers(vm, "intranet.example.com") != nil {
		t.Error("override not limited to its tranches")
	}
	// Records right under the mesh domain make it a search domain.
	if !slices.Contains(mm.SearchDomains, md) {
		t.Errorf("mac search domains %v lack %s", mm.SearchDomains, md)
	}
	// Default fallback resolvers: Google, then Cloudflare.
	if len(mm.DNSUpstreams) != 4 || mm.DNSUpstreams[0].String() != "8.8.8.8:53" || mm.DNSUpstreams[2].String() != "1.1.1.1:53" {
		t.Errorf("upstreams %v", mm.DNSUpstreams)
	}
	// A quarantined node gets neither records nor peers, but keeps the
	// upstreams (its DNS shouldn't change because of the quarantine).
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	vm, _ = w.sync(vps, 0)
	if answers(vm, "db.cloud."+md) != nil || len(vm.DNSUpstreams) != 4 {
		t.Errorf("quarantined: %v %v", answers(vm, "db.cloud."+md), vm.DNSUpstreams)
	}
	// Turned off: no upstreams in the map.
	w.c.Store.Update(host, "dns.upstream", func(tx *store.Tx) error {
		return store.Put(tx, db.DNSSettings, db.DNSSettingsRow{ID: db.DNSSettingsID, Off: true, UpdatedBy: "host:test", UpdatedAt: tx.Now()})
	})
	if mm, _ = w.sync(mac, 0); mm.DNSUpstreams != nil {
		t.Errorf("off: upstreams %v", mm.DNSUpstreams)
	}
}

// The store refuses records that would shadow mesh names or point into the
// mesh by address, and nodes that would take a record's name.
func TestCustomDNSChecks(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	md := "subspace.teammirae.dev"
	try := func(r model.DNSRecord) error {
		now := time.Now()
		r.CreatedBy, r.CreatedAt, r.UpdatedBy, r.UpdatedAt = "host:test", now, "host:test", now
		return w.c.Store.Update(host, "dns.set", func(tx *store.Tx) error { return store.Put(tx, db.DNSRecords, r) })
	}
	lan := []netip.Addr{netip.MustParseAddr("192.168.1.2")}
	for name, r := range map[string]model.DNSRecord{
		"node name":      {Name: "mac.core." + md, Addrs: lan},
		"tranche zone":   {Name: "core." + md, Addrs: lan},
		"mesh apex":      {Name: md, Addrs: lan},
		"coordinator":    {Name: "hyperspace." + md, Addrs: lan},
		"contains mesh":  {Name: "teammirae.dev", Addrs: lan},
		"control host":   {Name: rp, Addrs: lan},
		"gate domain":    {Name: "zeropoint.teammirae.dev", Addrs: lan},
		"multicast":      {Name: "ad.example.com", Addrs: []netip.Addr{netip.MustParseAddr("224.0.0.1")}},
		"mesh address":   {Name: "x." + md, Addrs: []netip.Addr{netip.MustParseAddr("10.96.0.9")}},
		"no target":      {Name: "x." + md},
		"upper case":     {Name: "X." + md, Addrs: lan},
		"unknown node":   {Name: "x." + md, Nodes: []string{"nope"}},
		"control chars":  {Name: "x." + md, Addrs: lan, Comment: "a\nb"},
		"duplicate addr": {Name: "x." + md, Addrs: []netip.Addr{lan[0], lan[0]}},
	} {
		if err := try(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := try(model.DNSRecord{Name: "studio.core." + md, Nodes: []string{mac.result.NodeID}, Comment: "old name, for scripts"}); err != nil {
		t.Fatal(err)
	}
	// Outside names can be overridden, and 0.0.0.0/:: block them.
	for _, r := range []model.DNSRecord{
		{Name: "ad.daum.net", Addrs: []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}},
		{Name: "db.example.com", Addrs: lan},
		{Name: "under.zeropoint.teammirae.dev", Addrs: lan}, // below the gate domain, not above it
		{Name: "blocked." + md, Addrs: []netip.Addr{netip.IPv4Unspecified()}},
	} {
		if err := try(r); err != nil {
			t.Errorf("%s: %v", r.Name, err)
		}
	}
	// A node can't be renamed onto a record's name.
	err := w.c.Store.Update(host, "node.rename", func(tx *store.Tx) error {
		n, _ := store.Get(tx, db.Nodes, mac.result.NodeID)
		n.Name = "studio"
		return store.Put(tx, db.Nodes, n)
	})
	if err == nil {
		t.Fatal("node renamed onto a dns record's name")
	}
	// A record keeps its target node from being deleted.
	err = w.c.Store.Update(host, "node.delete", func(tx *store.Tx) error { return store.Delete(tx, db.Nodes, mac.result.NodeID) })
	if err == nil {
		t.Fatal("deleted a node a dns record points at")
	}
}

// An override of an outside name doesn't make the mesh domain a search
// domain (only records right under the mesh domain do).
func TestCustomDNSOverrideSearch(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	now := time.Now()
	r := model.DNSRecord{Name: "ad.daum.net", Addrs: []netip.Addr{netip.IPv4Unspecified()},
		CreatedBy: "host:test", CreatedAt: now, UpdatedBy: "host:test", UpdatedAt: now}
	if err := w.c.Store.Update(host, "dns.set", func(tx *store.Tx) error { return store.Put(tx, db.DNSRecords, r) }); err != nil {
		t.Fatal(err)
	}
	m, _ := w.sync(mac, 0)
	if !slices.Equal(answers(m, "ad.daum.net"), []string{"0.0.0.0"}) {
		t.Fatalf("ad.daum.net = %v", answers(m, "ad.daum.net"))
	}
	if slices.Contains(m.SearchDomains, "subspace.teammirae.dev") {
		t.Errorf("search domains %v", m.SearchDomains)
	}
}
