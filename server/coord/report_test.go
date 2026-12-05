// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

func peerByName(m *api.NetMap, name string) *api.Peer {
	for i := range m.Peers {
		if m.Peers[i].Name == name {
			return &m.Peers[i]
		}
	}
	return nil
}

// What a node reports about itself reaches its peers' maps only where a
// node can be reached: no broadcast, reserved, benchmark or shared
// (100.64/10) address, no relay path, no IPv6 "mapping" that isn't the
// node's own, and only sensible PQ and SSH ports. Private addresses stay:
// two peers on one LAN reach each other there.
func TestReportedEndpointsFiltered(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	web := w.enroll("web", "edge")
	w.sync(mac, 0)
	ap := netip.MustParseAddrPort
	_, code := w.syncWith(web, api.SyncRequest{WGPort: 51820, PQPort: 53, SSHPort: 7,
		Endpoints: []netip.AddrPort{ap("255.255.255.255:9"), ap("192.168.1.1:53"), ap("100.100.100.100:53"),
			ap("198.18.0.1:161"), ap("240.0.0.1:1"), ap("0.1.2.3:9"), ap("10.0.0.255:137"), ap("[fd73:7562:7370::2]:51820"),
			ap("[::ffff:127.0.0.1]:9"), ap("[2001:db8:1:2::5]:51820"), ap("192.168.1.1:0")},
		Mapped: []netip.AddrPort{ap("[2001:db8::1]:1900"), ap("[2001:db8:1:2::77]:40000")}, NAT: "endpoint-independent",
		ClientVersion: "v0.5.7", Instance: "aaaa"})
	if code != 200 {
		t.Fatal(code)
	}
	m, _ := w.sync(mac, 0)
	p := peerByName(m, "web")
	if p == nil {
		t.Fatal("web not in mac's map")
	}
	// (The last candidate is the address the coordinator sees: 127.0.0.1
	// in tests, which a real sync never comes from.)
	want := []netip.AddrPort{ap("192.168.1.1:53"), ap("10.0.0.255:137"), ap("[2001:db8:1:2::5]:51820"), ap("[2001:db8:1:2::77]:40000")}
	if got := p.Endpoints[:min(len(p.Endpoints), len(want))]; !slices.Equal(got, want) {
		t.Errorf("web's candidates: %v, want %v first", p.Endpoints, want)
	}
	for _, e := range p.Endpoints {
		if api.RelayPathPrefix.Contains(e.Addr()) || e.Addr().Unmap().IsLoopback() && e.Addr().Is6() {
			t.Errorf("candidate %v passed", e)
		}
	}
	if p.PQPort != 0 || p.SSHPort != 0 {
		t.Errorf("pq_port %d, ssh_port %d passed; want 0 for both", p.PQPort, p.SSHPort)
	}
	// The usual ports pass.
	w.syncWith(web, api.SyncRequest{WGPort: 51820, PQPort: 51821, SSHPort: 41822, ClientVersion: "v0.5.7", Instance: "aaaa"})
	m, _ = w.sync(mac, 0)
	if p := peerByName(m, "web"); p.PQPort != 51821 || p.SSHPort != 41822 {
		t.Errorf("pq_port %d, ssh_port %d; want 51821 and 41822", p.PQPort, p.SSHPort)
	}
}

// A node that keeps changing its session token or version changes its
// peers' maps (and has them re-key with it) only so often.
func TestIdentityChurnLimited(t *testing.T) {
	w := setup(t)
	now := time.Now()
	w.setClock(func() time.Time { return now })
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10", Instance: "mac0"})
	seen := map[string]bool{}
	for i := range 12 {
		inst := string(rune('a'+i)) + "tok"
		w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10", Instance: inst})
		m, _ := w.sync(mac, 0)
		if p := peerByName(m, "vps"); p != nil {
			seen[p.Instance] = true
		}
	}
	// The first token, and five changes.
	if len(seen) != 6 {
		t.Fatalf("mac's map named %d tokens of vps in 12 changes, want 6", len(seen))
	}
	// Endpoints still go through while the token is held.
	w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10", Instance: "zzz",
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.168.7.7:51820")}})
	m, _ := w.sync(mac, 0)
	if p := peerByName(m, "vps"); p == nil || !slices.Contains(p.Endpoints, netip.MustParseAddrPort("192.168.7.7:51820")) || p.Instance == "zzz" {
		t.Fatalf("vps in mac's map: %+v", p)
	}
	// Later, the token goes through again.
	now = now.Add(6 * time.Minute)
	w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10", Instance: "zzz"})
	m, _ = w.sync(mac, 0)
	if p := peerByName(m, "vps"); p == nil || p.Instance != "zzz" {
		t.Fatalf("vps's token after a pause: %+v", p)
	}
}

// Relay entries name only tranches the node sees: its own and its peers'.
func TestRelayServesOnlyVisibleTranches(t *testing.T) {
	w := setup(t)
	mac, web := w.enroll("mac", "core"), w.enroll("web", "edge")
	rl := w.enrollRelay("low")
	w.updateRelay(rl.result.NodeID, func(r *model.Relay) {
		r.Status, r.Endpoints = model.RelayActive, []model.RelayEndpoint{{Transport: "tls", Host: "203.0.113.2", Port: 443}}
		r.Serves = []string{w.core.ID, w.edge.ID, w.cloud.ID}
	})
	// Both send tokens: mac is in web's map as keys and addresses only.
	w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10", Instance: "mac0"})
	wm, _ := w.syncWith(web, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10", Instance: "web0"})
	if len(wm.Relays) != 1 || !slices.Equal(wm.Relays[0].Serves, []string{"edge"}) {
		t.Fatalf("relays in web's map: %+v, want low serving [edge]", wm.Relays)
	}
	// mac sees web by name: both tranches.
	mm, _ := w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10", Instance: "mac0"})
	if len(mm.Relays) != 1 || !slices.Equal(mm.Relays[0].Serves, []string{"core", "edge"}) {
		t.Fatalf("relays in mac's map: %+v, want low serving [core edge]", mm.Relays)
	}
}

// Search domains: the node's own tranche first, then by level, the mesh
// domain last.
func TestSearchDomainOrder(t *testing.T) {
	w := setup(t)
	w.enroll("mac", "core")
	w.enroll("vps", "cloud")
	web := w.enroll("web", "edge")
	m, _ := w.sync(web, 0)
	if len(m.SearchDomains) == 0 || m.SearchDomains[0] != "edge."+m.MeshDomain {
		t.Fatalf("web's search domains: %v, want its own tranche first", m.SearchDomains)
	}
	for i := 1; i < len(m.SearchDomains); i++ {
		if m.SearchDomains[i] == "cloud."+m.MeshDomain && slices.Index(m.SearchDomains, "core."+m.MeshDomain) > i {
			t.Fatalf("web's search domains: %v, want core before cloud", m.SearchDomains)
		}
	}
}

// Peer capabilities: from a peer's own report (pairwise), for every peer
// once the deployment declares that no old client is left, and for bare
// entries, which only clients with session tokens get.
func TestPeerCaps(t *testing.T) {
	w := setup(t)
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	all := []string{api.PeerCapPunch2, api.PeerCapPQLargeFragments}
	w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10", Instance: "v0"})
	m, _ := w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10", Instance: "m0"})
	if p := peerByName(m, "vps"); p == nil || !slices.Equal(p.Caps, all) {
		t.Fatalf("a v0.5.10 peer: %+v", p)
	}
	// A peer that says it is older gets the old forms, with this node.
	w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.7"})
	m, _ = w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10", Instance: "m0"})
	if p := peerByName(m, "vps"); p == nil || len(p.Caps) != 0 {
		t.Fatalf("a peer reporting v0.5.7: %+v", p)
	}
	// Once no old client is left, every peer gets the new forms.
	w.c.WithholdFromOldClients = true
	m, _ = w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10", Instance: "m0"})
	if p := peerByName(m, "vps"); p == nil || !slices.Equal(p.Caps, all) {
		t.Fatalf("a peer reporting v0.5.7 with no old clients left: %+v", p)
	}
}
