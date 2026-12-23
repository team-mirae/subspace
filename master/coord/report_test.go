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
	web := w.enroll("web1", "edge")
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
	p := peerByName(m, "web1")
	if p == nil {
		t.Fatal("web not in mac's map")
	}
	// (The last candidate is the address the coordinator sees: 127.0.0.1
	// in tests, which a real sync never comes from.)
	// (And the public IPv6 address and the mapping beside it are not
	// passed on: this node's syncs don't come from there.)
	want := []netip.AddrPort{ap("192.168.1.1:53"), ap("10.0.0.255:137"), ap("127.0.0.1:51820")}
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
	if p := peerByName(m, "web1"); p.PQPort != 51821 || p.SSHPort != 41822 {
		t.Errorf("pq_port %d, ssh_port %d; want 51821 and 41822", p.PQPort, p.SSHPort)
	}
}

// Peers are told a client version only if it is one a build has; the
// coordinator's own list has it as it was reported.
func TestReportedVersionsPassedOn(t *testing.T) {
	w := setup(t)
	now := time.Now()
	w.setClock(func() time.Time { return now })
	mac, web := w.enroll("mac", "core"), w.enroll("web1", "edge")
	w.sync(mac, 0)
	for _, c := range []struct {
		version string
		passed  bool
	}{
		{"v0.5.21", true}, {"v0.5.21-3-gabc1234", true}, {"v0.5.21-dirty", true}, {"v10.0.1-12-gabcdef0123-dirty", true},
		{"dev", false}, {"0.5.21", false}, {"v0.5", false}, {"v0.5.21-rc1", false}, {"v0.5.21+mac.core.mesh", false},
		{"mac.core.mesh.test", false}, {"v0.5.21-3-gabc1234-mac", false}, {"v1234567890.1.1", false}, {"", false},
	} {
		now = now.Add(6 * time.Minute) // (past what bounds the changes of a version)
		if _, code := w.syncWith(web, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: c.version, Instance: "aaaa"}); code != 200 {
			t.Fatal(code)
		}
		m, _ := w.sync(mac, 0)
		p, want := peerByName(m, "web1"), ""
		if c.passed {
			want = c.version
		}
		if p == nil || p.Endpoints == nil {
			t.Fatalf("a node that reports %q is not in its peer's map as a live one", c.version)
		}
		if p.ClientVersion != want {
			t.Errorf("a node that reports %q has the version %q in its peer's map, want %q", c.version, p.ClientVersion, want)
		}
		if got := w.c.ClientVersions()[web.result.NodeID]; got != c.version {
			t.Errorf("a node that reports %q is listed with %q", c.version, got)
		}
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
	mac, web := w.enroll("mac", "core"), w.enroll("web1", "edge")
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
	web := w.enroll("web1", "edge")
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

// TestPeerCapsUntaggedBuild: a build made after a release has that
// release's forms, whatever the tag distance or a dirty tree (the
// 2026-12-15 outage: midway on v0.5.16-1-g766e6c3 got none). The viewer
// sends no session token, so the entries are not bare and the version
// alone decides; each version is a node of its own, past the identity limit.
func TestPeerCapsUntaggedBuild(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	all := []string{api.PeerCapPunch2, api.PeerCapPQLargeFragments}
	cases := []struct {
		name, version string
		want          bool
	}{
		{"vm-tagged", "v0.5.10", true},
		{"vm-after", "v0.5.16-1-g766e6c3", true},
		{"vm-dirty", "v0.5.10-dirty", true},
		{"vm-older", "v0.5.7-3-gabc1234", false},
		{"vm-dev", "dev", false},
	}
	for i, c := range cases {
		n := w.enroll(c.name, "cloud")
		w.syncWith(n, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: c.version, Instance: fmt.Sprintf("s%d", i)})
	}
	m, _ := w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.10"})
	for _, c := range cases {
		p := peerByName(m, c.name)
		if p == nil || slices.Equal(p.Caps, all) != c.want || (!c.want && len(p.Caps) != 0) {
			t.Errorf("a peer reporting %s: %+v", c.version, p)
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

// The response tag of the key exchange (api.PeerCapPQRespTag) and its sealed
// frames (api.PeerCapPQSealed) are in a peer's entry only on that peer's own
// word: while its reports list them, in full or by their hash, and neither
// by its version nor because the deployment declares no old client left. A
// client that lists nothing new reads the same maps as before.
func TestPeerCapPQRespTag(t *testing.T) {
	testPeersOwnWord(t, api.SyncCapPQRespTag, api.PeerCapPQRespTag)
}

func TestPeerCapPQSealed(t *testing.T) {
	testPeersOwnWord(t, api.SyncCapPQSealed, api.PeerCapPQSealed)
}

func testPeersOwnWord(t *testing.T, syncCap, peerCap string) {
	w := setup(t)
	w.c.LongPoll = 100 * time.Millisecond
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	forms := []string{api.PeerCapPunch2, api.PeerCapPQLargeFragments}
	withTag := append(slices.Clone(forms), peerCap)
	macReq := api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.14", Instance: "m0"}
	vpsReq := api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.14", Instance: "v0",
		Caps: []string{api.SyncCapKEMHash, api.SyncCapReportHash, syncCap}}
	seen := func(what string, want []string) *api.NetMap {
		t.Helper()
		m, code := w.syncWith(mac, macReq)
		if p := peerByName(m, "vps"); code != 200 || p == nil || !slices.Equal(p.Caps, want) {
			t.Fatalf("%s: vps in mac's map: %+v (%d), want caps %v", what, p, code, want)
		}
		return m
	}
	// A current client that doesn't list it.
	if _, code := w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.14", Instance: "v0"}); code != 200 {
		t.Fatalf("sync: %d", code)
	}
	seen("not listed", forms)
	// It lists it: its peers are told, and it is told nothing of a peer
	// that does not.
	vm, code := w.syncWith(vps, vpsReq)
	if code != 200 || len(vm.Peers) != 1 || !slices.Equal(vm.Peers[0].Caps, forms) {
		t.Fatalf("vps's map: %+v (%d), want mac with caps %v", vm, code, forms)
	}
	seen("listed", withTag)
	// The same report by its hash keeps it.
	byHash := api.SyncRequest{KnownVersion: vm.Version, Caps: vpsReq.Caps, ReportHash: api.ReportDigest(vpsReq)}
	if _, code := w.syncWith(vps, byHash); code != 200 && code != http.StatusNoContent {
		t.Fatalf("sync by hash: %d", code)
	}
	seen("listed, report by hash", withTag)
	// A deployment's word for every client is not a client's word for this.
	w.c.WithholdFromOldClients = true
	w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.14", Instance: "v0"})
	seen("no longer listed, no old clients left", forms)
	w.c.WithholdFromOldClients = false
	// Nor is a version.
	w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v9.9.9", Instance: "v0"})
	seen("a later version that doesn't list it", forms)
	// An older client that somehow lists it: its own pairs' business.
	old := vpsReq
	old.ClientVersion, old.Instance = "v0.5.7", ""
	w.syncWith(vps, old)
	seen("listed by an old client", []string{peerCap})
}

// That a peer takes the key exchange at its WireGuard port
// (api.PeerCapPQWGPort) is on that peer's own word too: there while its
// reports list it, gone when they no longer do (it was started on the kernel
// datapath, or rolled back), and never by its version. A change of it is a
// new map for its peers.
func TestPeerCapPQWGPort(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 100 * time.Millisecond
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	forms := []string{api.PeerCapPunch2, api.PeerCapPQLargeFragments}
	report := func(version string, caps ...string) {
		t.Helper()
		if _, code := w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: version, Instance: "v0", Caps: caps}); code != 200 {
			t.Fatalf("sync: %d", code)
		}
	}
	macReq := api.SyncRequest{WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.14", Instance: "m0"}
	seen := func(what string, want []string) {
		t.Helper()
		m, code := w.syncWith(mac, macReq)
		if p := peerByName(m, "vps"); code != 200 || p == nil || !slices.Equal(p.Caps, want) {
			t.Fatalf("%s: vps in mac's map: %+v (%d), want caps %v", what, p, code, want)
		}
		macReq.KnownVersion = m.Version // the next one is answered only with another map
	}
	report("v9.9.9")
	seen("a later version that doesn't list it", forms)
	report("v9.9.9", api.SyncCapPQWGPort)
	seen("listed", append(slices.Clone(forms), api.PeerCapPQWGPort))
	report("v9.9.9", api.SyncCapPQRespTag, api.SyncCapPQWGPort)
	seen("listed with the response tag", append(slices.Clone(forms), api.PeerCapPQRespTag, api.PeerCapPQWGPort))
	report("v9.9.9", api.SyncCapPQRespTag)
	seen("no longer listed", append(slices.Clone(forms), api.PeerCapPQRespTag))
}

// Round 11: a node's own word was enough for any public host and port to
// be given to its peers as one of its endpoints, and they sent their
// handshakes there. A public endpoint is passed on only where the node is
// seen (the address its syncs come from) or once a peer has met the node
// there; a private one, which peers on the same LAN need, as before.
func TestReportedPublicEndpointsNeedTheNodeThere(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	ap := netip.MustParseAddrPort
	victim, lanHost := ap("198.51.100.53:53"), ap("192.168.1.1:161")
	if _, code := w.syncWith(vps, api.SyncRequest{WGPort: 51820, Endpoints: []netip.AddrPort{victim, lanHost}}); code != 200 {
		t.Fatalf("vps sync: %d", code)
	}
	m, code := w.sync(mac, 0)
	if code != 200 {
		t.Fatalf("mac sync: %d", code)
	}
	p := peerByName(m, "vps")
	if p == nil {
		t.Fatal("vps not in mac's map")
	}
	if slices.Contains(p.Endpoints, victim) {
		t.Fatalf("mac is told to reach vps at a public address vps only named: %v", p.Endpoints)
	}
	if !slices.Contains(p.Endpoints, lanHost) {
		t.Fatalf("a private endpoint was left out: %v", p.Endpoints)
	}
	// mac met vps there (its handshake came from that address): confirmed.
	m, code = w.syncWith(mac, api.SyncRequest{WGPort: 51820, Observed: []api.ObservedEndpoint{{Peer: vps.result.NodeID, Addr: victim}}})
	if code != 200 {
		t.Fatalf("mac sync: %d", code)
	}
	if p := peerByName(m, "vps"); p == nil || !slices.Contains(p.Endpoints, victim) {
		t.Fatalf("an endpoint a peer confirmed is not passed on: %v", p.Endpoints)
	}
}
