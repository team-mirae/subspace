// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

// syncRaw is syncWith that also returns the response headers and the size
// of the answer.
func (w *world) syncRaw(n *node, req api.SyncRequest) (m *api.NetMap, code int, hdr http.Header, size int) {
	w.t.Helper()
	b, _ := json.Marshal(req)
	resp, err := n.client.Post(w.srv.URL+api.PathSync, "application/json", bytes.NewReader(b))
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, resp.Header, buf.Len()
	}
	var sm api.SignedNetMap
	if err := json.Unmarshal(buf.Bytes(), &sm); err != nil {
		w.t.Fatal(err)
	}
	if m, err = sm.Verify(n.result.CoordinatorKey); err != nil {
		w.t.Fatal(err)
	}
	return m, resp.StatusCode, resp.Header, buf.Len()
}

// ML-KEM keys by hash (finding G2). A peer's ML-KEM key is 1184 bytes, most
// of its entry and about two thirds of a map, and never changes for a node
// id. A client that lists the kem-hash capability is sent each key once:
// in a later map, a peer whose key was in the map the client says it holds
// comes with the key's hash instead. Clients that don't list it always get
// keys; so does one that asks with need_kem, and one a restarted
// coordinator knows nothing about.
func TestMLKEMKeysByHash(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 100 * time.Millisecond
	mac, vps, web := w.enroll("mac", "core"), w.enroll("vps", "cloud"), w.enroll("web1", "edge")
	w.sync(vps, 0)
	w.sync(web, 0)
	capable := []string{api.SyncCapKEMHash, "some-future-capability"}
	report := func(known uint64, port uint16) api.SyncRequest {
		return api.SyncRequest{KnownVersion: known, WGPort: port, PQPort: 51821, Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.168.1.10:51820")}}
	}
	keys := func(m *api.NetMap) (full, hashed int) {
		t.Helper()
		for _, p := range m.Peers {
			row := w.nodeRow(p.NodeID)
			switch {
			case len(p.MLKEMStatic) != 0 && len(p.MLKEMHash) == 0 && bytes.Equal(p.MLKEMStatic, row.MLKEMStatic):
				full++
			case len(p.MLKEMStatic) == 0 && bytes.Equal(p.MLKEMHash, api.KEMHash(row.MLKEMStatic)):
				hashed++
			default:
				t.Fatalf("peer %s: %d key bytes and %d hash bytes, neither the node's key alone nor its hash alone", p.NodeID, len(p.MLKEMStatic), len(p.MLKEMHash))
			}
		}
		return
	}
	// change makes a new map for mac: vps moves.
	port := uint16(40000)
	change := func() {
		port++
		w.syncWith(vps, report(0, port))
	}

	// The first map: every key, capability or not.
	req := report(0, 51820)
	req.Caps = capable
	m1, code, hdr, size1 := w.syncRaw(mac, req)
	if full, hashed := keys(m1); code != http.StatusOK || full != 2 || hashed != 0 {
		t.Fatalf("first map for a capable client: %d, %d keys in full, %d by hash", code, full, hashed)
	}
	if !api.HasCap(hdr.Values(api.HeaderSyncCaps), api.SyncCapKEMHash) || !api.HasCap(hdr.Values(api.HeaderSyncCaps), api.SyncCapReportHash) {
		t.Fatalf("the coordinator doesn't say what it can do: %q", hdr.Values(api.HeaderSyncCaps))
	}
	// The next one, to a client that holds the first: hashes for the keys
	// it has, and a much smaller map.
	change()
	req.KnownVersion = m1.Version
	m2, code, _, size2 := w.syncRaw(mac, req)
	if full, hashed := keys(m2); code != http.StatusOK || full != 0 || hashed != 2 {
		t.Fatalf("second map for a capable client: %d, %d keys in full, %d by hash", code, full, hashed)
	}
	if size1-size2 < 2*model.KEMPublicKeySize { // two keys sent as hashes, base64 in JSON
		t.Fatalf("a map with keys by hash is %d bytes, with keys %d", size2, size1)
	}
	// The client fills them in from what it kept.
	kept := map[string][]byte{}
	for _, p := range m1.Peers {
		kept[p.NodeID] = p.MLKEMStatic
	}
	if missing := m2.ResolveKEM(func(id string) []byte { return kept[id] }); len(missing) != 0 {
		t.Fatalf("keys the client couldn't fill in: %v", missing)
	}
	for _, p := range m2.Peers {
		if !bytes.Equal(p.MLKEMStatic, w.nodeRow(p.NodeID).MLKEMStatic) {
			t.Fatalf("peer %s resolved to another key", p.NodeID)
		}
	}
	// Nothing changed: no map, as before (the hashes don't make a map new).
	req.KnownVersion = m2.Version
	if _, code := w.syncWith(mac, req); code != http.StatusNoContent {
		t.Fatalf("an unchanged map for a capable client: %d", code)
	}
	// A new peer comes with its key, the old ones by hash.
	pi := w.enroll("pi", "core")
	w.sync(pi, 0)
	m3, _, _, _ := w.syncRaw(mac, req)
	if full, hashed := keys(m3); full != 1 || hashed != 2 {
		t.Fatalf("map with a new peer: %d keys in full, %d by hash, want 1 and 2", full, hashed)
	}
	for _, p := range m3.Peers {
		if (p.NodeID == pi.result.NodeID) != (len(p.MLKEMStatic) != 0) {
			t.Fatalf("peer %s: key in full %v", p.NodeID, len(p.MLKEMStatic) != 0)
		}
	}

	// need_kem: the client lacks a key it was sent a hash for. It is the
	// same map again, so asking for it over and over is limited like any
	// resend (finding #105): once at once, then once a minute.
	w.c.ResendEvery = time.Minute
	req.KnownVersion, req.NeedKEM = m3.Version, true
	m4, code, _, _ := w.syncRaw(mac, req)
	if full, hashed := keys(m4); code != http.StatusOK || full != 3 || hashed != 0 {
		t.Fatalf("map asked for with need_kem: %d, %d keys in full, %d by hash", code, full, hashed)
	}
	req.KnownVersion = m4.Version
	if _, code := w.syncWith(mac, req); code != http.StatusNoContent {
		t.Fatalf("need_kem again within the minute: %d, want 204", code)
	}
	w.c.ResendEvery = 0
	req.NeedKEM = false

	// A client that doesn't list the capability (v0.5.7, the sibling
	// clients): keys always, hashes never.
	old := report(0, 51820)
	o1, _ := w.syncWith(web, old)
	w.sync(w.enroll("web2", "edge"), 0) // a new peer for web: a new map
	old.KnownVersion = o1.Version
	o2, code := w.syncWith(web, old)
	if code != http.StatusOK {
		t.Fatalf("a client without the capability, second map: %d", code)
	}
	if full, hashed := keys(o2); full != len(o2.Peers) || hashed != 0 || len(o2.Peers) < 2 {
		t.Fatalf("a client without the capability: %d of %d keys in full, %d by hash", full, len(o2.Peers), hashed)
	}
	raw, _ := json.Marshal(o2)
	if strings.Contains(string(raw), "mlkem_static_sha256") {
		t.Fatal("a client without the capability was sent a key hash")
	}

	// A restarted coordinator doesn't know what the client holds: keys, for
	// peers that enrolled within a day (TestMapAfterRestart has the others).
	m5, _ := w.syncWith(mac, func() api.SyncRequest { r := req; r.KnownVersion = 0; return r }())
	w2 := w.restart()
	req.KnownVersion = m5.Version
	m6, code, _, _ := w2.syncRaw(mac, req)
	if full, hashed := keys(m6); code != http.StatusOK || full != len(m6.Peers) || hashed != 0 || full < 3 {
		t.Fatalf("first map from a restarted coordinator: %d, %d keys in full, %d by hash", code, full, hashed)
	}
	// And from then on, hashes again.
	port++
	w2.syncWith(vps, report(0, port))
	req.KnownVersion = m6.Version
	m7, _, _, _ := w2.syncRaw(mac, req)
	if full, hashed := keys(m7); full != 0 || hashed != len(m6.Peers) {
		t.Fatalf("second map from a restarted coordinator: %d keys in full, %d by hash", full, hashed)
	}

	// The node's daemon is put back to a build from before v0.5.8. It
	// starts from the map it has stored, can't read the hashes in it, and
	// asks with that map's version: it was told nothing had changed, and
	// went without its peers' keys until its map next changed. A client
	// that doesn't read hashes doesn't hold a map that came with them.
	w2.c.LongPoll = 100 * time.Millisecond
	plain := report(m7.Version, 51820)
	m8, code, _, _ := w2.syncRaw(mac, plain)
	if code != http.StatusOK {
		t.Fatalf("a client without the capability that holds a map sent with hashes: %d, want the map with keys", code)
	}
	if full, hashed := keys(m8); full != len(m7.Peers) || hashed != 0 || m8.Version != m7.Version {
		t.Fatalf("that map: %d of %d keys in full, %d by hash", full, len(m7.Peers), hashed)
	}
	// That one it holds.
	plain.KnownVersion = m8.Version
	if _, code := w2.syncWith(mac, plain); code != http.StatusNoContent {
		t.Fatalf("the same client again, nothing changed: %d, want 204", code)
	}
}

// A client fills in the keys it holds, and only those whose hash matches.
func TestResolveKEM(t *testing.T) {
	a, b := bytes.Repeat([]byte{1}, model.KEMPublicKeySize), bytes.Repeat([]byte{2}, model.KEMPublicKeySize)
	m := &api.NetMap{Peers: []api.Peer{
		{NodeID: "full", MLKEMStatic: a},
		{NodeID: "held", MLKEMHash: api.KEMHash(a)},
		{NodeID: "other", MLKEMHash: api.KEMHash(a)}, // the client holds another key under this id
		{NodeID: "unknown", MLKEMHash: api.KEMHash(b)},
		{NodeID: "bare"}, // a coordinator that sent neither
	}}
	kept := map[string][]byte{"held": a, "other": b, "full": b}
	missing := m.ResolveKEM(func(id string) []byte { return kept[id] })
	if strings.Join(missing, ",") != "other,unknown" {
		t.Fatalf("missing %v, want other and unknown", missing)
	}
	if !bytes.Equal(m.Peers[0].MLKEMStatic, a) || !bytes.Equal(m.Peers[1].MLKEMStatic, a) || m.Peers[2].MLKEMStatic != nil || m.Peers[3].MLKEMStatic != nil {
		t.Fatal("keys filled in wrongly")
	}
}

// The report by hash (finding G5). An idle node sent its whole report every
// 55 seconds, with one observation per peer. A client may send the hash of
// the report the coordinator last accepted instead; the coordinator keeps
// using that report, and asks for it in full (428) when it holds none
// under that hash.
func TestSyncReportByHash(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 100 * time.Millisecond
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	ap := netip.MustParseAddrPort
	w.from(vps, "203.0.113.9:40000")
	full := api.SyncRequest{WGPort: 51820, PQPort: 51821, SSHPort: 41822, ClientVersion: "v0.5.8", Datapath: "userspace", OS: "linux", Arch: "arm64",
		Caps: []string{api.SyncCapKEMHash, api.SyncCapReportHash}, Endpoints: []netip.AddrPort{ap("192.168.1.10:51820"), ap("[2001:db8::10]:51820")},
		Observed: []api.ObservedEndpoint{{Peer: mac.result.NodeID, Addr: ap("198.51.100.7:51820")}}}
	hashOnly := func(known uint64) api.SyncRequest {
		return api.SyncRequest{KnownVersion: known, Caps: full.Caps, ReportHash: api.ReportDigest(full)}
	}
	vpsIn := func(m *api.NetMap) api.Peer {
		t.Helper()
		for _, p := range m.Peers {
			if p.Name == "vps" {
				return p
			}
		}
		t.Fatal("vps is not among mac's peers")
		return api.Peer{}
	}

	// Before the coordinator has the report: 428, and nothing is taken
	// from the request (a request with only a hash reports nothing).
	if _, code := w.syncWith(vps, hashOnly(0)); code != api.SyncReportNeeded {
		t.Fatalf("a hash the coordinator holds no report for: %d, want %d", code, api.SyncReportNeeded)
	}
	// (mac's own report first: vps's entry for mac holds it, since this
	// test's reports carry no session token, as an older client's.)
	w.sync(mac, 0)
	vm, code := w.syncWith(vps, full)
	if code != http.StatusOK {
		t.Fatalf("the report in full: %d", code)
	}
	mm, _ := w.sync(mac, 0)
	before := vpsIn(mm)
	if len(before.Endpoints) != 2 || before.PQPort != 51821 || before.SSHPort != 41822 || before.ClientVersion != "v0.5.8" {
		t.Fatalf("vps as mac sees it: %+v", before)
	}
	// By hash from now on: the report stands, nothing changes for anyone.
	for range 3 {
		if _, code := w.syncWith(vps, hashOnly(vm.Version)); code != http.StatusNoContent {
			t.Fatalf("a sync by report hash: %d, want 204", code)
		}
	}
	if _, code := w.sync(mac, mm.Version); code != http.StatusNoContent {
		t.Fatalf("mac was sent a map after vps synced by hash: %d", code)
	}
	mm2, _ := w.sync(mac, 0)
	if after := vpsIn(mm2); len(after.Endpoints) != 2 || after.PQPort != 51821 || after.SSHPort != 41822 || after.ClientVersion != "v0.5.8" || after.Endpoints[0] != before.Endpoints[0] {
		t.Fatalf("vps as mac sees it after syncs by hash: %+v", after)
	}
	// The hash is of the whole report: another one isn't on record.
	changed := full
	changed.WGPort = 40000
	if _, code := w.syncWith(vps, api.SyncRequest{KnownVersion: vm.Version, ReportHash: api.ReportDigest(changed)}); code != api.SyncReportNeeded {
		t.Fatalf("the hash of a report never sent: %d, want %d", code, api.SyncReportNeeded)
	}
	// What the coordinator sees for itself still counts with a hash: the
	// node's public address moved.
	w.from(vps, "203.0.113.77:40000")
	if m, code := w.syncWith(vps, hashOnly(vm.Version)); code != http.StatusOK || m.Self.PublicAddr.String() != "203.0.113.77" {
		t.Fatalf("a sync by hash from another address: %d (the node's own map names its public address)", code)
	}
	mm3, code := w.sync(mac, mm2.Version)
	if code != http.StatusOK || !containsAddr(vpsIn(mm3).Endpoints, "203.0.113.77:51820") {
		t.Fatalf("mac's map after vps's public address moved: %d", code)
	}
	// A restarted coordinator holds no reports: it asks, and the node's
	// full report puts everything back.
	w2 := w.restart()
	if _, code := w2.syncWith(vps, hashOnly(vm.Version)); code != api.SyncReportNeeded {
		t.Fatalf("a hash after a coordinator restart: %d, want %d", code, api.SyncReportNeeded)
	}
	fullAgain := full
	fullAgain.KnownVersion = vm.Version
	if _, code := w2.syncWith(vps, fullAgain); code != http.StatusOK {
		t.Fatalf("the full report after a restart: %d", code)
	}
	if m, _ := w2.sync(mac, 0); len(vpsIn(m).Endpoints) != 2 {
		t.Fatalf("vps as mac sees it after the restart: %+v", vpsIn(m))
	}
}

func containsAddr(l []netip.AddrPort, want string) bool {
	for _, a := range l {
		if a.String() == want {
			return true
		}
	}
	return false
}
