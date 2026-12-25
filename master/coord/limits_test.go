// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostctl"
	"github.com/team-mirae/subspace/master/store"
)

func (w *world) serviceCert(n *node, name string) (int, *x509.Certificate) {
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&sk.PublicKey)
	var sc api.CertResponse
	code := post(w.t, n.client, w.srv.URL+api.PathServiceCert, api.ServiceCertRequest{Name: name, PublicKey: der}, &sc)
	if code != 200 {
		return code, nil
	}
	leaf, _ := x509.ParseCertificate(sc.CertChain[0])
	return code, leaf
}

// A node can't hammer the endpoints that sign and commit (finding #13).
func TestNodeRateLimits(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	seq := w.c.Store.Seq()
	ok := 0
	var last int
	for range 15 {
		if last, _ = w.serviceCert(mac, "svc"); last == 200 {
			ok++
		}
	}
	if ok != 10 || last != http.StatusTooManyRequests {
		t.Fatalf("service certs: %d issued, last status %d; want a burst of 10 then 429", ok, last)
	}
	if got := w.c.Store.Seq() - seq; got != 10 {
		t.Fatalf("%d commits for 10 service certificates", got)
	}
	// Other nodes have their own budget.
	vps := w.enroll("vps", "cloud")
	if code, _ := w.serviceCert(vps, "svc"); code != 200 {
		t.Fatalf("other node limited: %d", code)
	}
	// Renewals: refused while not due, however often asked.
	for range 5 {
		if code := post(t, vps.client, w.srv.URL+api.PathRenew, api.RenewRequest{}, nil); code != http.StatusTooManyRequests {
			t.Fatalf("early renew: %d", code)
		}
	}
	if code := post(t, vps.client, w.srv.URL+api.PathSync, api.SyncRequest{}, nil); code == http.StatusTooManyRequests {
		t.Fatal("a node's first sync was refused")
	}
}

// The calls that only read are limited per node too (finding #27): sync,
// gate configuration and the release manifest. Before, one node (even a
// quarantined one) could repeat them as fast as the coordinator answered.
func TestNodeReadLimits(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 10 * time.Millisecond
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	m, _ := w.sync(mac, 0)
	count := func(n int, call func() int) (ok int, last int) {
		for range n {
			if last = call(); last != http.StatusTooManyRequests {
				ok++
			}
		}
		return
	}
	// Holding the current version: no map, so only the request limit acts.
	ok, last := count(120, func() int { _, code := w.sync(mac, m.Version); return code })
	if ok < 95 || ok > 105 || last != http.StatusTooManyRequests {
		t.Fatalf("syncs: %d answered, last status %d; want a burst of about 100 then 429", ok, last)
	}
	ok, last = count(30, func() int { return post(t, mac.client, w.srv.URL+api.PathGateConfig, struct{}{}, nil) })
	if ok != 20 || last != http.StatusTooManyRequests {
		t.Fatalf("gate config: %d answered, last status %d; want a burst of 20 then 429", ok, last)
	}
	ok, last = count(15, func() int { return post(t, mac.client, w.srv.URL+api.PathRelease, struct{}{}, nil) })
	if ok != 10 || last != http.StatusTooManyRequests {
		t.Fatalf("release: %d answered, last status %d; want a burst of 10 then 429", ok, last)
	}
	// A quarantined node gets no bigger budget, and other nodes keep theirs.
	w.setNodeStatus(mac.result.NodeID, model.NodeQuarantined)
	if _, code := w.sync(mac, m.Version); code != http.StatusTooManyRequests {
		t.Fatalf("quarantined node past its budget: %d", code)
	}
	if _, code := w.sync(vps, 0); code != http.StatusOK {
		t.Fatalf("other node limited: %d", code)
	}
}

// A request whose body doesn't arrive is given up on: a client could send
// its headers and then nothing (or a byte now and then) and hold a handler
// for as long as it liked. The deadline is for the body only: a long-poll
// outlasts it.
func TestRequestBodyDeadline(t *testing.T) {
	defer coord.SetBodyReadTimeout(200 * time.Millisecond)()
	w := setup(t)
	conn, err := tls.Dial("tcp", w.srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true}) // the test server's own certificate
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// 100 bytes announced, 10 sent.
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"device_c", api.PathEnrollPoll)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer to a request whose body stalled (after %v): %v", time.Since(start), err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || time.Since(start) > 3*time.Second {
		t.Fatalf("stalled body: %d after %v, want 400 after about 200ms", resp.StatusCode, time.Since(start))
	}

	mac := w.enroll("mac", "core")
	m, _ := w.sync(mac, 0)
	w.c.LongPoll = 600 * time.Millisecond
	start = time.Now()
	if _, code := w.sync(mac, m.Version); code != http.StatusNoContent || time.Since(start) < 500*time.Millisecond {
		t.Fatalf("long-poll: %d after %v, want 204 after 600ms", code, time.Since(start))
	}
}

// A node has one long-poll at a time (finding #27): a new sync ends the one
// before it, which is told to back off and gets no map built.
func TestOneSyncPerNode(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 5 * time.Second
	mac := w.enroll("mac", "core")
	m, _ := w.sync(mac, 0)
	first := make(chan int, 1)
	go func() { _, code := w.sync(mac, m.Version); first <- code }()
	time.Sleep(100 * time.Millisecond) // let it start waiting
	second := make(chan int, 1)
	go func() { _, code := w.sync(mac, m.Version); second <- code }()
	select {
	case code := <-first:
		if code != http.StatusTooManyRequests {
			t.Fatalf("replaced sync: %d, want 429", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the first long-poll kept waiting after a second one from the same node")
	}
	// The newer one is the node's sync now: it gets the next change.
	w.setNodeStatus(mac.result.NodeID, model.NodeQuarantined)
	select {
	case code := <-second:
		if code != http.StatusOK {
			t.Fatalf("current sync after a change: %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the current long-poll didn't see the change")
	}
}

// After a demotion or transfer, a node renews early into its new identity.
func TestRenewAfterIdentityChange(t *testing.T) {
	w := setup(t)
	web := w.enroll("web1", "core")
	_, svc := w.serviceCert(web, "grafana")
	out := hostctl.Execute(w.c, hostctl.Request{Cmd: "node demote", Args: []string{"web1", "edge"}, Caller: "test"})
	if out.Error != "" {
		t.Fatal(out.Error)
	}
	var cr api.CertResponse
	if code := post(t, web.client, w.srv.URL+api.PathRenew, api.RenewRequest{}, &cr); code != 200 {
		t.Fatalf("renew after demotion: %d", code)
	}
	web.client = w.mtls(cr.CertChain, web.key)
	// Everything issued for the old tranche is revoked in every map.
	other := w.enroll("other", "edge")
	m, _ := w.sync(other, 0)
	oldLeaf, _ := x509.ParseCertificate(web.result.CertChain[0])
	for _, s := range []string{oldLeaf.SerialNumber.Text(16), svc.SerialNumber.Text(16)} {
		if !slices.Contains(m.RevokedSerials, s) {
			t.Fatalf("old-tranche certificate %s not revoked: %v", s, m.RevokedSerials)
		}
	}
	newLeaf, _ := x509.ParseCertificate(cr.CertChain[0])
	if slices.Contains(m.RevokedSerials, newLeaf.SerialNumber.Text(16)) {
		t.Fatal("the new certificate is revoked")
	}
}

// Service certificates are recorded, so they are revoked with their node.
func TestServiceCertsRevokedWithNode(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	_, svc := w.serviceCert(mac, "grafana")
	m, _ := w.sync(vps, 0)
	if slices.Contains(m.RevokedSerials, svc.SerialNumber.Text(16)) {
		t.Fatal("active node's service certificate revoked")
	}
	w.setNodeStatus(mac.result.NodeID, model.NodeDisabled)
	m, _ = w.sync(vps, m.Version)
	if !slices.Contains(m.RevokedSerials, svc.SerialNumber.Text(16)) {
		t.Fatalf("disabled node's service certificate not revoked: %v", m.RevokedSerials)
	}
	// Expired entries are dropped from the node row.
	w.c.Store.View(func(v *store.View) error {
		n, _ := store.Get(v, db.Nodes, mac.result.NodeID)
		n.PruneCerts(time.Now().Add(ca.LeafLifetime + time.Hour))
		if len(n.ServiceCerts) != 0 {
			t.Fatal("expired service certificate kept")
		}
		return nil
	})
}

// The pending table can't be filled from one address, and a request is
// pushed out for room only once it has waited enrollGrace (finding #20).
func TestEnrollStartFlood(t *testing.T) {
	w := setup(t)
	now := time.Now()
	w.setNow(func() time.Time { return now })
	start := func(remote string) (api.EnrollStartResponse, error) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pkix, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		return w.c.StartEnrollment(signed(k, api.EnrollStart{Name: "box1", Tranche: "core", OS: "linux", Arch: "amd64",
			WGPublicKey: make([]byte, 32), MLKEMStatic: newKEMKey(), IdentityKey: pkix}), remote)
	}
	var first, prev api.EnrollStartResponse
	for i := range 10 {
		now = now.Add(time.Second)
		resp, err := start("198.51.100.7")
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = resp
		}
		prev = resp
	}
	// The address is at its cap and every request is fresh: the new one
	// waits, none is dropped.
	if _, err := start("198.51.100.7"); !errors.Is(err, coord.ErrEnrollBusy) {
		t.Fatalf("an 11th request from one address: %v, want ErrEnrollBusy", err)
	}
	if _, err := w.c.PollEnrollment(first.DeviceCode); !errors.Is(err, coord.ErrEnrollPending) {
		t.Fatalf("a fresh request was dropped for room: %v", err)
	}
	// Once the oldest has waited out the grace, it makes room.
	now = now.Add(3 * time.Minute)
	last, err := start("198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.PollEnrollment(first.DeviceCode); !errors.Is(err, coord.ErrUnknownCode) {
		t.Fatalf("oldest request from a flooding address kept: %v", err)
	}
	for _, r := range []api.EnrollStartResponse{prev, last} {
		if _, err := w.c.PollEnrollment(r.DeviceCode); !errors.Is(err, coord.ErrEnrollPending) {
			t.Fatalf("newer request dropped: %v", err)
		}
	}
	// Another address is unaffected.
	other, _ := start("203.0.113.5")
	if _, err := w.c.PollEnrollment(other.DeviceCode); !errors.Is(err, coord.ErrEnrollPending) {
		t.Fatal(err)
	}
	// Over HTTP, starts are rate limited per client address, and a new
	// address starts with a few tokens, not a full burst.
	codes := map[int]int{}
	for range 6 {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pkix, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		req := signed(k, api.EnrollStart{Name: "box1", Tranche: "core", OS: "linux", Arch: "amd64", WGPublicKey: make([]byte, 32),
			MLKEMStatic: newKEMKey(), IdentityKey: pkix})
		codes[post(t, w.srv.Client(), w.srv.URL+api.PathEnrollStart, req, nil)]++
	}
	if codes[http.StatusOK] != 3 || codes[http.StatusTooManyRequests] != 3 {
		t.Fatalf("enroll/start from a new address: %v, want 3 accepted, then 429", codes)
	}
}

// A deleted node's address isn't handed to the next node (finding #23).
func TestAddressesNotReusedAtOnce(t *testing.T) {
	w := setup(t)
	a := w.enroll("a", "core")
	b := w.enroll("b", "core")
	w.c.Store.Update(host, "node.delete", func(tx *store.Tx) error { return store.Delete(tx, db.Nodes, b.result.NodeID) })
	c := w.enroll("c", "core")
	ip := func(n *node) string {
		var s string
		w.c.Store.View(func(v *store.View) error {
			x, _ := store.Get(v, db.Nodes, n.result.NodeID)
			s = x.MeshIP4.String()
			return nil
		})
		return s
	}
	ipA, ipC := ip(a), ip(c)
	w.c.Store.View(func(v *store.View) error {
		tr, _ := store.Get(v, db.Tranches, w.core.ID)
		if tr.LastIP4.String() != ipC {
			t.Fatalf("tranche cursor %v, want %v", tr.LastIP4, ipC)
		}
		return nil
	})
	if ipC == ipA || ipC == w.core.Subnet4.Addr().Next().Next().String() {
		t.Fatalf("c got %v (a has %v): the deleted node's address was reused", ipC, ipA)
	}
}

func signed(k *ecdsa.PrivateKey, r api.EnrollStart) api.EnrollStart {
	h := sha256.Sum256(r.SigningBytes())
	r.Sig, _ = ecdsa.SignASN1(rand.Reader, k, h[:])
	return r
}

// Deleting a node keeps its certificates revoked until they expire: the
// node record goes, so the store keeps their serials separately.
func TestDeletedNodeCertsStayRevoked(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	_, svc := w.serviceCert(mac, "grafana")
	var nodeSerial string
	w.c.Store.View(func(v *store.View) error {
		n, _ := store.Get(v, db.Nodes, mac.result.NodeID)
		nodeSerial = n.CertSerial
		return nil
	})
	if nodeSerial == "" {
		t.Fatal("no node certificate serial recorded")
	}
	m, _ := w.sync(vps, 0)
	err := w.c.Store.Update(host, "node.delete", func(tx *store.Tx) error {
		n, _ := store.Get(tx, db.Nodes, mac.result.NodeID)
		if err := coord.RetireNodeCerts(tx, n); err != nil {
			return err
		}
		return store.Delete(tx, db.Nodes, n.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
	m, _ = w.sync(vps, m.Version)
	for _, s := range []string{nodeSerial, svc.SerialNumber.Text(16)} {
		if !slices.Contains(m.RevokedSerials, s) {
			t.Fatalf("deleted node's certificate %s not revoked: %v", s, m.RevokedSerials)
		}
	}
	// Once expired they leave the list, and the next delete prunes the rows.
	w.c.Store.View(func(v *store.View) error {
		snap := coord.Snapshot(v, time.Now())
		later := time.Now().Add(ca.LeafLifetime + time.Hour)
		for _, c := range snap.RetiredCerts {
			if later.Before(c.NotAfter) {
				t.Fatalf("retired certificate outlives a node certificate: %v", c)
			}
		}
		return nil
	})
}

// After a rename the node renews at once, and the certificates naming the
// old FQDN (node and service) are revoked; a plain renewal revokes nothing.
func TestRenameRevokesOldNameCerts(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	_, svc := w.serviceCert(mac, "grafana")
	oldSerial := w.nodeRow(mac.result.NodeID).CertSerial
	w.c.Store.Update(host, "node.rename", func(tx *store.Tx) error {
		n, _ := store.Get(tx, db.Nodes, mac.result.NodeID)
		n.Name = "studio1"
		return store.Put(tx, db.Nodes, n)
	})
	var cr api.CertResponse
	if code := post(t, mac.client, w.srv.URL+api.PathRenew, api.RenewRequest{}, &cr); code != 200 {
		t.Fatalf("renew after rename: %d", code)
	}
	m, _ := w.sync(vps, 0)
	for _, s := range []string{oldSerial, svc.SerialNumber.Text(16)} {
		if !slices.Contains(m.RevokedSerials, s) {
			t.Fatalf("certificate %s naming the old FQDN not revoked: %v", s, m.RevokedSerials)
		}
	}
	newSerial := w.nodeRow(mac.result.NodeID).CertSerial
	if slices.Contains(m.RevokedSerials, newSerial) {
		t.Fatal("new certificate revoked")
	}
	// A plain renewal when due leaves the superseded certificate alone.
	mac.client = w.mtls(cr.CertChain, mac.key)
	w.setNow(func() time.Time { return time.Now().Add(4 * 24 * time.Hour) })
	if code := post(t, mac.client, w.srv.URL+api.PathRenew, api.RenewRequest{}, nil); code != 200 {
		t.Fatalf("plain renew: %d", code)
	}
	m, _ = w.sync(vps, 0)
	if slices.Contains(m.RevokedSerials, newSerial) {
		t.Fatal("plain renewal revoked the superseded certificate")
	}
}

// The same observations in another order are not a change (nodes up to
// v0.5.1 report them in map order): no new map for the node or its peers.
// Counted as one, every such sync woke every long-poll in the mesh.
func TestSyncObservedOrderIsNotAChange(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 150 * time.Millisecond
	mac, vps, pi := w.enroll("mac", "core"), w.enroll("vps", "cloud"), w.enroll("pi", "core")
	w.sync(vps, 0)
	w.sync(pi, 0)
	ap := netip.MustParseAddrPort
	obs := []api.ObservedEndpoint{
		{Peer: vps.result.NodeID, Addr: ap("203.0.113.7:40000")},
		{Peer: pi.result.NodeID, Addr: ap("203.0.113.8:40001")},
	}
	req := api.SyncRequest{WGPort: 51820, PQPort: 51821, Observed: obs}
	m, code := w.syncWith(mac, req)
	if code != http.StatusOK {
		t.Fatalf("first sync: %d", code)
	}
	vm, code := w.sync(vps, 0)
	if code != http.StatusOK || vm.Version != m.Version {
		t.Fatalf("vps sync: %d, version %d, want %d", code, vm.Version, m.Version)
	}
	req.KnownVersion = m.Version
	req.Observed = []api.ObservedEndpoint{obs[1], obs[0]}
	if _, code := w.syncWith(mac, req); code != http.StatusNoContent {
		t.Fatalf("reordered observations: %d, want 204 (no new map)", code)
	}
	if _, code := w.sync(vps, vm.Version); code != http.StatusNoContent {
		t.Fatalf("peer after reordered observations: %d, want 204", code)
	}
	// A different observation still is one, when it changes a map: pi seen
	// at the mapping it reported, which isn't offered on pi's word alone
	// (its NAT is not known to keep mappings). One that changes no map,
	// like the two above at addresses their peers never reported, sends
	// none.
	w.from(pi, "203.0.113.8:40001")
	w.syncWith(pi, api.SyncRequest{WGPort: 51820, PQPort: 51821, Endpoints: []netip.AddrPort{ap("192.168.1.10:51820")},
		Mapped: []netip.AddrPort{ap("203.0.113.8:40009")}, NAT: "unknown"})
	m1, _ := w.syncWith(mac, func() api.SyncRequest { r := req; r.KnownVersion = 0; return r }())
	req.KnownVersion = m1.Version
	req.Observed[0].Addr = ap("203.0.113.8:40009")
	m2, code := w.syncWith(mac, req)
	if code != http.StatusOK || m2.Version == m1.Version {
		t.Fatalf("changed observation: %d", code)
	}
	for _, p := range m2.Peers {
		if p.Name == "pi" && !slices.Contains(p.Endpoints, ap("203.0.113.8:40009")) {
			t.Fatalf("pi's confirmed mapping is not among its candidates: %v", p.Endpoints)
		}
	}
}

// A version that changes nothing for a node isn't sent to it: every change
// of any node's live state used to go to every node as a full signed map.
// The node still gets a map when its own changes, and a fresh lease when
// the one it holds is half over.
func TestSyncSkipsUnchangedMaps(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 150 * time.Millisecond
	mac, vps, pi := w.enroll("mac", "core"), w.enroll("vps", "cloud"), w.enroll("pi", "core")
	w.sync(pi, 0)
	w.sync(vps, 0)
	m, code := w.sync(mac, 0)
	if code != http.StatusOK {
		t.Fatalf("first sync: %d", code)
	}
	ap := netip.MustParseAddrPort
	// vps reports an observation that adds nothing to any map (an address
	// pi never reported): the version moves, mac's map doesn't.
	ver := func() uint64 { mm, _ := w.sync(vps, 0); return mm.Version }
	v0 := ver()
	w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, Endpoints: []netip.AddrPort{ap("192.168.1.10:51820")},
		Observed: []api.ObservedEndpoint{{Peer: pi.result.NodeID, Addr: ap("203.0.113.9:40000")}}})
	if v1 := ver(); v1 == v0 {
		t.Fatal("the test needs a version change that leaves mac's map alone")
	}
	if _, code := w.sync(mac, m.Version); code != http.StatusNoContent {
		t.Fatalf("mac was sent a map that changes nothing for it: %d", code)
	}
	// A change that is mac's business arrives, under the new version.
	w.syncWith(pi, api.SyncRequest{WGPort: 40123, PQPort: 51821, Endpoints: []netip.AddrPort{ap("192.168.1.77:40123")}})
	m2, code := w.sync(mac, m.Version)
	if code != http.StatusOK || m2.Version == m.Version {
		t.Fatalf("mac's map changed (pi moved) but wasn't sent: %d", code)
	}
	// A node that lost its map (version 0) gets one whatever was sent before.
	if _, code := w.sync(mac, 0); code != http.StatusOK {
		t.Fatalf("mac without a map: %d", code)
	}
	m3, _ := w.sync(mac, 0)
	if _, code := w.sync(mac, m3.Version); code != http.StatusNoContent {
		t.Fatalf("mac up to date: %d", code)
	}
	// Half the lease on, the same map is sent again with a new lease:
	// without any change in the mesh a node's lease would otherwise run out.
	base := time.Now()
	w.setNow(func() time.Time { return base.Add(api.NetMapLeaseValid/2 + time.Minute) })
	m4, code := w.sync(mac, m3.Version)
	if code != http.StatusOK || !m4.LeaseExpires.After(m3.LeaseExpires.Add(time.Hour)) {
		t.Fatalf("lease refresh at half time: %d", code)
	}
}

// Maps to one node are paced: past the burst a map is held back, not
// refused, and the node then gets the current one.
func TestSyncMapPacing(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	// The clock stands still while the burst is spent: signing 30 maps
	// (ECDSA P-521 + ML-DSA-87) can take seconds under the race detector,
	// which would refill the bucket on a real clock.
	base := time.Now()
	w.setNow(func() time.Time { return base })
	for i := range 30 {
		if _, code := w.sync(mac, 0); code != http.StatusOK {
			t.Fatalf("sync %d: %d", i, code)
		}
	}
	// 2.8 s on, the next token (one per 3 s) is 200 ms away.
	w.setNow(func() time.Time { return base.Add(2800 * time.Millisecond) })
	start := time.Now()
	m, code := w.sync(mac, 0)
	if code != http.StatusOK || m == nil {
		t.Fatalf("paced sync: %d", code)
	}
	if d := time.Since(start); d < 100*time.Millisecond || d > 2*time.Second {
		t.Fatalf("paced sync answered after %v, want about 200ms", d)
	}
}

// The whole maps of one owner's nodes have a pace together as well: past the
// burst a node waits for its turn, which it keeps when its poll ends, and gets
// the map that is current by then. A map that goes as what changed in the last
// one is not among them, and another owner's node waits for nothing.
func TestWholeMapsArePacedPerOwner(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 300 * time.Millisecond
	mac, mac2, mac3 := w.enroll("mac", "core"), w.enroll("mac2", "core"), w.enroll("mac3", "core") // alice's
	bob1 := w.enrollWith("bob1", "cloud", w.asBob())
	base := time.Now()
	w.setNow(func() time.Time { return base })
	d := w.deltaClient(mac)
	d.next("a first map", "whole")
	if left := w.c.SpendWholeMapsOf(w.alice.ID); left != 30*model.MaxNodesPerUser-1 {
		t.Fatalf("%d whole maps were left to the owner after one, want 30 for each node one may have, less one", left)
	}
	if _, code := w.sync(mac2, 0); code != http.StatusNoContent {
		t.Errorf("a node without a map, after the owner's whole ones are used up: %d, want 204 when the poll ends", code)
	}
	at := w.mover(mac2)()
	if m, _ := d.next("a change, while whole maps wait", "changes"); !slices.Contains(endpointsOf(m, mac2.result.NodeID), at) {
		t.Errorf("the change has %v for the node that moved to %v", endpointsOf(m, mac2.result.NodeID), at)
	}
	if _, code := w.sync(bob1, 0); code != http.StatusOK {
		t.Errorf("another owner's node, while alice's wait: %d", code)
	}
	// mac2 has the second of the turns to come (one a second), 200 ms from
	// now. Whoever asks before it asks again still comes after it.
	w.setNow(func() time.Time { return base.Add(1800 * time.Millisecond) })
	if _, code := w.sync(mac3, 0); code != http.StatusNoContent {
		t.Errorf("a node that asked after one that waits: %d, want 204 when the poll ends", code)
	}
	w.c.LongPoll = 30 * time.Second
	began := time.Now()
	w.setNow(func() time.Time { return base.Add(1800*time.Millisecond + time.Since(began)) })
	if m, code := w.sync(mac2, 0); code != http.StatusOK || len(m.Peers) == 0 {
		t.Errorf("a whole map whose turn comes during the poll: %d", code)
	}
	if took := time.Since(began); took < 100*time.Millisecond || took > 10*time.Second {
		t.Errorf("it came after %v, want about 200ms", took)
	}
}

// What a node reports about itself re-sends every node's map when it
// changes. One node can't use that to keep the whole mesh re-syncing: past
// a burst its changes wait, and a node that is in nobody's map (here:
// quarantined) causes none at all.
func TestSyncStateChangesLimited(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 50 * time.Millisecond
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	// vps's state changes; mac, which may connect to it, has it in its map.
	// Each says which version it holds, so each gets a map only when there
	// is a new one for it (and the per-node map pacing stays out of it).
	w.sync(vps, 0)
	m, _ := w.sync(mac, 0)
	versions := map[uint64]bool{m.Version: true}
	held := map[*node]uint64{mac: m.Version}
	flap := func(i int) {
		if vm, code := w.syncWith(vps, api.SyncRequest{KnownVersion: held[vps], WGPort: uint16(40000 + i), PQPort: 51821}); code == http.StatusOK {
			held[vps] = vm.Version
		}
		if mm, code := w.sync(mac, held[mac]); code == http.StatusOK {
			held[mac] = mm.Version
			versions[mm.Version] = true
		}
	}
	for i := 0; i < 60; i++ {
		flap(i)
	}
	// The first report plus a burst of 20 changes, give or take a refill.
	if n := len(versions) - 1; n < 15 || n > 25 {
		t.Fatalf("60 changes of one node's state made %d map versions, want about 21", n)
	}
	// The held-back state is not lost: once allowed again it is applied.
	now := time.Now()
	w.setNow(func() time.Time { return now.Add(time.Hour) })
	w.syncWith(vps, api.SyncRequest{WGPort: 45000, PQPort: 51821})
	mm, _ := w.sync(mac, 0)
	var got []netip.AddrPort
	for _, p := range mm.Peers {
		if p.Name == "vps" {
			got = p.Endpoints
		}
	}
	if len(got) == 0 || got[len(got)-1].Port() != 45000 {
		t.Fatalf("vps's candidates after the limit refilled: %v", got)
	}

	// A quarantined node's reports change no map version.
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	mm, _ = w.sync(mac, 0)
	for i := 0; i < 5; i++ {
		w.syncWith(vps, api.SyncRequest{WGPort: uint16(46000 + i), PQPort: 51821})
	}
	if again, _ := w.sync(mac, 0); again.Version != mm.Version {
		t.Fatalf("a quarantined node's sync changed the map version (%d -> %d)", mm.Version, again.Version)
	}
}

// A pinhole that runs out is taken from the destination's rules when it
// runs out: the coordinator sends new maps at that instant, not at the
// next unrelated change.
func TestExpirySendsNewMaps(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 5 * time.Second
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	w.sync(vps, 0)
	stop := make(chan struct{})
	defer close(stop)
	go w.c.RunExpiries(stop)
	now := time.Now()
	err := w.c.Store.Update(host, "pinhole.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Pinholes, model.Pinhole{ID: db.NewID(), FromNodeID: vps.result.NodeID, ToNodeID: mac.result.NodeID,
			Ports: []model.PortRange{{Proto: "tcp", From: 5000, To: 5000}}, Reason: "test pinhole", CreatedBy: w.alice.ID,
			CreatedAt: now, ExpiresAt: now.Add(1200 * time.Millisecond)})
	})
	if err != nil {
		t.Fatal(err)
	}
	opens := func(m *api.NetMap) bool {
		for _, r := range m.Inbound {
			for _, p := range r.Ports {
				if p.Proto == "tcp" && p.From <= 5000 && p.To >= 5000 {
					return true
				}
			}
		}
		return false
	}
	m, code := w.sync(mac, 0)
	if code != http.StatusOK || !opens(m) {
		t.Fatalf("the pinhole isn't in mac's rules (%d): %+v", code, m.Inbound)
	}
	// Nothing else changes: the next map comes because the pinhole ended.
	start := time.Now()
	m2, code := w.sync(mac, m.Version)
	if code != http.StatusOK {
		t.Fatalf("no new map when the pinhole expired (%d after %v)", code, time.Since(start))
	}
	if opens(m2) {
		t.Fatalf("the map sent at expiry still opens the port: %+v", m2.Inbound)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("the new map came %v after the sync started, want about 1.2 s", d)
	}
}

// Endpoints nobody can dial are dropped from what a node reports (finding
// #30): one with a zone froze the peer configuration of every kernel node
// that got it. Maps carry the mesh ranges (#28).
func TestSyncDropsUnusableEndpoints(t *testing.T) {
	w := setup(t)
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	ap := netip.MustParseAddrPort
	good := ap("192.168.1.10:51820")
	req := api.SyncRequest{WGPort: 51820, PQPort: 51821, Endpoints: []netip.AddrPort{
		ap("[2001:db8::1%eth0]:51820"), ap("[fe80::1%en0]:51820"), ap("10.97.0.9:51820"), ap("[::1]:51820"), good}}
	if _, code := w.syncWith(vps, req); code != http.StatusOK {
		t.Fatalf("sync: %d", code)
	}
	m, _ := w.sync(mac, 0)
	if !slices.Equal(m.MeshRanges, []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}) {
		t.Fatalf("mesh ranges in the map: %v", m.MeshRanges)
	}
	var got []netip.AddrPort
	for _, p := range m.Peers {
		if p.Name == "vps" {
			got = p.Endpoints
		}
	}
	if !slices.Contains(got, good) {
		t.Fatalf("vps's candidates lost the usable one: %v", got)
	}
	for _, e := range got {
		// (127.0.0.1 is where the coordinator sees this test's requests come from.)
		if e.Addr().Zone() != "" || e.Addr() == netip.IPv6Loopback() || e.Addr().IsLinkLocalUnicast() || netip.MustParsePrefix("10.96.0.0/12").Contains(e.Addr()) {
			t.Fatalf("unusable candidate %v reached a peer's map", e)
		}
	}
}
