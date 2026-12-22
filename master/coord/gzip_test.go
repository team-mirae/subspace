// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// wirePost sends a request with the headers given and returns the answer as
// it is on the wire: nothing decompresses it on the way.
func (w *world) wirePost(n *node, path string, req any, hdr map[string]string) (code int, h http.Header, body []byte) {
	w.t.Helper()
	b, _ := json.Marshal(req)
	r, err := http.NewRequest("POST", w.srv.URL+path, bytes.NewReader(b))
	if err != nil {
		w.t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept-Encoding", "identity") // (Go's transport then leaves the answer alone)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	resp, err := n.client.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(resp.Body)
	if err != nil {
		w.t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, body
}

// verified is the map in sm, which n's coordinator must have signed.
func (w *world) verified(n *node, sm *api.SignedNetMap) *api.NetMap {
	w.t.Helper()
	m, err := sm.Verify(n.result.CoordinatorKey)
	if err != nil {
		w.t.Fatal(err)
	}
	return m
}

// The large answers are compressed for a caller that takes gzip, which every
// client on Go's HTTP package does without knowing; and for no other. A map
// that goes out as what changed in the one before it is not compressed.
func TestLargeAnswersGzipped(t *testing.T) {
	w := setup(t)
	mw, gate := w.enrollGate("mw1")
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	aws := w.enrollRelay("aws")
	w.sync(vps, 0)
	for _, l := range []string{"calendar", "notes", "photos", "wiki"} {
		w.addRoute(l, gate, vps, nil)
	}
	// A denylist long enough to make a relay's configuration a large answer.
	row := w.nodeRow(vps.result.NodeID)
	if err := w.c.Store.Update(host, "test.fill", func(tx *store.Tx) error {
		for i := range 40 {
			ip, err := coord.AllocIP4(tx, w.cloud)
			if err != nil {
				return err
			}
			n := model.Node{ID: db.NewID(), OwnerUserID: row.OwnerUserID, TrancheID: row.TrancheID, Name: fmt.Sprintf("gone%02d", i),
				MeshIP4: ip, WGPublicKey: make([]byte, 32), MLKEMStatic: make([]byte, model.KEMPublicKeySize),
				CertSerial: fmt.Sprintf("%032x", i+1), KeyExpiresAt: row.KeyExpiresAt, Status: model.NodeQuarantined, CreatedAt: row.CreatedAt}
			rand.Read(n.WGPublicKey)
			rand.Read(n.MLKEMStatic)
			if err := store.Insert(tx, db.Nodes, n); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		what string
		n    *node
		path string
		req  any
		into any
	}{
		{"a network map", mac, api.PathSync, api.SyncRequest{WGPort: 51820, PQPort: 51821}, &api.SignedNetMap{}},
		{"a gate configuration", mw, api.PathGateConfig, api.GateConfigRequest{}, &api.GateConfig{}},
		{"a relay configuration", aws, api.PathRelaySync, api.RelaySyncRequest{}, &api.RelaySyncResponse{}},
	} {
		code, h, plain := w.wirePost(tc.n, tc.path, tc.req, nil)
		if code != http.StatusOK || h.Get("Content-Encoding") != "" || json.Unmarshal(plain, tc.into) != nil {
			t.Fatalf("%s, to a caller that takes no gzip: %d, %v", tc.what, code, h)
		}
		code, h, small := w.wirePost(tc.n, tc.path, tc.req, map[string]string{"Accept-Encoding": "gzip"})
		if code != http.StatusOK || h.Get("Content-Encoding") != "gzip" || h.Get("Content-Type") != "application/json" {
			t.Fatalf("%s, to one that does: %d, %v", tc.what, code, h)
		}
		zr, err := gzip.NewReader(bytes.NewReader(small))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(zr)
		if err != nil || json.Unmarshal(body, tc.into) != nil {
			t.Fatalf("%s doesn't decode: %v", tc.what, err)
		}
		if len(small)-255 > len(plain)*8/10 { // (up to 255 bytes are padding)
			t.Errorf("%s: %d bytes with gzip, %d without", tc.what, len(small), len(plain))
		}
		if sm, ok := tc.into.(*api.SignedNetMap); ok {
			w.verified(tc.n, sm)
		}
	}

	req := api.SyncRequest{WGPort: 51820, PQPort: 51821, Caps: []string{api.SyncCapMapDelta}}
	for _, want := range []string{"gzip", ""} { // the first map whole, the next as changes
		code, h, body := w.wirePost(mac, api.PathSync, req, map[string]string{"Accept-Encoding": "gzip"})
		if code != http.StatusOK || h.Get("Content-Encoding") != want || (h.Get("Content-Type") == api.ContentTypeMapDelta) != (want == "") {
			t.Fatalf("a map for a client that takes changes: %d, %v; want encoding %q", code, h, want)
		}
		if want == "gzip" {
			var sm api.SignedNetMap
			zr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil || json.NewDecoder(zr).Decode(&sm) != nil {
				t.Fatalf("the first map doesn't decode: %v", err)
			}
			req.MapHash = api.MapHash(sm.Payload)
		}
	}
}

// Nothing else the node API answers in JSON is compressed, however large and
// whoever asks. Two of these answers carry a secret: the start of an
// enrollment its device code, an SSH certificate the token of the window a
// touch opened.
func TestSecretsNotCompressed(t *testing.T) {
	w := setup(t)
	clock := w.fakeClock()
	name := "vps-" + strings.Repeat("x", 50) // (an SSH certificate's answer names it several times)
	mac, vps := w.enroll("mac", "core"), w.enroll(name, "cloud")
	w.sync(vps, 0)
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + w.alice.ID, To: "tranche:" + w.cloud.ID, Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}, SSHAs: []string{"alice"}},
		}}})
	})
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	anyone := &node{client: w.srv.Client()}
	// large: the answer is one that would be compressed if it could be.
	plain := func(what string, n *node, path string, req any, large bool) []byte {
		t.Helper()
		code, h, body := w.wirePost(n, path, req, map[string]string{"Accept-Encoding": "gzip"})
		if e := h.Get("Content-Encoding"); e != "" {
			t.Fatalf("%s was compressed (%s)", what, e)
		}
		if code != http.StatusOK || large && len(body) < 1<<10 {
			t.Fatalf("%s: %d, %d bytes: %.200s", what, code, len(body), body)
		}
		return body
	}
	start, _ := signedStart("pi")
	var started api.EnrollStartResponse
	if err := json.Unmarshal(plain("an enrollment's start", anyone, api.PathEnrollStart, start, false), &started); err != nil || started.DeviceCode == "" {
		t.Fatalf("no device code (%v)", err)
	}
	sess, u := w.session()
	if _, err := w.approve(sess, u, started.UserCode); err != nil {
		t.Fatal(err)
	}
	plain("an enrollment's result", anyone, api.PathEnrollPoll, api.EnrollPoll{DeviceCode: started.DeviceCode}, true)
	plain("an SSH certificate", mac, api.PathSSHCert, api.SSHCertRequest{Target: name, Principal: "alice", PublicKey: line}, true)
	plain("an SSH host certificate", vps, api.PathSSHHostCert, api.SSHHostRequest{PublicKey: line}, false)
	plain("a service certificate", mac, api.PathServiceCert, api.ServiceCertRequest{Name: "grafana", PublicKey: der}, true)
	clock.step(4 * day)
	plain("a renewal", mac, api.PathRenew, api.RenewRequest{}, true)
}
