// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/routes"
)

// The coordinator serves the mesh certificate for master.<mesh_domain>
// (selected by SNI, next to the public certificate), a client using only the
// pinned root reaches it, and RequireMeshSNI turns the public name off for
// the enrolled API but not for enrollment (finding #11).
func TestMeshTLS(t *testing.T) {
	w := setup(t)
	c := w.c
	if err := c.EnsureMeshTLS(); err != nil {
		t.Fatal(err)
	}
	name := c.MeshServerName()
	if name != "master.subspace.example.com" {
		t.Fatalf("mesh name %q", name)
	}
	mux := routes.New()
	c.Register(mux)
	for _, meshOnly := range []bool{false, true} {
		var h http.Handler = mux
		if meshOnly {
			h = c.RequireMeshSNI(mux)
		}
		srv := httptest.NewUnstartedServer(h)
		srv.TLS = &tls.Config{}
		c.TLSClientAuth(srv.TLS)
		srv.TLS.GetCertificate = c.WithMeshCertificate(nil)
		srv.StartTLS() // the default certificate stands in for the public one
		defer srv.Close()

		root, _ := c.CA.Root()
		cfg, err := api.PinnedCoordinatorTLS(root.Raw)
		if err != nil {
			t.Fatal(err)
		}
		pinned := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
		public := srv.Client() // trusts the stand-in public certificate, SNI = IP
		post := func(cl *http.Client, path string) int {
			resp, err := cl.Post(srv.URL+path, "application/json", bytes.NewReader([]byte("{}")))
			if err != nil {
				t.Fatalf("meshOnly=%v %s: %v", meshOnly, path, err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}
		// Over the mesh name the node API answers (401: no node certificate
		// in this test, but past the TLS and SNI checks).
		if code := post(pinned, api.PathRenew); code == http.StatusMisdirectedRequest {
			t.Errorf("meshOnly=%v: mesh SNI refused", meshOnly)
		}
		// The public name: accepted unless meshOnly.
		code := post(public, api.PathRenew)
		if meshOnly != (code == http.StatusMisdirectedRequest) {
			t.Errorf("meshOnly=%v: public SNI on node API answered %d", meshOnly, code)
		}
		if code := post(public, api.PathRelaySync); meshOnly != (code == http.StatusMisdirectedRequest) {
			t.Errorf("meshOnly=%v: public SNI on relay API answered %d", meshOnly, code)
		}
		// Enrollment stays on the public name.
		if code := post(public, api.PathEnrollStart); code == http.StatusMisdirectedRequest {
			t.Errorf("meshOnly=%v: enrollment refused on the public name", meshOnly)
		}
	}

	// The mesh certificate is a leaf from the root, for the mesh name only.
	cert, err := c.MeshCertificate(&tls.ClientHelloInfo{ServerName: name})
	if err != nil || cert == nil {
		t.Fatalf("mesh certificate: %v", err)
	}
	if l := cert.Leaf; len(l.DNSNames) != 1 || l.DNSNames[0] != name || l.NotAfter.Sub(l.NotBefore) > ca.CoordinatorTLSLifetime+ca.CoordinatorTLSLifetime/100 {
		t.Fatalf("leaf %v %v-%v", l.DNSNames, l.NotBefore, l.NotAfter)
	}
	if other, _ := c.MeshCertificate(&tls.ClientHelloInfo{ServerName: "master.example.com"}); other != nil {
		t.Fatal("mesh certificate served for the public name")
	}
	// Not reissued while fresh.
	c.EnsureMeshTLS()
	if again, _ := c.MeshCertificate(&tls.ClientHelloInfo{ServerName: strings.ToUpper(name)}); again != cert {
		t.Fatal("mesh certificate reissued while fresh")
	}
}

// The fingerprint shown at enrollment start and on the approval page is the
// one of the root and key the node pins.
func TestEnrollFingerprint(t *testing.T) {
	w := setup(t)
	root, _ := w.c.CA.Root()
	fp := w.c.Fingerprint()
	res := &api.EnrollResult{RootCA: root.Raw, CoordinatorKey: w.c.CA.IdentityPublic()}
	if err := api.CheckEnrollFingerprint(fp, res); err != nil {
		t.Fatal(err)
	}
	if len(fp) != 39 {
		t.Fatalf("fingerprint %q", fp)
	}
	res.CoordinatorKey = append([]byte{}, res.CoordinatorKey...)
	res.CoordinatorKey[0] ^= 1
	if api.CheckEnrollFingerprint(fp, res) == nil {
		t.Fatal("changed coordinator key passed the fingerprint check")
	}
	// No fingerprint is a refusal (finding #29): leaving it out must not
	// switch the check off.
	res.CoordinatorKey = w.c.CA.IdentityPublic()
	if !errors.Is(api.CheckEnrollFingerprint("", res), api.ErrNoFingerprint) || !errors.Is(api.CheckShownFingerprint("", ""), api.ErrNoFingerprint) ||
		!errors.Is(api.CheckShownFingerprint("", fp), api.ErrNoFingerprint) {
		t.Fatal("a missing fingerprint passed")
	}
	// Pinned out of band: the same one in any spelling passes, another doesn't.
	for _, same := range []string{fp, strings.ToLower(fp), strings.ReplaceAll(fp, "-", " "), strings.ReplaceAll(fp, "-", "")} {
		if err := api.CheckShownFingerprint(fp, same); err != nil {
			t.Fatalf("expected fingerprint %q: %v", same, err)
		}
	}
	other := "0000" + fp[4:]
	if fp[:4] == "0000" {
		other = "1111" + fp[4:]
	}
	if api.CheckShownFingerprint(fp, other) == nil {
		t.Fatal("a different expected fingerprint passed")
	}
}
