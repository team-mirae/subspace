// SPDX-License-Identifier: BSD-2-Clause

package control

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

type pki struct {
	meshRoot   *x509.Certificate
	meshCert   tls.Certificate // hyperspace.mesh.test, from the mesh root
	nodeCert   tls.Certificate // n1.core.mesh.test, from the mesh root (wrong name)
	publicCert tls.Certificate // control.example + 127.0.0.1, from a "public" CA
	publicCA   string          // PEM file of the public CA
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	now := time.Now()
	ca := func(cn string, permitted []string) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: cn}, IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			PermittedDNSDomains: permitted}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, k
	}
	leaf := func(parent *x509.Certificate, pk *ecdsa.PrivateKey, names []string, ips []net.IP) tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
			DNSNames: names, IPAddresses: ips, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, parent, &k.PublicKey, pk)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}
	p := &pki{}
	var mk *ecdsa.PrivateKey
	p.meshRoot, mk = ca("subspace root CA (mesh.test)", []string{"mesh.test"})
	p.meshCert = leaf(p.meshRoot, mk, []string{api.CoordinatorServerName("mesh.test")}, nil)
	p.nodeCert = leaf(p.meshRoot, mk, []string{"n1.core.mesh.test"}, nil)
	pub, pubKey := ca("public web CA", nil)
	p.publicCert = leaf(pub, pubKey, []string{"control.example", api.CoordinatorServerName("mesh.test")}, []net.IP{net.IPv4(127, 0, 0, 1)})
	p.publicCA = filepath.Join(t.TempDir(), "public-ca.pem")
	os.WriteFile(p.publicCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pub.Raw}), 0o600)
	return p
}

// coordinator serves the release endpoint presenting cert.
func coordinator(t *testing.T, cert tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(api.ReleaseResponse{})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// Finding #11: an enrolled node authenticates the coordinator only by the
// pinned mesh root under the mesh name. A certificate that is valid in the
// public web PKI for control_host (here: a CA the first-contact client was
// told to trust) is refused, even if it also names the mesh name; so is a
// mesh-root certificate for some other name.
func TestPinnedClientTrustsOnlyMeshRoot(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()

	// The public certificate is good enough for first contact...
	pub := coordinator(t, p.publicCert)
	first, err := New(pub.URL, p.publicCA, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Release(ctx); err != nil {
		t.Fatalf("first contact over the public PKI: %v", err)
	}
	// ...but not for an enrolled node.
	pinned, err := NewPinned(pub.URL, p.meshRoot.Raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pinned.Release(ctx); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("pinned client accepted a public-PKI certificate: %v", err)
	}

	// A mesh-root certificate for another name (a node's) is refused.
	node := coordinator(t, p.nodeCert)
	pinned, _ = NewPinned(node.URL, p.meshRoot.Raw, nil)
	if _, err := pinned.Release(ctx); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("pinned client accepted a mesh certificate for the wrong name: %v", err)
	}

	// The coordinator's mesh certificate is accepted.
	mesh := coordinator(t, p.meshCert)
	pinned, _ = NewPinned(mesh.URL, p.meshRoot.Raw, nil)
	if _, err := pinned.Release(ctx); err != nil {
		t.Fatalf("pinned client refused the mesh certificate: %v", err)
	}

	// No pinned root: refuse to build a client rather than fall back.
	if _, err := NewPinned(mesh.URL, nil, nil); err == nil {
		t.Fatal("NewPinned without a root succeeded")
	}
}

// The gate configuration poll: without a version the body is what clients
// before v0.5.8 sent, and "unchanged" comes back as ErrNoChange.
func TestGateConfigPoll(t *testing.T) {
	p := newPKI(t)
	var bodies []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, r.URL.Path+" "+string(b))
		var req api.GateConfigRequest
		json.Unmarshal(b, &req)
		if req.KnownVersion == 7 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		json.NewEncoder(w).Encode(api.GateConfig{Version: 7, GateDomain: "zeropoint.test"})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{p.meshCert}}
	srv.StartTLS()
	defer srv.Close()
	c, err := NewPinned(srv.URL, p.meshRoot.Raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cfg, err := c.GateConfig(ctx)
	if err != nil || cfg.Version != 7 {
		t.Fatalf("GateConfig: %v %+v", err, cfg)
	}
	lease := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	if cfg, err = c.GateConfigPoll(ctx, &api.GateConfig{Version: 3, LeaseExpires: lease}); err != nil || cfg.Version != 7 {
		t.Fatalf("poll holding another version: %v", err)
	}
	// The lease held goes with the version: the coordinator can't know
	// which of its answers arrived.
	if _, err = c.GateConfigPoll(ctx, &api.GateConfig{Version: 7, LeaseExpires: lease, GateDomain: "zeropoint.test"}); !errors.Is(err, ErrNoChange) {
		t.Fatalf("poll holding the current version: %v, want ErrNoChange", err)
	}
	want := []string{api.PathGateConfig + " {}", api.PathGateConfig + ` {"known_version":3,"lease_expires":"2026-11-26T12:00:00Z"}`,
		api.PathGateConfig + ` {"known_version":7,"lease_expires":"2026-11-26T12:00:00Z"}`}
	if strings.Join(bodies, "|") != strings.Join(want, "|") {
		t.Fatalf("requests %q, want %q", bodies, want)
	}
}
