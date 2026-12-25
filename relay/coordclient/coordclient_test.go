// SPDX-License-Identifier: BSD-2-Clause

package coordclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// A fake coordinator: enrollment (pending once, then approved) and relay
// sync behind client certificates.
func TestAgainstFakeCoordinator(t *testing.T) {
	var polls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.PathEnrollStart, func(w http.ResponseWriter, r *http.Request) {
		var req api.EnrollStart
		json.NewDecoder(r.Body).Decode(&req)
		pub, err := x509.ParsePKIXPublicKey(req.IdentityKey)
		h := sha256.Sum256(req.SigningBytes())
		if err != nil || !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), h[:], req.Sig) || req.Tranche != "relay" ||
			len(req.WGPublicKey) != 32 || len(req.MLKEMStatic) != 1184 {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(api.Error{Error: "bad request"})
			return
		}
		json.NewEncoder(w).Encode(api.EnrollStartResponse{DeviceCode: "dc", UserCode: "ABCD-EFGH",
			VerificationURL: "https://c/device", ExpiresAt: time.Now().Add(time.Minute), Interval: 1})
	})
	mux.HandleFunc("POST "+api.PathEnrollPoll, func(w http.ResponseWriter, r *http.Request) {
		if polls.Add(1) == 1 {
			w.WriteHeader(http.StatusAccepted)
			json.NewEncoder(w).Encode(api.Error{Error: "pending"})
			return
		}
		json.NewEncoder(w).Encode(api.EnrollResult{NodeID: "n1", FQDN: "aws.relay.mesh"})
	})
	mux.HandleFunc("POST "+api.PathRelaySync, func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(api.Error{Error: "node certificate required"})
			return
		}
		var req api.RelaySyncRequest
		json.NewDecoder(r.Body).Decode(&req)
		json.NewEncoder(w).Encode(api.RelaySyncResponse{TicketKey: make([]byte, 32), Enabled: req.Day == "2026-11-20"})
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c, err := New(srv.URL, caFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := api.EnrollStart{Name: "aws", Tranche: "relay", WGPublicKey: make([]byte, 32), MLKEMStatic: make([]byte, 1184)}
	if err := SignEnroll(&req, key); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	resp, err := c.StartEnroll(ctx, req)
	if err != nil || resp.UserCode != "ABCD-EFGH" {
		t.Fatalf("start: %+v %v", resp, err)
	}
	res, err := c.PollEnroll(ctx, resp.DeviceCode, 10*time.Millisecond)
	if err != nil || res.NodeID != "n1" || polls.Load() != 2 {
		t.Fatalf("poll: %+v %v (polls %d)", res, err, polls.Load())
	}

	// Without a client certificate the sync is refused; with one it works.
	if _, err := c.RelaySync(ctx, api.RelaySyncRequest{}); err == nil {
		t.Fatal("sync without a certificate succeeded")
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	c2, _ := New(srv.URL, caFile, func() *tls.Certificate { return cert })
	sr, err := c2.RelaySync(ctx, api.RelaySyncRequest{Day: "2026-11-20"})
	if err != nil || !sr.Enabled || len(sr.TicketKey) != 32 {
		t.Fatalf("sync: %+v %v", sr, err)
	}
}

// A pace of nothing or less is no reason to stop, or to ask without a pause.
func TestPollEnrollPace(t *testing.T) {
	var polls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if polls.Add(1) < 3 {
			w.WriteHeader(http.StatusAccepted)
		}
		w.Write([]byte("{}"))
	}))
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	c, err := New(srv.URL, caFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, every := range []time.Duration{0, -time.Second} {
		polls.Store(0)
		if _, err := c.PollEnroll(context.Background(), "device", every); err != nil || polls.Load() != 3 {
			t.Fatalf("every %v: %v after %d polls", every, err, polls.Load())
		}
	}
}

// An answer that says nothing about the request (the coordinator is asked too
// often, or restarts) is no end of it. A refusal is.
func TestPollEnrollGoesOn(t *testing.T) {
	var answers []int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(answers[0])
		w.Write([]byte("{}"))
		answers = answers[1:]
	}))
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	c, err := New(srv.URL, caFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	answers = []int{http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusAccepted, http.StatusOK}
	if _, err := c.PollEnroll(context.Background(), "device", 0); err != nil || len(answers) != 0 {
		t.Errorf("%v with %d answers to come", err, len(answers))
	}
	for _, refusal := range []int{http.StatusForbidden, http.StatusGone} {
		answers = []int{refusal, http.StatusOK}
		if _, err := c.PollEnroll(context.Background(), "device", 0); err == nil || len(answers) != 1 {
			t.Errorf("%d: %v with %d answers to come, want 1", refusal, err, len(answers))
		}
	}
}

// An answer is read whole or not at all: a relay configuration one byte
// larger than the relay reads is an error that says so, not one cut off that
// fails to parse for no visible reason.
func TestAnswerLargerThanTheLimit(t *testing.T) {
	var answer []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(answer) }))
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	c, err := New(srv.URL, caFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := api.RelaySyncResponse{TicketKey: make([]byte, 32), Enabled: true, Version: 7}
	for i := range 100_000 {
		cfg.RevokedSerials = append(cfg.RevokedSerials, fmt.Sprintf("%032x", i))
	}
	b, _ := json.Marshal(cfg)
	answer = append(b, strings.Repeat(" ", maxAnswer-len(b))...)
	if resp, err := c.RelaySync(context.Background(), api.RelaySyncRequest{}); err != nil || len(resp.RevokedSerials) != 100_000 {
		t.Fatalf("an answer as large as the limit: %v", err)
	}
	answer = append(answer, ' ')
	resp, err := c.RelaySync(context.Background(), api.RelaySyncRequest{})
	if !errors.Is(err, ErrTooLarge) || resp != nil {
		t.Fatalf("an answer one byte over the limit: %v, want ErrTooLarge and no configuration", err)
	}
	if !strings.Contains(err.Error(), "larger than the 4 MiB") {
		t.Fatalf("the error doesn't say what is wrong: %v", err)
	}
}

// A relay asks the host it was told to ask and no other: a redirect is an
// error, also after a renewal.
func TestRedirectsAreNotFollowed(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var there atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/elsewhere") {
				there.Add(1)
				w.Write([]byte("{}"))
				return
			}
			http.Redirect(w, r, "/elsewhere"+r.URL.Path, code)
		}))
		defer srv.Close()
		caFile := filepath.Join(t.TempDir(), "ca.pem")
		os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
		c, err := New(srv.URL, caFile, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, when := range []string{"at first", "on new connections"} {
			var he *HTTPError
			if _, err := c.RelaySync(context.Background(), api.RelaySyncRequest{}); !errors.As(err, &he) || he.Status != code || there.Load() != 0 {
				t.Errorf("%d, %s: %v; %d requests went where it points", code, when, err, there.Load())
			}
			c.Reconnect()
		}
	}
}

// An address given with a slash at its end is the one without: the
// coordinator's mux redirects a path that starts with two.
func TestServerWithASlashAtItsEnd(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.PathRelaySync, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	for _, end := range []string{"", "/", "//"} {
		c, err := New(srv.URL+end, caFile, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.RelaySync(context.Background(), api.RelaySyncRequest{}); err != nil {
			t.Errorf("%s: %v", srv.URL+end, err)
		}
	}
}

// First contact is over TLS 1.3, like everything after it: the coordinator
// offers nothing older.
func TestFirstContactTLS13(t *testing.T) {
	for version, ok := range map[uint16]bool{tls.VersionTLS12: false, tls.VersionTLS13: true} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(api.EnrollStartResponse{DeviceCode: "dc"})
		}))
		srv.TLS = &tls.Config{MaxVersion: version}
		srv.StartTLS()
		defer srv.Close()
		caFile := filepath.Join(t.TempDir(), "ca.pem")
		os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
		c, err := New(srv.URL, caFile, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.StartEnroll(context.Background(), api.EnrollStart{}); (err == nil) != ok {
			t.Errorf("a coordinator with at most %s: %v", tls.VersionName(version), err)
		}
	}
}

// Finding #11: an enrolled relay (NewPinned) accepts only the coordinator's
// mesh certificate (master.<mesh> from the pinned root), never a
// certificate from another CA, even one naming the mesh name; the ticket key
// and denylist come over this channel.
func TestPinnedRelayTrustsOnlyMeshRoot(t *testing.T) {
	now := time.Now()
	mkCA := func(cn string, permitted []string) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: cn}, IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			PermittedDNSDomains: permitted}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		c, _ := x509.ParseCertificate(der)
		return c, k
	}
	leaf := func(parent *x509.Certificate, pk *ecdsa.PrivateKey, name string) tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
			DNSNames: []string{name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, parent, &k.PublicKey, pk)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}
	meshRoot, mk := mkCA("subspace root CA (mesh.test)", []string{"mesh.test"})
	other, ok := mkCA("public web CA", nil)
	meshName := api.CoordinatorServerName("mesh.test")

	serve := func(cert tls.Certificate) string {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(api.RelaySyncResponse{TicketKey: make([]byte, 32), Enabled: true})
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv.URL
	}
	ctx := context.Background()
	for name, tc := range map[string]struct {
		cert tls.Certificate
		ok   bool
	}{
		"other CA, mesh name":     {leaf(other, ok, meshName), false},
		"mesh root, another name": {leaf(meshRoot, mk, "aws.relay.mesh.test"), false},
		"mesh certificate":        {leaf(meshRoot, mk, meshName), true},
	} {
		c, err := NewPinned(serve(tc.cert), meshRoot.Raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.RelaySync(ctx, api.RelaySyncRequest{})
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tc.ok)
		}
	}
	if _, err := NewPinned("https://x", nil, nil); err == nil {
		t.Error("NewPinned without a pinned root succeeded")
	}
}

// A renewed certificate is presented only on a new connection. The
// coordinator accepts only the certificate it issued last, so a relay that
// kept its (always busy) HTTP/2 connection was refused from its first
// renewal on: Reconnect leaves it.
func TestReconnectPresentsTheNewCertificate(t *testing.T) {
	var accepted atomic.Int64 // the serial the fake coordinator accepts
	accepted.Store(1)
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.PathRelaySync, func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].SerialNumber.Int64() != accepted.Load() {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(api.Error{Error: "node certificate revoked or node deleted"})
			return
		}
		json.NewEncoder(w).Encode(api.RelaySyncResponse{TicketKey: make([]byte, 32)})
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mk := func(serial int64) *tls.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "relay"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	var current atomic.Pointer[tls.Certificate]
	current.Store(mk(1))
	c, err := New(srv.URL, caFile, current.Load)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.RelaySync(ctx, api.RelaySyncRequest{}); err != nil {
		t.Fatalf("sync with the first certificate: %v", err)
	}
	// Renewed: the coordinator moves on to serial 2.
	current.Store(mk(2))
	accepted.Store(2)
	if _, err := c.RelaySync(ctx, api.RelaySyncRequest{}); err == nil {
		t.Fatal("the kept connection was expected to still present the old certificate (the test no longer shows the bug)")
	}
	c.Reconnect()
	if _, err := c.RelaySync(ctx, api.RelaySyncRequest{}); err != nil {
		t.Fatalf("sync after Reconnect: %v", err)
	}
}
