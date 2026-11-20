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
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
