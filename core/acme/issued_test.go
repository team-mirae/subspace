// SPDX-License-Identifier: BSD-2-Clause

package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCA is an ACME server that asks for no proof and issues what the test
// tells it to.
type fakeCA struct {
	*httptest.Server
	mu     sync.Mutex
	names  func(asked []string) []string // the names certificates are for
	from   time.Duration                 // when they begin, from now
	life   time.Duration
	issued int
	chain  []byte
}

func newFakeCA(t *testing.T) *fakeCA {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &fakeCA{life: 90 * 24 * time.Hour, names: func(n []string) []string { return n }}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Replay-Nonce", "n")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, map[string]string{"newNonce": ca.URL + "/nonce", "newAccount": ca.URL + "/acct", "newOrder": ca.URL + "/order"})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Replay-Nonce", "n") })
	mux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", ca.URL+"/acct/1")
		reply(w, 201, map[string]string{"status": "valid"})
	})
	ready := map[string]any{"status": "ready"}
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		ready["finalize"] = ca.URL + "/finalize"
		w.Header().Set("Location", ca.URL+"/order/1")
		reply(w, 201, ready)
	})
	mux.HandleFunc("/order/1", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, ready) })
	mux.HandleFunc("/finalize", func(w http.ResponseWriter, r *http.Request) {
		var jws struct{ Payload string }
		var req struct{ CSR string }
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &jws)
		json.Unmarshal(unb64(t, jws.Payload), &req)
		der, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			t.Error(err)
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Error(err)
			return
		}
		ca.mu.Lock()
		defer ca.mu.Unlock()
		ca.issued++
		begin := time.Now().Add(ca.from)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(ca.issued)), DNSNames: ca.names(csr.DNSNames), NotBefore: begin, NotAfter: begin.Add(ca.life)}
		issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake CA"}}
		cert, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, csr.PublicKey, key)
		if err != nil {
			t.Error(err)
		}
		ca.chain = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
		reply(w, 200, map[string]string{"status": "valid", "certificate": ca.URL + "/cert"})
	})
	mux.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
		ca.mu.Lock()
		defer ca.mu.Unlock()
		w.Header().Set("Replay-Nonce", "n")
		w.Write(ca.chain)
	})
	ca.Server = httptest.NewServer(mux)
	t.Cleanup(ca.Close)
	return ca
}

// A certificate that is not for the names asked for is neither served nor
// stored: the one held, if any, stays.
func TestCertificateForOtherNamesIsRefused(t *testing.T) {
	ca := newFakeCA(t)
	ctx := context.Background()
	now := time.Now()
	m := &Manager{DirectoryURL: ca.URL + "/dir", Names: []string{"a.example.org", "b.example.org"}, Storage: DirStorage(filepath.Join(t.TempDir(), "acme")),
		now: func() time.Time { return now }}
	wrong := map[string]func([]string) []string{
		"another":     func([]string) []string { return []string{"c.example.org"} },
		"one of them": func(n []string) []string { return n[:1] },
		"none":        func([]string) []string { return nil },
	}
	refused := func(when string, held *x509.Certificate) {
		t.Helper()
		for name, f := range wrong {
			ca.names = f
			if _, err := m.Obtain(ctx); err == nil || !strings.Contains(err.Error(), "not for every name") {
				t.Fatalf("%s, a certificate for %s: %v", when, name, err)
			}
			if c := m.Certificate(); (c == nil) != (held == nil) || (c != nil && !c.Leaf.Equal(held)) {
				t.Fatalf("%s, a certificate for %s is served", when, name)
			}
		}
	}
	refused("the first time", nil)
	if _, err := m.Storage.Get(ctx, m.certName()); err == nil {
		t.Fatal("a certificate for other names was stored")
	}
	ca.names = func(n []string) []string { return append(slices.Clone(n), "more.example.org") }
	if _, err := m.Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	held := m.Certificate().Leaf
	stored, _ := m.Storage.Get(ctx, m.certName())
	now = now.Add(80 * 24 * time.Hour) // due
	refused("at the renewal", held)
	if b, _ := m.Storage.Get(ctx, m.certName()); string(b) != string(stored) {
		t.Fatal("the stored certificate was replaced")
	}
	ca.names = func(n []string) []string { return n }
	ca.from = 80 * 24 * time.Hour
	if _, err := m.Obtain(ctx); err != nil || m.Certificate().Leaf.Equal(held) {
		t.Fatalf("the renewal after that: %v", err)
	}
}

// A certificate that is due for renewal when it is issued (this host's clock
// is far ahead, say) is served, and the CA is asked again less and less
// often instead of every minute.
func TestCertificateDueAtOnceIsNotAskedForEveryMinute(t *testing.T) {
	ca := newFakeCA(t)
	ca.from, ca.life = -80*24*time.Hour, 90*24*time.Hour
	var waits []time.Duration
	enough := errors.New("enough")
	m := &Manager{DirectoryURL: ca.URL + "/dir", Names: []string{"a.example.org"}, Storage: DirStorage(filepath.Join(t.TempDir(), "acme"))}
	m.pause = func(_ context.Context, d time.Duration) error {
		if m.Certificate() == nil {
			t.Error("the certificate is not served")
		}
		if waits = append(waits, d); len(waits) == 9 {
			// From here on they are as they should be.
			ca.mu.Lock()
			ca.from = 0
			ca.mu.Unlock()
		}
		if len(waits) == 10 {
			return enough
		}
		return nil
	}
	if err := m.Run(context.Background()); err != enough {
		t.Fatal(err)
	}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60, 60}
	for i, w := range want {
		if waits[i] != w*time.Minute {
			t.Fatalf("waits %v, want %v minutes", waits, want)
		}
	}
	if waits[9] != 12*time.Hour {
		t.Fatalf("with a good certificate: %v", waits[9])
	}
}
