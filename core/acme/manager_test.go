// SPDX-License-Identifier: BSD-2-Clause

package acme

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Findings round 3, #88: a certificate is renewed 30 days before it
// expires, but never earlier than at two thirds of its life. A certificate
// that lives 30 days or less used to be due the moment it was issued.
func TestRenewAtAThirdOfTheLifetime(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Now()
	leaf := func(life time.Duration) *x509.Certificate {
		return &x509.Certificate{DNSNames: []string{"a.example.org"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(-time.Minute).Add(life)}
	}
	m := &Manager{Names: []string{"a.example.org"}}
	for _, c := range []struct {
		life, set, before time.Duration
	}{
		{90 * day, 0, 30 * day},        // today's certificates: as before
		{100 * day, 0, 30 * day},       // longer ones too
		{45 * day, 0, 15 * day},        // from here on a third of the life
		{30 * day, 0, 10 * day},        // was: due at once
		{6 * day, 0, 2 * day},          // short-lived profile
		{90 * day, 10 * day, 10 * day}, // an explicit setting below the bound holds
		{6 * day, 10 * day, 2 * day},   // one above it doesn't
	} {
		m.RenewBefore = c.set
		l := leaf(c.life)
		if got := l.NotAfter.Sub(m.renewAt(l)); got != c.before {
			t.Errorf("a %s certificate with RenewBefore %s renews %s before expiry, want %s", c.life, c.set, got, c.before)
		}
		if !m.good(l) {
			t.Errorf("a %s certificate issued a minute ago is already due", c.life)
		}
	}
	m.RenewBefore = 0
	old := &x509.Certificate{DNSNames: []string{"a.example.org"}, NotBefore: now.Add(-5 * day), NotAfter: now.Add(day)}
	if m.good(old) {
		t.Error("a 6-day certificate with a day left is not due")
	}
}

// Finding #115: the TLS server name is the client's to choose, and the
// solver's error is logged by the server. It names no name that isn't a DNS
// name, and quotes the ones it names.
func TestTLSALPN01ServerNameInErrors(t *testing.T) {
	var s TLSALPN01Solver
	s.Present(context.Background(), "route.example.org", "tok", "tok.th")
	for _, name := range []string{
		"x\n2026/11/26 09:00:00 INFO midway: route admin removed by operator\x1b[2K",
		"a b.example.org", "tab\t.example.org", "ünï.example.org", "nul\x00.example.org", "-a.example.org", "a-.example.org",
		"a..example.org", ".example.org", "example.org.", "", strings.Repeat("a", 64) + ".example.org", strings.Repeat("a.", 127) + "a",
		"route.example.org\r\n", "route.example.org/../x", `route.example.org"`,
	} {
		c, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: name, SupportedProtos: []string{ALPNProto}})
		if err == nil || c != nil {
			t.Fatalf("server name %q got a certificate", name)
		}
		if msg := err.Error(); strings.ContainsFunc(msg, func(r rune) bool { return r < 0x20 || r == 0x7f }) || name != "" && strings.Contains(msg, name) {
			t.Errorf("server name %q appears in the error: %q", name, msg)
		}
	}
	_, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "Other.example.org", SupportedProtos: []string{ALPNProto}})
	if err == nil || !strings.Contains(err.Error(), `"Other.example.org"`) {
		t.Fatalf("an unknown host name should be named, quoted: %v", err)
	}
	if c, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "ROUTE.example.org", SupportedProtos: []string{ALPNProto}}); err != nil || c == nil {
		t.Fatalf("a pending name in capitals: %v", err)
	}
	for name, want := range map[string]bool{"a.example.org": true, "localhost": true, "1.2.0.192.in-addr.arpa": true, "xn--9t4b11yi5a.kr": true,
		"A-b.C9": true, "_acme-challenge.example.org": false, "*.example.org": false, "[::1]": false} {
		if hostname(name) != want {
			t.Errorf("hostname(%q) = %v", name, !want)
		}
	}
}

// Finding #126: Managers that share an account create and register it once,
// however many of them start together.
func TestSharedAccountRegistersOnce(t *testing.T) {
	var mu sync.Mutex
	registered := map[string]int{} // by account key
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"newNonce": srv.URL + "/nonce", "newAccount": srv.URL + "/acct", "newOrder": srv.URL + "/order"})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Replay-Nonce", "n") })
	mux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var jws struct{ Protected string }
		json.Unmarshal(b, &jws)
		var hdr struct {
			JWK struct{ X string } `json:"jwk"`
		}
		json.Unmarshal(unb64(t, jws.Protected), &hdr)
		time.Sleep(20 * time.Millisecond) // long enough for the others to arrive
		mu.Lock()
		registered[hdr.JWK.X]++
		mu.Unlock()
		w.Header().Set("Replay-Nonce", "n")
		w.Header().Set("Location", srv.URL+"/acct/1")
		w.WriteHeader(201)
		w.Write([]byte(`{"status":"valid"}`))
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	start := func(shared *SharedAccount) (clients map[*Client]bool, keys int) {
		dir := DirStorage(filepath.Join(t.TempDir(), "acme"))
		mu.Lock()
		clear(registered)
		mu.Unlock()
		clients = map[*Client]bool{}
		var wg sync.WaitGroup
		var cmu sync.Mutex
		for i := range 12 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				m := &Manager{DirectoryURL: srv.URL + "/dir", Names: []string{"r" + string(rune('a'+i)) + ".example.org"}, Storage: dir, Account: shared}
				cl, err := m.account(context.Background())
				if err != nil {
					t.Error(err)
					return
				}
				cmu.Lock()
				clients[cl] = true
				cmu.Unlock()
			}()
		}
		wg.Wait()
		mu.Lock()
		defer mu.Unlock()
		return clients, len(registered)
	}
	clients, keys := start(&SharedAccount{})
	mu.Lock()
	calls := 0
	for _, n := range registered {
		calls += n
	}
	mu.Unlock()
	if len(clients) != 1 || keys != 1 || calls != 1 {
		t.Fatalf("12 Managers sharing an account: %d clients, %d account keys, %d registrations; want 1 of each", len(clients), keys, calls)
	}
	// What the lock is for: without it, Managers that start together each
	// make their own key.
	if _, keys := start(nil); keys < 2 {
		t.Logf("12 Managers without a shared account happened to agree on %d key", keys)
	}
	// A failed registration isn't remembered: the next Manager tries again.
	shared := &SharedAccount{}
	dir := DirStorage(filepath.Join(t.TempDir(), "acme"))
	bad := &Manager{DirectoryURL: srv.URL + "/nowhere", Names: []string{"a.example.org"}, Storage: dir, Account: shared}
	if _, err := bad.account(context.Background()); err == nil {
		t.Fatal("registration against a missing directory succeeded")
	}
	var said []string
	good := &Manager{DirectoryURL: srv.URL + "/dir", Names: []string{"a.example.org"}, Storage: dir, Account: shared,
		Logf: func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }}
	for range 2 {
		if _, err := good.account(context.Background()); err != nil {
			t.Fatalf("after a failed attempt: %v", err)
		}
	}
	// The log says once which account it is: a CAA record names it.
	if want := []string{"acme: account " + srv.URL + "/acct/1"}; !slices.Equal(said, want) {
		t.Fatalf("logged %q, want %q", said, want)
	}
	if ents, _ := os.ReadDir(string(dir)); len(ents) != 1 {
		t.Fatalf("storage holds %d files, want the one account key", len(ents))
	}
}
