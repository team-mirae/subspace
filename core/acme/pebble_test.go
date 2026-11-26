// SPDX-License-Identifier: BSD-2-Clause

package acme

// Integration tests against Pebble, Let's Encrypt's test CA. They run only
// with ACME_PEBBLE=1; core/acme/testdata/pebble.sh starts Pebble and
// pebble-challtestsrv in Docker, sets the variables below and runs them.
//
//	ACME_PEBBLE=1          enable
//	ACME_PEBBLE_CA         PEM file of the CA that signed Pebble's HTTPS cert (required)
//	ACME_PEBBLE_DIR        directory URL (default https://localhost:14000/dir)
//	ACME_PEBBLE_MGMT       management URL (default https://localhost:15000)
//	ACME_PEBBLE_LISTEN     host the solvers bind (default 127.0.0.1)
//
// Pebble validates by connecting to the test names on ports 5402 (HTTP-01)
// and 5401 (TLS-ALPN-01), per testdata/pebble-config.json; challtestsrv
// resolves every name to the Docker host, where the solvers listen.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	pebbleHTTPPort = "5402"
	pebbleTLSPort  = "5401"
)

type pebbleEnv struct {
	dir, mgmt, listen string
	http              *http.Client
}

func pebble(t *testing.T) *pebbleEnv {
	t.Helper()
	if os.Getenv("ACME_PEBBLE") != "1" {
		t.Skip("set ACME_PEBBLE=1 (see testdata/pebble.sh)")
	}
	caPEM, err := os.ReadFile(os.Getenv("ACME_PEBBLE_CA"))
	if err != nil {
		t.Fatalf("ACME_PEBBLE_CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("ACME_PEBBLE_CA has no certificates")
	}
	env := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	return &pebbleEnv{
		dir:    env("ACME_PEBBLE_DIR", "https://localhost:14000/dir"),
		mgmt:   env("ACME_PEBBLE_MGMT", "https://localhost:15000"),
		listen: env("ACME_PEBBLE_LISTEN", "127.0.0.1"),
		http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		}},
	}
}

// roots returns Pebble's current issuing root, which changes every run.
func (p *pebbleEnv) roots(t *testing.T) *x509.CertPool {
	t.Helper()
	res, err := p.http.Get(p.mgmt + "/roots/0")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		t.Fatalf("no root from %s/roots/0: %s", p.mgmt, b)
	}
	return pool
}

// verify checks that c chains to Pebble's root and covers names.
func (p *pebbleEnv) verify(t *testing.T, c *tls.Certificate, names []string) {
	t.Helper()
	inter := x509.NewCertPool()
	for _, der := range c.Certificate[1:] {
		ic, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		inter.AddCert(ic)
	}
	for _, n := range names {
		if _, err := c.Leaf.Verify(x509.VerifyOptions{DNSName: n, Roots: p.roots(t), Intermediates: inter}); err != nil {
			t.Fatalf("leaf for %s: %v", n, err)
		}
	}
	t.Logf("issued: serial %x, SANs %v, chain of %d, valid until %s",
		c.Leaf.SerialNumber, c.Leaf.DNSNames, len(c.Certificate), c.Leaf.NotAfter.UTC().Format(time.RFC3339))
}

func (p *pebbleEnv) client(t *testing.T) *Client {
	return &Client{DirectoryURL: p.dir, Key: mustKey(t), HTTPClient: p.http, UserAgent: "subspace-test"}
}

// serveTLS starts a port-5401 listener using getCert, the way hyperspace and
// zeropoint wire their public listener.
func (p *pebbleEnv) serveTLS(t *testing.T, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) {
	t.Helper()
	ln, err := tls.Listen("tcp", net.JoinHostPort(p.listen, pebbleTLSPort), &tls.Config{
		NextProtos:     []string{"h2", "http/1.1", ALPNProto},
		GetCertificate: getCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
}

func names(prefix string) []string {
	return []string{prefix + ".subspace.test", "www." + prefix + ".subspace.test"}
}

func TestPebbleAccount(t *testing.T) {
	p := pebble(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := p.client(t)
	var prob *Problem
	if _, err := c.LookupAccount(ctx); !errors.As(err, &prob) || prob.Type != ErrTypeAccountDoesNotExist {
		t.Fatalf("lookup of a new key: %v", err)
	}
	a, err := c.Register(ctx, "mailto:ops@subspace.test")
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != "valid" || a.URL == "" {
		t.Fatalf("account %+v", a)
	}
	b, err := c.LookupAccount(ctx)
	if err != nil || b.URL != a.URL {
		t.Fatalf("lookup: %+v, %v", b, err)
	}
	again, err := c.Register(ctx)
	if err != nil || again.URL != a.URL {
		t.Fatalf("re-register: %+v, %v", again, err)
	}
	t.Logf("account %s", a.URL)
}

func TestPebbleTLSALPN01(t *testing.T) {
	p := pebble(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var solver TLSALPN01Solver
	p.serveTLS(t, func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if IsALPNChallenge(h) {
			return solver.GetCertificate(h)
		}
		return nil, errors.New("no cert")
	})
	c := p.client(t)
	if _, err := c.Register(ctx); err != nil {
		t.Fatal(err)
	}
	n := names("alpn")
	ic, err := c.ObtainCertificate(ctx, n, &solver)
	if err != nil {
		t.Fatal(err)
	}
	tc, err := ic.TLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	p.verify(t, tc, n)
}

func TestPebbleHTTP01(t *testing.T) {
	p := pebble(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var solver HTTP01Solver
	ln, err := net.Listen("tcp", net.JoinHostPort(p.listen, pebbleHTTPPort))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(HTTP01Path, &solver)
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	defer srv.Close()

	c := p.client(t)
	if _, err := c.Register(ctx); err != nil {
		t.Fatal(err)
	}
	n := names("http")
	ic, err := c.ObtainCertificate(ctx, n, &solver)
	if err != nil {
		t.Fatal(err)
	}
	tc, err := ic.TLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	p.verify(t, tc, n)
}

// TestPebbleManager issues through the Manager over TLS-ALPN-01, serves the
// result on the same listener, reloads it from storage without a new order,
// and renews it when it falls inside RenewBefore.
func TestPebbleManager(t *testing.T) {
	p := pebble(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	store := DirStorage(filepath.Join(t.TempDir(), "acme"))
	n := names("managed")
	newManager := func() *Manager {
		return &Manager{DirectoryURL: p.dir, Names: n, Storage: store, HTTPClient: p.http, Logf: t.Logf}
	}
	var cur *Manager
	p.serveTLS(t, func(h *tls.ClientHelloInfo) (*tls.Certificate, error) { return cur.GetCertificate(h) })

	cur = newManager()
	renewAt, err := cur.Obtain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := cur.Certificate()
	p.verify(t, first, n)
	// Renewal starts 30 days before the end, or a third of the lifetime if
	// that is less (finding #88; Pebble's 90 days less a second is).
	before := min(30*24*time.Hour, first.Leaf.NotAfter.Sub(first.Leaf.NotBefore)/3)
	if want := first.Leaf.NotAfter.Add(-before); !renewAt.Equal(want) {
		t.Fatalf("renewAt %s, want %s", renewAt, want)
	}
	for _, k := range []string{accountKeyName, cur.certName()} {
		fi, err := os.Stat(filepath.Join(string(store), k))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", k, fi, err)
		}
	}

	// A normal TLS client on the same listener now gets the managed cert.
	conn, err := tls.Dial("tcp", net.JoinHostPort(p.listen, pebbleTLSPort), &tls.Config{
		ServerName: n[1], RootCAs: p.roots(t), NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("handshake with the managed cert: %v", err)
	}
	conn.Close()

	// A fresh Manager on the same storage loads the cert instead of ordering.
	cur = newManager()
	if _, err := cur.Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cur.Certificate().Leaf.SerialNumber; got.Cmp(first.Leaf.SerialNumber) != 0 {
		t.Fatalf("reload ordered a new cert (serial %x, want %x)", got, first.Leaf.SerialNumber)
	}

	// Inside the renewal window: a new cert, same account key. (The
	// window is never more than a third of the lifetime, so it is the
	// clock that moves here, to a day before the certificate's end.)
	cur = newManager()
	cur.now = func() time.Time { return first.Leaf.NotAfter.Add(-24 * time.Hour) }
	if _, err := cur.Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	renewed := cur.Certificate()
	if renewed.Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) == 0 {
		t.Fatal("not renewed")
	}
	p.verify(t, renewed, n)

	// A name the stored cert lacks forces a new order too.
	cur = newManager()
	cur.Names = append(append([]string{}, n...), "extra.managed.subspace.test")
	if _, err := cur.Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cur.Certificate().Leaf.DNSNames; len(got) != 3 || !strings.Contains(strings.Join(got, ","), "extra.") {
		t.Fatalf("SANs %v", got)
	}
}
