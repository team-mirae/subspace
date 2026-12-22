// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// The relay verifies a client's certificate itself (TLSConfig): it takes
// what a node presents and nothing else, and a chain of a few certificates
// at most.
func TestClientCertificateVerified(t *testing.T) {
	h := newHarness(t, hopt{})
	padded := func(n int) tls.Certificate {
		c := h.ca.issue(t, "node-a", nil, nil)
		for len(c.Certificate) < n {
			c.Certificate = append(c.Certificate, h.ca.interCert.Raw)
		}
		return c
	}
	short := h.ca.issue(t, "node-a", nil, nil)
	short.Certificate = short.Certificate[:1]
	expired := h.ca.issue(t, "node-a", nil, nil)
	tmpl := *expired.Leaf
	tmpl.SerialNumber, tmpl.NotBefore, tmpl.NotAfter = big.NewInt(7), time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, h.ca.interCert, expired.Leaf.PublicKey, h.ca.interKey)
	if err != nil {
		t.Fatal(err)
	}
	expired.Certificate[0] = der
	expired.Leaf = nil

	verify := h.r.TLSConfig().VerifyConnection
	for name, c := range map[string]struct {
		cert tls.Certificate
		ok   bool
	}{
		"a node's":                 {padded(2), true},
		"as long as allowed":       {padded(api.MaxPeerChain), true},
		"one certificate too many": {padded(api.MaxPeerChain + 1), false},
		"without its intermediate": {short, false},
		"from another root":        {newCA(t).issue(t, "node-a", nil, nil), false},
		"for servers only":         {h.ca.issue(t, "node-a", nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}), false},
		"expired":                  {expired, false},
		"no certificate at all":    {tls.Certificate{}, false},
	} {
		// The first bytes a client reads come after the relay has judged
		// its certificate: an answer to the registration, or an alert.
		n := h.node("node-a")
		_, _, err := h.dial(c.cert, h.tickets(n.id, n.key, t0.Add(48*time.Hour)))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		// A resumed session is judged by the certificates it began with.
		var certs []*x509.Certificate
		for _, der := range c.cert.Certificate {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			certs = append(certs, cert)
		}
		if err := verify(tls.ConnectionState{PeerCertificates: certs, DidResume: true}); (err == nil) != c.ok {
			t.Errorf("%s, resumed: %v", name, err)
		}
	}
}

// A session a client resumes is put through the same verification.
func TestResumedSessionVerified(t *testing.T) {
	ca := newCA(t)
	relayCert, node := ca.issue(t, "relay-node", nil, nil), ca.issue(t, "node-a", nil, nil)
	cfg := New(Options{Cert: &relayCert, Roots: ca.pool, Cap: 1 << 30, NodeShare: 1, Now: time.Now}).TLSConfig()
	var judged []bool // DidResume of each connection verified
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		judged = append(judged, cs.DidResume)
		return verify(cs)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client := &tls.Config{RootCAs: ca.pool, ServerName: "relay-node.test", Certificates: []tls.Certificate{node},
		MinVersion: tls.VersionTLS13, ClientSessionCache: tls.NewLRUClientSessionCache(1)}
	for i := range 2 {
		done := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				_, err = c.Write([]byte("x"))
				c.Close()
			}
			done <- err
		}()
		c, err := tls.Dial("tcp", ln.Addr().String(), client)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(make([]byte, 1)); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	if len(judged) != 2 || judged[0] || !judged[1] {
		t.Fatalf("verified (resumed or not): %v, want [false true]", judged)
	}
}
