// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostctl"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/routes"
	"github.com/team-mirae/subspace/master/store"
)

// fakeClock is a clock a test moves by hand.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

func (c *fakeClock) step(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// fakeClock puts the coordinator and its store on a clock that starts now
// and moves only when the test says so.
func (w *world) fakeClock() *fakeClock {
	c := &fakeClock{t: time.Now()}
	w.setClock(c.Now)
	return c
}

const day = 24 * time.Hour

func (w *world) renew(n *node) (api.CertResponse, int) {
	w.t.Helper()
	var cr api.CertResponse
	return cr, post(w.t, n.client, w.srv.URL+api.PathRenew, api.RenewRequest{}, &cr)
}

// with returns the node as it is after saving a renewed chain.
func (w *world) with(n *node, cr api.CertResponse) *node {
	return &node{name: n.name, key: n.key, result: n.result, client: w.mtls(cr.CertChain, n.key)}
}

func serialOf(t *testing.T, chain [][]byte) string {
	t.Helper()
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.SerialNumber.Text(16)
}

// A renewal whose answer never reaches the node (finding #93: the
// connection dropped after the commit, the laptop slept, the daemon was
// killed before it saved). The node holds only its old certificate, which
// the coordinator refused from then on, on every call including renewal:
// locked out until someone deleted it and enrolled it again. Now the old
// certificate keeps working until the new one is first used, and asking
// again returns the certificate already issued: never 401, never a third
// certificate.
func TestRenewAnswerLost(t *testing.T) {
	w := setup(t)
	clk := w.fakeClock()
	mac, aws := w.enroll("mac", "core"), w.enrollRelay("aws")
	clk.step(4 * day) // renewal is due
	works := func(w *world, n *node) int {
		if n.name == "aws" {
			_, code := w.relaySync(n, api.RelaySyncRequest{})
			return code
		}
		_, code := w.sync(n, 0)
		return code
	}
	for _, n := range []*node{mac, aws} {
		first, code := w.renew(n)
		if code != http.StatusOK {
			t.Fatalf("%s: renew: %d", n.name, code)
		}
		// The answer is lost. Everything goes on with the old certificate.
		if code := works(w, n); code != http.StatusOK {
			t.Fatalf("%s: a call with the old certificate after the renewal: %d, want 200", n.name, code)
		}
		seq := w.c.Store.Seq()
		for i := range 2 {
			again, code := w.renew(n)
			if code != http.StatusOK || !slices.EqualFunc(again.CertChain, first.CertChain, func(a, b []byte) bool { return string(a) == string(b) }) {
				t.Fatalf("%s: renewal asked again (%d): %d, another chain: %v", n.name, i+1, code, code == http.StatusOK)
			}
		}
		if w.c.Store.Seq() != seq {
			t.Fatalf("%s: asking again made %d commits", n.name, w.c.Store.Seq()-seq)
		}
		// The same from a coordinator that restarted in between.
		w2 := w.restart()
		if again, code := w2.renew(n); code != http.StatusOK || serialOf(t, again.CertChain) != serialOf(t, first.CertChain) {
			t.Fatalf("%s: renewal asked again after a coordinator restart: %d", n.name, code)
		}
		if row := w.nodeRow(n.result.NodeID); row.CertSerial != serialOf(t, first.CertChain) || len(row.NodeCerts) != 2 {
			t.Fatalf("%s: record after the repeated renewal: current %s, %d certificates on record, want the first renewal's and 2", n.name, row.CertSerial, len(row.NodeCerts))
		}

		// The node gets and saves it at last, and uses it.
		renewed := w.with(n, first)
		if code := works(w, renewed); code != http.StatusOK {
			t.Fatalf("%s: first call with the new certificate: %d", n.name, code)
		}
		// Requests already on their way with the old one still pass, for a
		// minute. Then it is good for renewing only: 409, which clients
		// answer by renewing, not 401, which they take as final.
		if code := works(w, n); code != http.StatusOK {
			t.Fatalf("%s: the old certificate right after the new one was first used: %d", n.name, code)
		}
		clk.step(3 * time.Hour) // (and the renewal rate limit has refilled)
		if code := works(w, n); code != http.StatusConflict {
			t.Fatalf("%s: the old certificate once the new one is in use: %d, want 409", n.name, code)
		}
		if code := works(w, renewed); code != http.StatusOK {
			t.Fatalf("%s: the new certificate: %d", n.name, code)
		}
		// The new one isn't due. The old one still renews, for a node that
		// went back to it (a state file from before the renewal), and gets
		// the certificate the node has.
		if _, code := w.renew(renewed); code != http.StatusTooManyRequests {
			t.Fatalf("%s: renewing a certificate that isn't due: %d", n.name, code)
		}
		back, code := w.renew(n)
		if code != http.StatusOK || serialOf(t, back.CertChain) != serialOf(t, first.CertChain) {
			t.Fatalf("%s: renewing with the superseded certificate: %d, the same certificate again: %v", n.name, code, code == http.StatusOK && serialOf(t, back.CertChain) == serialOf(t, first.CertChain))
		}
		if code := works(w, renewed); code != http.StatusOK {
			t.Fatalf("%s: the certificate in use after that: %d", n.name, code)
		}
	}
}

// A renewal with the certificate before the current one that is handled
// after the current one was first used: the daemon's second renewal of two
// that crossed, delayed on the way, or any late repeat. It was issued a
// third certificate, which made the one the node was using neither current
// nor previous: 401 on every call from then on, renewal included, and the
// node had to be enrolled again (finding #93 by another road). It gets the
// certificate the node has.
func TestRenewLateRepeat(t *testing.T) {
	w := setup(t)
	clk := w.fakeClock()
	mac := w.enroll("mac", "core")
	clk.step(4 * day)
	first, code := w.renew(mac)
	if code != http.StatusOK {
		t.Fatalf("renew: %d", code)
	}
	renewed := w.with(mac, first)
	if _, code := w.sync(renewed, 0); code != http.StatusOK {
		t.Fatalf("first call with the new certificate: %d", code)
	}
	// Within the minute the old one still authenticates, and after it.
	for _, wait := range []time.Duration{10 * time.Second, 5 * time.Minute, day} {
		clk.step(wait)
		seq := w.c.Store.Seq()
		late, code := w.renew(mac)
		if code != http.StatusOK || serialOf(t, late.CertChain) != serialOf(t, first.CertChain) {
			t.Fatalf("%v after the new certificate was first used, a renewal with the old one: %d, the certificate in use again: %v", wait, code,
				code == http.StatusOK && serialOf(t, late.CertChain) == serialOf(t, first.CertChain))
		}
		if w.c.Store.Seq() != seq {
			t.Fatalf("the late renewal made %d commits", w.c.Store.Seq()-seq)
		}
		if _, code := w.sync(renewed, 0); code != http.StatusOK {
			t.Fatalf("the certificate in use, after a late renewal with the one before it: %d", code)
		}
	}
	if row := w.nodeRow(mac.result.NodeID); row.CertSerial != serialOf(t, first.CertChain) || len(row.NodeCerts) != 2 {
		t.Fatalf("record: current %s, %d certificates, want the renewed one and 2", row.CertSerial, len(row.NodeCerts))
	}
	// The stored answer goes with the node's next renewal: the certificate
	// before the previous one gets no answer from it then.
	clk.step(3 * day)
	second, code := w.renew(renewed)
	if code != http.StatusOK || serialOf(t, second.CertChain) == serialOf(t, first.CertChain) {
		t.Fatalf("the next renewal: %d", code)
	}
	if again, code := w.renew(renewed); code != http.StatusOK || serialOf(t, again.CertChain) != serialOf(t, second.CertChain) {
		t.Fatalf("the next renewal asked again: %d", code)
	}
}

// A certificate that was retired is in every map, relay and gate
// configuration as one to refuse. After a rename that was undone before
// the node renewed, it named the node as recorded again: nothing told the
// node to renew, renewing was refused as not due, and the node went on for
// days with a certificate its peers and relays turned away. Retired, a
// certificate is good for getting the next one and nothing else. And no
// certificate that was issued to the node and has not expired is refused
// for good, whichever of them the node ends up holding.
func TestRenewRetiredCertificate(t *testing.T) {
	w := setup(t)
	clk := w.fakeClock()
	mac, pi, other := w.enroll("mac", "core"), w.enroll("pi", "core"), w.enroll("other", "edge")
	run := func(cmd string, args ...string) {
		t.Helper()
		if out := hostctl.Execute(w.c, hostctl.Request{Cmd: cmd, Args: args, Caller: "test"}); out.Error != "" {
			t.Fatalf("%s %v: %s", cmd, args, out.Error)
		}
	}
	listed := func(serial string) bool {
		t.Helper()
		m, code := w.sync(other, 0)
		if code != http.StatusOK {
			t.Fatalf("sync: %d", code)
		}
		return slices.Contains(m.RevokedSerials, serial)
	}
	there := func(n *node, cr api.CertResponse) {
		t.Helper()
		leaf, _ := x509.ParseCertificate(cr.CertChain[0])
		if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != n.result.FQDN {
			t.Fatalf("%s: renewed into %v", n.name, leaf.DNSNames)
		}
		if listed(serialOf(t, cr.CertChain)) {
			t.Fatalf("%s: the new certificate is listed as revoked", n.name)
		}
		if _, code := w.sync(w.with(n, cr), 0); code != http.StatusOK {
			t.Fatalf("%s: sync with the new certificate: %d", n.name, code)
		}
	}
	undone := func(n *node) {
		run("node rename", n.name, n.name+"x")
		run("node rename", n.name+"x", n.name)
	}

	// mac: its certificate is a few seconds old, nowhere near due.
	undone(mac)
	held := serialOf(t, mac.result.CertChain)
	if !listed(held) {
		t.Fatal("the certificate from before the rename is not listed as revoked")
	}
	if _, code := w.sync(mac, 0); code != http.StatusConflict {
		t.Fatalf("sync with a retired certificate: %d, want 409 (renew)", code)
	}
	cr, code := w.renew(mac)
	if code != http.StatusOK || serialOf(t, cr.CertChain) == held {
		t.Fatalf("renewal with a retired certificate that names the node as recorded: %d", code)
	}
	there(mac, cr)
	if _, code := w.sync(mac, 0); code != http.StatusConflict {
		t.Fatalf("the retired certificate while the answer is on its way: %d, want 409", code)
	}

	// pi: a renewal is under way, its answer lost, when the same happens.
	// Asking again must not return the certificate issued then: it was
	// retired with the rest.
	clk.step(4 * day)
	lost, code := w.renew(pi)
	if code != http.StatusOK {
		t.Fatalf("pi: renew: %d", code)
	}
	undone(pi)
	if !listed(serialOf(t, lost.CertChain)) {
		t.Fatal("pi: the certificate of the renewal under way is not listed as revoked")
	}
	good, code := w.renew(pi)
	if code != http.StatusOK || serialOf(t, good.CertChain) == serialOf(t, lost.CertChain) {
		t.Fatalf("pi: renewal asked again after its certificates were retired: %d, the retired answer again: %v", code, code == http.StatusOK)
	}
	there(pi, good)
	// The lost answer arrives after all and the node saves it over the good
	// one: neither current nor previous by now, and retired. Still the
	// node's own: it renews.
	stray := w.with(pi, lost)
	if _, code := w.sync(stray, 0); code != http.StatusConflict {
		t.Fatalf("pi: sync with a certificate on record that is neither current nor previous: %d, want 409 (renew)", code)
	}
	cr, code = w.renew(stray)
	if code != http.StatusOK {
		t.Fatalf("pi: renewal with a certificate on record that is neither current nor previous: %d", code)
	}
	there(pi, cr)
	// Once such a certificate has expired it is nobody's: the grace is for
	// the current and the previous one. (The one pi was given in between
	// is neither now.)
	clk.step(8 * day)
	if code := postQuiet(w.with(pi, good), w.srv.URL+api.PathRenew, api.RenewRequest{}); code != http.StatusUnauthorized {
		t.Fatalf("pi: renewal with an expired certificate that is neither current nor previous: %d, want 401", code)
	}
}

// Renewals of one node that cross each other get one certificate. The
// daemon renews from two places (when the certificate is due, and when a
// call is answered 409), so two requests with the same certificate can be
// under way at once. If each were issued its own, the node could save the
// one the coordinator no longer takes for current or previous, and be
// refused from then on.
func TestRenewConcurrent(t *testing.T) {
	w := setup(t)
	clk := w.fakeClock()
	var nodes []*node
	for _, name := range []string{"n1", "n2", "n3", "n4", "n5", "n6"} {
		nodes = append(nodes, w.enroll(name, "core"))
	}
	clk.step(4 * day)
	for _, n := range nodes {
		const once = 3 // the renewal limit lets three through at once
		serials := make([]string, once)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range once {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				var cr api.CertResponse
				b, _ := json.Marshal(api.RenewRequest{})
				resp, err := n.client.Post(w.srv.URL+api.PathRenew, "application/json", bytes.NewReader(b))
				if err != nil {
					return
				}
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&cr) == nil && len(cr.CertChain) > 0 {
					if leaf, err := x509.ParseCertificate(cr.CertChain[0]); err == nil {
						serials[i] = leaf.SerialNumber.Text(16)
					}
				}
			}()
		}
		close(start)
		wg.Wait()
		row := w.nodeRow(n.result.NodeID)
		for i, s := range serials {
			if s != row.CertSerial {
				t.Fatalf("%s: renewal %d of %d at once was answered with certificate %q; the node's current one is %q (all answers: %q)", n.name, i+1, once, s, row.CertSerial, serials)
			}
		}
		if len(row.NodeCerts) != 2 {
			t.Fatalf("%s: %d certificates on record after one renewal asked %d times at once, want 2", n.name, len(row.NodeCerts), once)
		}
	}
}

// A node that was off, or cut off, for longer than its certificate lasts
// comes back by itself (finding #93): the expired certificate, up to 30
// days past its end, is good for renewing and nothing else. Before, the TLS
// handshake refused it and the node retried forever.
func TestRenewExpiredCertificate(t *testing.T) {
	w := setup(t)
	clk := w.fakeClock()
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	w.sync(mac, 0)
	clk.step(8 * day) // the certificates (7 days) ended a day ago
	if _, code := w.sync(mac, 0); code != http.StatusConflict {
		t.Fatalf("sync with an expired certificate: %d, want 409 (renew)", code)
	}
	if code := post(t, mac.client, w.srv.URL+api.PathRelease, struct{}{}, nil); code != http.StatusConflict {
		t.Fatalf("another call with an expired certificate: %d, want 409", code)
	}
	// A node that isn't active doesn't get back in this way.
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	if _, code := w.renew(vps); code != http.StatusForbidden {
		t.Fatalf("renewal for a quarantined node with an expired certificate: %d, want 403", code)
	}
	w.setNodeStatus(vps.result.NodeID, model.NodeActive)

	cr, code := w.renew(mac)
	if code != http.StatusOK {
		t.Fatalf("renewal with a certificate expired a day ago: %d", code)
	}
	leaf, _ := x509.ParseCertificate(cr.CertChain[0])
	if !leaf.NotAfter.After(clk.Now().Add(6 * day)) {
		t.Fatalf("the renewed certificate ends %v", leaf.NotAfter)
	}
	// The expired one doesn't come back to life while the answer is on its
	// way; the new one works.
	if _, code := w.sync(mac, 0); code != http.StatusConflict {
		t.Fatalf("sync with the expired certificate after the renewal: %d, want 409", code)
	}
	if again, code := w.renew(mac); code != http.StatusOK || serialOf(t, again.CertChain) != serialOf(t, cr.CertChain) {
		t.Fatalf("the renewal asked again: %d", code)
	}
	mac = w.with(mac, cr)
	if _, code := w.sync(mac, 0); code != http.StatusOK {
		t.Fatalf("sync with the renewed certificate: %d", code)
	}
	// Past the grace, nothing: vps's certificate ended 31 days ago.
	clk.step(30 * day)
	if code := postQuiet(vps, w.srv.URL+api.PathRenew, api.RenewRequest{}); code == http.StatusOK || code == http.StatusConflict {
		t.Fatalf("renewal with a certificate expired 31 days ago: %d", code)
	}
}

// A client certificate that doesn't chain to the mesh root is refused in
// the TLS handshake, as it was when crypto/tls did the verifying, and one
// that does but is not on record for its node gets 401, renewal included:
// the grace for expired certificates is for the node's own.
func TestForeignCertificatesRefused(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	// Self-signed, with the node's identity in its subject.
	leaf, _ := x509.ParseCertificate(mac.result.CertChain[0])
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: leaf.SerialNumber, Subject: leaf.Subject, DNSNames: leaf.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	forged := &node{name: "forged", client: w.mtls([][]byte{der}, k)}
	for _, path := range []string{api.PathSync, api.PathRenew} {
		if code := postQuiet(forged, w.srv.URL+path, struct{}{}); code != 0 && code != http.StatusUnauthorized {
			t.Fatalf("%s with a self-signed certificate naming the node: %d", path, code)
		}
	}
	// The node's own key and identity, but a certificate the coordinator
	// has no record of (issued by the CA behind its back, as far as the
	// record goes): not accepted, and not adopted without a restore.
	chain, _, err := w.c.CA.IssueNode(api.NodeIdentity{NodeID: mac.result.NodeID, OwnerID: w.alice.ID, TrancheID: w.core.ID}, mac.result.FQDN, &mac.key.PublicKey, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	unknown := &node{name: "unknown", key: mac.key, client: w.mtls(chain, mac.key)}
	w.setNow(func() time.Time { return time.Now().Add(2 * time.Minute) })
	for _, path := range []string{api.PathSync, api.PathRenew} {
		if code := postQuiet(unknown, w.srv.URL+path, struct{}{}); code != http.StatusUnauthorized {
			t.Fatalf("%s with a certificate that is not on record: %d, want 401", path, code)
		}
	}
	if _, code := w.sync(mac, 0); code != http.StatusOK {
		t.Fatalf("the node's own certificate: %d", code)
	}
}

// Only the first certificate of a chain says who the client is, the one
// whose key the handshake proves: another node's certificate behind it, for
// anybody to copy, lends nothing.
func TestIdentityIsTheFirstCertificates(t *testing.T) {
	w := setup(t)
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "core")
	leaf, _ := x509.ParseCertificate(vps.result.CertChain[0])
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: leaf.SerialNumber, Subject: leaf.Subject, DNSNames: leaf.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	own, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		chain [][]byte
		key   *ecdsa.PrivateKey
		id    string // "" means refused
	}{
		"a stranger's, then a node's chain": {[][]byte{own, vps.result.CertChain[0], vps.result.CertChain[1]}, k, ""},
		"a node's, then another's":          {[][]byte{mac.result.CertChain[0], vps.result.CertChain[0], vps.result.CertChain[1]}, mac.key, mac.result.NodeID},
		"a node's chain, another's key":     {vps.result.CertChain, mac.key, ""},
	} {
		if code := postQuiet(&node{client: w.mtls(c.chain, c.key)}, w.srv.URL+api.PathSync, api.SyncRequest{WGPort: 51820, PQPort: 51821}); (code == http.StatusOK) != (c.id != "") {
			t.Errorf("%s: %d", name, code)
		}
		if c.key == mac.key && c.id == "" {
			continue // its certificates are in order; the handshake is what refuses it
		}
		var certs []*x509.Certificate
		for _, der := range c.chain {
			cert, _ := x509.ParseCertificate(der)
			certs = append(certs, cert)
		}
		if id, _, err := w.c.CA.VerifyNode(certs, time.Now()); (err == nil) != (c.id != "") || id.NodeID != c.id {
			t.Errorf("%s: %q, %v; want %q", name, id.NodeID, err, c.id)
		}
	}
}

// A client presents a few certificates at most: a longer chain is refused
// in the handshake, and for a request that got past it, even when the
// node's own valid chain is what it starts with.
func TestLongCertificateChainRefused(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	padded := slices.Clone(mac.result.CertChain)
	for len(padded) <= api.MaxPeerChain {
		padded = append(padded, mac.result.CertChain[1])
	}
	for n, want := range map[int]int{len(mac.result.CertChain): http.StatusOK, api.MaxPeerChain: http.StatusOK, len(padded): 0} {
		c := &node{name: "mac", key: mac.key, client: w.mtls(padded[:n], mac.key), result: mac.result}
		if code := postQuiet(c, w.srv.URL+api.PathSync, api.SyncRequest{WGPort: 51820, PQPort: 51821}); code != want {
			t.Errorf("a sync with %d certificates: %d, want %d", n, code, want)
		}
		var certs []*x509.Certificate
		for _, der := range padded[:n] {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			certs = append(certs, cert)
		}
		if _, _, err := w.c.CA.VerifyNode(certs, time.Now()); (err == nil) != (want != 0) {
			t.Errorf("VerifyNode with %d certificates: %v", n, err)
		}
	}
}

// restoreFrom stands for disaster recovery: a new coordinator on a store
// restored from backup, as `master restore` leaves it (stamp) or as it
// did before the restore was recorded.
func (w *world) restoreFrom(backup []byte, seq uint64, stamp bool) *world {
	w.t.Helper()
	dir := filepath.Join(w.t.TempDir(), "restored")
	if _, err := store.RestoreSnapshot(dir, db.Schema, backup); err != nil {
		w.t.Fatal(err)
	}
	clock := w.storeClock
	s, _, err := store.Open(dir, db.Schema, store.Options{Now: func() time.Time {
		if f := clock.Load(); f != nil {
			return (*f)()
		}
		return time.Now()
	}})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { s.Close() })
	if stamp {
		if _, err := db.MarkRestored(s, host, seq); err != nil {
			w.t.Fatal(err)
		}
	}
	kek, _ := ca.NewKEK(make([]byte, 32))
	authority, err := coord.LoadAuthority(s, kek)
	if err != nil {
		w.t.Fatal(err)
	}
	he, _ := hostenv.FromVars(nil)
	a := auth.New(s, &webauthn.Config{RPID: rp, Origin: "https://" + rp, RequireUV: true}, he, "https://"+rp)
	c := coord.New(s, a, authority, kek, w.c.Deploy, w.c.Origin, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.Now, c.StartHold, c.ResendEvery = w.c.Now, 0, 0
	mux := routes.New()
	c.Register(mux)
	srv := httptest.NewUnstartedServer(testRemote(mux))
	srv.TLS = &tls.Config{}
	c.TLSClientAuth(srv.TLS)
	srv.StartTLS()
	w.t.Cleanup(srv.Close)
	w2 := *w
	w2.c, w2.srv = c, srv
	return &w2
}

// A coordinator restored from a backup knows nothing of the certificates
// issued since (finding #93): about a quarter of the nodes per day of the
// backup's age, each refused on every call and locked out for good. For 7
// days after a restore such a certificate is adopted when its node renews
// with it.
func TestRenewAfterRestore(t *testing.T) {
	w := setup(t)
	clk := w.fakeClock()
	mac, vps, pi, old := w.enroll("mac", "core"), w.enroll("vps", "cloud"), w.enroll("pi", "core"), w.enroll("old", "core")
	backup, info, err := w.c.Store.Backup()
	if err != nil {
		t.Fatal(err)
	}
	// Since the backup: mac and vps renewed, old was renamed and renewed.
	clk.step(4 * day)
	fresh := func(n *node) *node {
		t.Helper()
		cr, code := w.renew(n)
		if code != http.StatusOK {
			t.Fatalf("%s: renew: %d", n.name, code)
		}
		n = w.with(n, cr)
		if _, code := w.sync(n, 0); code != http.StatusOK {
			t.Fatalf("%s: sync with the renewed certificate: %d", n.name, code)
		}
		return n
	}
	mac, vps = fresh(mac), fresh(vps)
	if out := hostctl.Execute(w.c, hostctl.Request{Cmd: "node rename", Args: []string{"old", "studio1"}, Caller: "test"}); out.Error != "" {
		t.Fatal(out.Error)
	}
	old = fresh(old)

	// Without the stamp (a store restored before it existed): refused, as
	// it always was.
	bare := w.restoreFrom(backup, info.Seq, false)
	if _, code := bare.sync(mac, 0); code != http.StatusUnauthorized {
		t.Fatalf("no restore on record: sync with a certificate the store doesn't know: %d, want 401", code)
	}
	if _, code := bare.renew(mac); code != http.StatusUnauthorized {
		t.Fatalf("no restore on record: renewal with a certificate the store doesn't know: %d, want 401", code)
	}

	r := w.restoreFrom(backup, info.Seq, true)
	// The node that didn't renew notices nothing.
	if _, code := r.sync(pi, 0); code != http.StatusOK {
		t.Fatalf("a node whose certificate is the one in the backup: %d", code)
	}
	// One that did is told to renew, and its certificate is adopted then.
	if _, code := r.sync(mac, 0); code != http.StatusConflict {
		t.Fatalf("sync with a certificate issued after the backup: %d, want 409 (renew)", code)
	}
	held := serialOf(t, mac.result.CertChain) // what the backup has on record
	cr, code := r.renew(mac)
	if code != http.StatusOK {
		t.Fatalf("renewal with a certificate issued after the backup: %d", code)
	}
	row := r.nodeRow(mac.result.NodeID)
	presented := w.nodeRow(mac.result.NodeID).CertSerial // the one mac holds, from the lost coordinator
	if row.CertSerial != serialOf(t, cr.CertChain) || row.PrevCertSerial != presented || row.CertSerial == held ||
		!slices.ContainsFunc(row.NodeCerts, func(c model.IssuedCert) bool { return c.Serial == presented }) {
		t.Fatalf("record after adoption: current %s, previous %s, on record %v; the adopted certificate is %s", row.CertSerial, row.PrevCertSerial, row.NodeCerts, presented)
	}
	if _, code := r.sync(r.with(mac, cr), 0); code != http.StatusOK {
		t.Fatalf("sync after the adopting renewal: %d", code)
	}
	// Not adopted: a certificate that names the node otherwise than the
	// restored record does. old was renamed after the backup; putting it
	// back under its old name is an admin's decision.
	if _, code := r.renew(old); code != http.StatusUnauthorized {
		t.Fatalf("renewal with a certificate for a name the restored record doesn't have: %d, want 401", code)
	}
	// A week on, the window is closed: vps never came back in time. (Its
	// certificate is also a day past its end: that alone would be 409.)
	clk.step(8 * day)
	if _, code := r.renew(vps); code != http.StatusUnauthorized {
		t.Fatalf("adoption 8 days after the restore: %d, want 401", code)
	}
}

// Revoking a node's certificates revokes all of them (finding #49): the
// ones a renewal superseded are on record too and no longer stay valid,
// unlisted, until they expire; and a rename revokes at once instead of
// waiting for the node to renew.
func TestSupersededCertificatesRevoked(t *testing.T) {
	w := setup(t)
	clk := w.fakeClock()
	web, mac, gone, other := w.enroll("web1", "core"), w.enroll("mac", "core"), w.enroll("gone", "cloud"), w.enroll("other", "edge")
	run := func(cmd string, args ...string) {
		t.Helper()
		if out := hostctl.Execute(w.c, hostctl.Request{Cmd: cmd, Args: args, Caller: "test"}); out.Error != "" {
			t.Fatalf("%s %v: %s", cmd, args, out.Error)
		}
	}
	revoked := func(serials ...string) (missing []string) {
		t.Helper()
		m, code := w.sync(other, 0)
		if code != http.StatusOK {
			t.Fatalf("sync: %d", code)
		}
		for _, s := range serials {
			if !slices.Contains(m.RevokedSerials, s) {
				missing = append(missing, s)
			}
		}
		return missing
	}
	first := func(n *node) string { return serialOf(t, n.result.CertChain) }
	// web and gone each renew once: two valid certificates each.
	clk.step(4 * day)
	renewed := map[*node]string{}
	for _, n := range []*node{web, gone} {
		cr, code := w.renew(n)
		if code != http.StatusOK {
			t.Fatalf("%s: renew: %d", n.name, code)
		}
		renewed[n] = serialOf(t, cr.CertChain)
		w.sync(w.with(n, cr), 0)
	}
	if got := revoked(first(web), renewed[web], first(gone), renewed[gone], first(mac)); len(got) != 5 {
		t.Fatal("certificates of active nodes are listed as revoked")
	}
	// Demotion: both of web's, not only the newest.
	run("node demote", "web1", "edge")
	if missing := revoked(first(web), renewed[web]); len(missing) != 0 {
		t.Fatalf("after a demotion these certificates of the node are still valid and unlisted: %v", missing)
	}
	// Deletion: both of gone's.
	run("node delete", "gone")
	if missing := revoked(first(gone), renewed[gone]); len(missing) != 0 {
		t.Fatalf("after a deletion these certificates of the node are still valid and unlisted: %v", missing)
	}
	// A rename: at once, before the node has renewed. The old name is free
	// for another node from that moment.
	run("node rename", "mac", "studio1")
	if missing := revoked(first(mac)); len(missing) != 0 {
		t.Fatal("after a rename the certificate naming the old name is not revoked until the node renews")
	}
	// The node itself still gets in with it, to renew into the new name.
	cr, code := w.renew(mac)
	if code != http.StatusOK {
		t.Fatalf("renewal after a rename: %d", code)
	}
	if leaf, _ := x509.ParseCertificate(cr.CertChain[0]); leaf.DNSNames[0] != "studio1.core.subspace.example.com" {
		t.Fatalf("renewed into %v", leaf.DNSNames)
	}
	if got := revoked(serialOf(t, cr.CertChain)); len(got) != 1 {
		t.Fatal("the certificate for the new name is revoked")
	}
	// Quarantine: everything on record for the node.
	w.setNodeStatus(mac.result.NodeID, model.NodeQuarantined)
	if missing := revoked(first(mac), serialOf(t, cr.CertChain)); len(missing) != 0 {
		t.Fatalf("a quarantined node's certificates not revoked: %v", missing)
	}
}
