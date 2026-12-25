// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// meshCA is a mesh root for tests.
type meshCA struct {
	der  []byte
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newMeshCA(tb testing.TB) *meshCA {
	tb.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mesh root"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &meshCA{der: der, cert: cert, key: key}
}

func (ca *meshCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// leaf issues a service certificate for names that expires at notAfter.
func (ca *meshCA) leaf(tb testing.TB, serial int64, notAfter time.Time, names ...string) tls.Certificate {
	tb.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: names,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		tb.Fatal(err)
	}
	parsed, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}
}

// target is an upstream that counts its connections. With a certificate it
// speaks https.
type target struct {
	srv                    *httptest.Server
	conns, closed, resumed atomic.Int64
	release                chan struct{} // closing it lets requests for /hold answer
	holding                atomic.Int64
}

func newTarget(tb testing.TB, cert *tls.Certificate) *target {
	tb.Helper()
	tg := &target{release: make(chan struct{})}
	tg.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && r.TLS.DidResume {
			tg.resumed.Add(1)
		}
		if r.URL.Path == "/hold" {
			tg.holding.Add(1)
			<-tg.release
		}
		io.WriteString(w, "ok")
	}))
	tg.srv.Config.ConnState = func(c net.Conn, st http.ConnState) {
		switch st {
		case http.StateNew:
			tg.conns.Add(1)
		case http.StateClosed:
			tg.closed.Add(1)
		}
	}
	if cert != nil {
		tg.srv.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
		tg.srv.StartTLS()
	} else {
		tg.srv.Start()
	}
	tb.Cleanup(tg.srv.Close)
	tb.Cleanup(func() {
		select {
		case <-tg.release:
		default:
			close(tg.release)
		}
	})
	return tg
}

// point makes route i of the world go to tg.
func (w *world) point(i int, tg *target) {
	ap := netip.MustParseAddrPort(tg.srv.Listener.Addr().String())
	scheme := "http"
	if tg.srv.TLS != nil {
		scheme = "https"
	}
	w.cfg.Routes[i].TargetIP, w.cfg.Routes[i].TargetPort, w.cfg.Routes[i].UpstreamScheme = ap.Addr(), ap.Port(), scheme
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; !ok(); i++ {
		if i > 3000 {
			t.Fatalf("never happened: %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

const fqdn = "web.cloud.subspace.test"

// Finding P8: a route keeps its connections to the target across config
// refreshes. Every refresh used to cost each route a new connection, and an
// https route a whole handshake.
func TestUpstreamConnectionsSurviveRefresh(t *testing.T) {
	ca := newMeshCA(t)
	cert := ca.leaf(t, 2, time.Now().Add(time.Hour), fqdn)
	for name, tg := range map[string]*target{"http": newTarget(t, nil), "https": newTarget(t, &cert)} {
		w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}, Rate: "1000/s"})
		w.cfg.MeshRoot = ca.der
		w.point(0, tg)
		for i := range 20 {
			w.refresh(t)
			if rec := w.do("GET", "app.midway.test", "/", nil, ""); rec.Code != 200 {
				t.Fatalf("%s: request %d: %d %s", name, i, rec.Code, rec.Body)
			}
		}
		if n := tg.conns.Load(); n != 1 {
			t.Errorf("%s: %d connections for 20 requests with a refresh before each, want 1", name, n)
		}
		// Changes that don't concern the connection keep it too.
		w.cfg.Version++
		w.cfg.Routes[0].Rate, w.cfg.Routes[0].Paths = "500/s", []string{"/", "/more"}
		w.cfg.LeaseExpires = w.cfg.LeaseExpires.Add(time.Minute)
		w.refresh(t)
		w.do("GET", "app.midway.test", "/", nil, "")
		if n := tg.conns.Load(); n != 1 {
			t.Errorf("%s: a rule change cost a connection (%d)", name, n)
		}
	}
}

// A page asks for its parts at once, each on a connection of its own, and the
// next page finds those connections: the gate dials for the first one only.
func TestUpstreamConnectionsKeptForNextPage(t *testing.T) {
	const parts = 40 // what one visitor may ask for at once under the default rate
	tg := newTarget(t, nil)
	var mu sync.Mutex
	arrived, all := 0, make(chan struct{})
	tg.srv.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		page := all
		if arrived++; arrived%parts == 0 {
			close(all)
			all = make(chan struct{})
		}
		mu.Unlock()
		select { // answered when all parts have been asked for
		case <-page:
		case <-time.After(10 * time.Second):
		}
		io.WriteString(rw, "ok")
	})
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	w.point(0, tg)
	w.refresh(t)
	for i, visitor := range []string{"192.0.2.7:1234", "198.51.100.7:1234", "203.0.113.7:1234"} {
		var wg sync.WaitGroup
		for range parts {
			wg.Go(func() {
				if rec := w.doFrom(visitor, "GET", "app.midway.test", "/", nil, ""); rec.Code != http.StatusOK {
					t.Errorf("page %d: status %d", i+1, rec.Code)
				}
			})
		}
		wg.Wait()
		if n := tg.conns.Load(); n != parts {
			t.Fatalf("%d connections to the target after %d pages of %d requests at once, want %d", n, i+1, parts, parts)
		}
	}
}

// workers is a listener for a server with a worker for each connection: it
// accepts only while one is free, and an idle connection keeps its worker.
type workers struct {
	net.Listener
	free chan struct{}
}

type workerConn struct {
	net.Conn
	done func()
}

func (c *workerConn) Close() error { c.done(); return c.Conn.Close() }

func (l workers) Accept() (net.Conn, error) {
	<-l.free
	c, err := l.Listener.Accept()
	if err != nil {
		l.free <- struct{}{}
		return nil, err
	}
	return &workerConn{c, sync.OnceFunc(func() { l.free <- struct{}{} })}, nil
}

// A target with fewer workers than a page has parts gets back the ones that
// the gate's idle connections hold, long before it would give up on those
// itself, and from then on the gate leaves it some for other visitors.
func TestIdleConnectionsGivenBackWhenTargetIsFull(t *testing.T) {
	for _, scheme := range []string{"http", "https"} { // https: it doesn't get as far as a request, the handshake waits
		t.Run(scheme, func(t *testing.T) { t.Parallel(); idleConnectionsGivenBack(t, scheme) })
	}
}

func idleConnectionsGivenBack(t *testing.T, scheme string) {
	const parts = 40
	tg := crewTarget(t, 20, 5*time.Millisecond)
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}},
		api.GateRoute{Host: "other.midway.test", Access: "public", Paths: []string{"/"}})
	if scheme == "https" {
		ca := newMeshCA(t)
		tg.srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, 2, time.Now().Add(time.Hour), fqdn)}}
		tg.srv.StartTLS()
		w.cfg.MeshRoot = ca.der
	} else {
		tg.srv.Start()
	}
	w.point(0, tg)
	w.point(1, tg)
	w.refresh(t)
	visit := func(what, from, host string, requests int, limit time.Duration) {
		t.Helper()
		start := time.Now()
		var wg sync.WaitGroup
		for range requests {
			wg.Go(func() {
				if rec := w.doFrom(from, "GET", host, "/", nil, ""); rec.Code != http.StatusOK {
					t.Errorf("%s: status %d", what, rec.Code)
				}
			})
		}
		wg.Wait()
		if took := time.Since(start); took > limit {
			t.Errorf("%s took %v", what, took.Round(time.Millisecond))
		}
	}
	const once = 5 * time.Second // whoever is there before the gate knows
	visit("the first page", "192.0.2.7:1234", "app.midway.test", parts, once)
	visit("another route's first visitor", "203.0.113.7:1234", "other.midway.test", 1, once)
	for i, from := range []string{"192.0.2.8:1234", "192.0.2.9:1234", "192.0.2.10:1234"} {
		visit(fmt.Sprintf("page %d", i+2), from, "app.midway.test", parts, slowAnswer)
		visit("another route's visitor", "203.0.113.7:1234", "other.midway.test", 1, slowAnswer)
	}
}

// When the target changes, requests go to the new one at once and the old
// transport's idle connections are closed, not left to time out.
func TestUpstreamReplacedWhenTargetChanges(t *testing.T) {
	a, b := newTarget(t, nil), newTarget(t, nil)
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	w.point(0, a)
	w.refresh(t)
	w.do("GET", "app.midway.test", "/", nil, "")
	if a.conns.Load() != 1 || a.closed.Load() != 0 {
		t.Fatalf("before: %d connections, %d closed", a.conns.Load(), a.closed.Load())
	}
	w.point(0, b)
	w.refresh(t)
	if rec := w.do("GET", "app.midway.test", "/", nil, ""); rec.Code != 200 || b.conns.Load() != 1 {
		t.Fatalf("after the change: %d, %d connections to the new target", rec.Code, b.conns.Load())
	}
	eventually(t, "the old target's idle connection is closed", func() bool { return a.closed.Load() == 1 })
	// A removed route's connections are closed as well.
	w.cfg.Routes = nil
	w.refresh(t)
	eventually(t, "the removed route's idle connection is closed", func() bool { return b.closed.Load() == 1 })
}

// An upstream presenting a revoked mesh certificate is refused as soon as
// the config lists it, although its connection was kept: a revocation of a
// certificate a transport accepted starts a new transport, so the route
// handshakes again and no connection accepted before the change takes
// another request, not even one that was busy when the change arrived. A
// revocation of some other certificate leaves the connections alone
// (round-7 #208).
func TestRevokedUpstreamCert(t *testing.T) {
	ca := newMeshCA(t)
	cert := ca.leaf(t, 0xbeef42, time.Now().Add(time.Hour), fqdn)
	tg := newTarget(t, &cert)
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	w.cfg.MeshRoot = ca.der
	w.point(0, tg)
	w.refresh(t)
	get := func(path string) int { return w.do("GET", "app.midway.test", path, nil, "").Code }
	if code := get("/"); code != 200 {
		t.Fatalf("valid upstream: %d", code)
	}
	// Another certificate is revoked: the connection stays, and a new one
	// is checked against the new list, and passes.
	w.cfg.RevokedSerials = []string{"abc123"}
	w.refresh(t)
	if code := get("/"); code != 200 || tg.conns.Load() != 1 {
		t.Fatalf("after an unrelated revocation: %d over %d connections, want the first one kept", code, tg.conns.Load())
	}
	w.g.mu.RLock()
	w.g.routes["app.midway.test"].up.tr.CloseIdleConnections()
	w.g.mu.RUnlock()
	if code := get("/"); code != 200 || tg.conns.Load() != 2 {
		t.Fatalf("a new connection after an unrelated revocation: %d over %d connections", code, tg.conns.Load())
	}
	// This one is revoked while a request is being served on its connection.
	held := make(chan int)
	go func() { held <- get("/hold") }()
	eventually(t, "the held request reaches the upstream", func() bool { return tg.holding.Load() == 1 })
	w.cfg.RevokedSerials = []string{"abc123", "BEEF42"}
	w.refresh(t)
	if code := get("/"); code != http.StatusBadGateway {
		t.Fatalf("revoked upstream certificate accepted: %d", code)
	}
	close(tg.release)
	<-held
	// The connection that request used is free again, and must not be used.
	for range 3 {
		if code := get("/"); code != http.StatusBadGateway {
			t.Fatalf("a connection from before the revocation took a new request: %d", code)
		}
	}
	w.cfg.RevokedSerials = nil
	w.refresh(t)
	if code := get("/"); code != 200 {
		t.Fatalf("no longer revoked: %d", code)
	}
}

// A route keeps its transport while the revoked serials are the same set,
// however the coordinator lists them, and never across two lists that
// revoke different certificates: the key of two lists is the same exactly
// when the sets made of them are.
func TestRevokedKey(t *testing.T) {
	lists := [][]string{
		nil,
		{},
		{""},
		{"beef42"},
		{"BEEF42"},
		{"beef42", "beef42"},
		{"abc123", "beef42"},
		{"BeEf42", "ABC123", "abc123"},
		{"abc123,beef42"}, // one serial, with what could be read as two
		{"abc123", ",beef42"},
		{"12", "3"},
		{"1", "23"},
		{"123"},
		{"1:a"},
		{"a", ""},
		{"a"},
		{"3:abc"},
		{"abc", "3:abc"},
	}
	for i, a := range lists {
		for _, b := range lists[i:] {
			same := maps.Equal(api.NewRevokedSet(a), api.NewRevokedSet(b))
			if (revokedKey(a) == revokedKey(b)) != same {
				t.Errorf("%q and %q: keys %q and %q, same set: %v", a, b, revokedKey(a), revokedKey(b), same)
			}
		}
	}
	// The mesh root is only part of an https upstream's key: a plain one
	// keeps its connections whatever the root.
	r := api.GateRoute{UpstreamScheme: "http", TargetIP: netip.MustParseAddr("10.9.0.7"), TargetPort: 8080, TargetFQDN: fqdn}
	if upstreamKeyOf(r, "root") != upstreamKeyOf(r, "other root") {
		t.Error("an http upstream's key depends on the root")
	}
	r.UpstreamScheme = "https"
	if upstreamKeyOf(r, "root") == upstreamKeyOf(r, "other root") {
		t.Error("an https upstream's key doesn't depend on the root")
	}
}

// The checks on an https target don't depend on how the TLS session came
// about: a resumed session's remembered certificate is judged like a fresh
// one.
func TestUpstreamVerification(t *testing.T) {
	ca, other := newMeshCA(t), newMeshCA(t)
	hour := time.Now().Add(time.Hour)
	state := func(c tls.Certificate, resumed bool) tls.ConnectionState {
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{c.Leaf}, DidResume: resumed}
	}
	revoked := api.NewRevokedSet([]string{"2a"})
	for _, resumed := range []bool{false, true} {
		for name, c := range map[string]struct {
			cert tls.Certificate
			ok   bool
		}{
			"the node's name":           {ca.leaf(t, 2, hour, fqdn), true},
			"a service on the node":     {ca.leaf(t, 3, hour, "grafana."+fqdn), true},
			"one of several names":      {ca.leaf(t, 4, hour, "other.test", fqdn), true},
			"revoked":                   {ca.leaf(t, 0x2a, hour, fqdn), false},
			"another node":              {ca.leaf(t, 5, hour, "db.cloud.subspace.test"), false},
			"a name that only ends so":  {ca.leaf(t, 6, hour, "evil"+fqdn), false},
			"a parent of the name":      {ca.leaf(t, 7, hour, "cloud.subspace.test"), false},
			"no name":                   {ca.leaf(t, 8, hour), false},
			"expired":                   {ca.leaf(t, 9, time.Now().Add(-time.Minute), fqdn), false},
			"from another root":         {other.leaf(t, 10, hour, fqdn), false},
			"revoked, from other root":  {other.leaf(t, 0x2a, hour, fqdn), false},
			"a service, but of another": {ca.leaf(t, 11, hour, "grafana.db.cloud.subspace.test"), false},
		} {
			err := verifyUpstream(state(c.cert, resumed), ca.pool(), revoked, fqdn)
			if (err == nil) != c.ok {
				t.Errorf("%s (resumed %v): %v", name, resumed, err)
			}
		}
		if err := verifyUpstream(tls.ConnectionState{DidResume: resumed}, ca.pool(), revoked, fqdn); err == nil {
			t.Errorf("no certificate at all accepted (resumed %v)", resumed)
		}
		// A target presents a few certificates at most.
		long := state(ca.leaf(t, 12, hour, fqdn), resumed)
		for len(long.PeerCertificates) < api.MaxPeerChain {
			long.PeerCertificates = append(long.PeerCertificates, ca.cert)
		}
		if err := verifyUpstream(long, ca.pool(), revoked, fqdn); err != nil {
			t.Errorf("%d certificates (resumed %v): %v", api.MaxPeerChain, resumed, err)
		}
		long.PeerCertificates = append(long.PeerCertificates, ca.cert)
		if err := verifyUpstream(long, ca.pool(), revoked, fqdn); err == nil {
			t.Errorf("%d certificates accepted (resumed %v)", len(long.PeerCertificates), resumed)
		}
	}
}

// A new connection to a target seen before resumes its TLS session, and a
// resumed session is still put through the certificate checks.
func TestUpstreamSessionResumption(t *testing.T) {
	ca := newMeshCA(t)
	cert := ca.leaf(t, 0x77, time.Now().Add(time.Hour), fqdn)
	tg := newTarget(t, &cert)
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	w.cfg.MeshRoot = ca.der
	w.point(0, tg)
	w.refresh(t)
	get := func() int { return w.do("GET", "app.midway.test", "/", nil, "").Code }
	if code := get(); code != 200 || tg.resumed.Load() != 0 {
		t.Fatalf("first request: %d, resumed %d", code, tg.resumed.Load())
	}
	w.g.mu.RLock()
	up := w.g.routes["app.midway.test"].up
	w.g.mu.RUnlock()
	up.tr.CloseIdleConnections()
	if code := get(); code != 200 || tg.conns.Load() != 2 || tg.resumed.Load() != 1 {
		t.Fatalf("second connection: %d, %d connections, %d resumed", code, tg.conns.Load(), tg.resumed.Load())
	}

	// The same remembered session under a transport that knows the
	// certificate as revoked: the handshake would resume, and is refused.
	strict := newUpstream(up.key, ca.pool(), api.NewRevokedSet([]string{"77"}), revokedKey([]string{"77"}), UpstreamHeaderTimeout, UpstreamMaxHeader)
	strict.tr.TLSClientConfig.ClientSessionCache = up.tr.TLSClientConfig.ClientSessionCache
	verify, resumed := strict.tr.TLSClientConfig.VerifyConnection, false
	strict.tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		resumed = cs.DidResume
		return verify(cs)
	}
	resp, err := (&http.Client{Transport: strict.tr}).Get(tg.srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("a resumed session with a revoked certificate was accepted")
	}
	if !resumed {
		t.Fatal("the handshake didn't resume the session, so this shows nothing about resumed ones")
	}
	if !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("refused, but not for the revocation: %v", err)
	}
}

// The copy buffers the proxy borrows are the size it would allocate itself.
func TestBufPool(t *testing.T) {
	var p bufPool
	b := p.Get()
	if len(b) != 32<<10 {
		t.Fatalf("buffer of %d bytes", len(b))
	}
	p.Put(b)
	if b = p.Get(); len(b) != 32<<10 {
		t.Fatalf("buffer of %d bytes after a round trip", len(b))
	}
}

// What the proxy itself reports (an upstream that broke off mid-body) goes
// to the gate's structured log, not to the process's default logger, where
// it would be a raw line.
func TestProxyErrorsAreStructured(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		rw.Header().Set("Content-Length", "1000")
		io.WriteString(rw, "only the start")
		rw.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	w.do("GET", "app.midway.test", "/", nil, "")
	var found bool
	for _, l := range strings.Split(w.log.String(), "\n") {
		if strings.Contains(l, "ReverseProxy read error") {
			found = strings.HasPrefix(l, "time=") && strings.Contains(l, "level=INFO")
		}
	}
	if !found {
		t.Fatalf("the proxy's report isn't a record in the gate's log:\n%s", w.log)
	}
}

// Round-7 #208: a transport keeps its connections through a change of the
// revoked serials unless one of the certificates it accepted is among
// them, or it accepted more than it remembers; either way it checks new
// connections against the new serials.
func TestUpstreamAdmit(t *testing.T) {
	list := func(s ...string) (api.RevokedSet, string) { return api.NewRevokedSet(s), revokedKey(s) }
	set, key := list("aa")
	u := newUpstream(upstreamKey{scheme: "https"}, nil, set, key, UpstreamHeaderTimeout, UpstreamMaxHeader)
	u.accepted["beef42"] = true
	if set, key = list("AA"); !u.admit(set, key) {
		t.Fatal("the same set, written otherwise")
	}
	if set, key = list("aa", "bb"); !u.admit(set, key) || !u.revoked["bb"] {
		t.Fatalf("another certificate revoked: connections dropped, or not checking against the new list (%v)", u.revoked)
	}
	if set, key = list("bb", "BEEF42"); u.admit(set, key) || !u.revoked["beef42"] {
		t.Fatalf("an accepted certificate revoked: checking against %v", u.revoked)
	}
	u = newUpstream(upstreamKey{scheme: "https"}, nil, nil, "", UpstreamHeaderTimeout, UpstreamMaxHeader)
	u.overflow = true
	if set, key = list("aa"); u.admit(set, key) {
		t.Fatal("kept after accepting more certificates than it remembers")
	}
}

// An upstream's answer may hold as many bytes of headers as a request may,
// or as many as the operator chose. One with more is a 502, and the log
// says why.
func TestAnswerHeadersAreBounded(t *testing.T) {
	const host = "app.midway.test"
	for _, c := range []struct{ set, bound int }{{-1, UpstreamMaxHeader}, {0, UpstreamMaxHeader}, {8 << 10, 8 << 10}, {128 << 10, 128 << 10}} {
		w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
		if c.set >= 0 {
			w.g.SetMaxUpstreamHeader(c.set)
			// The route's transport was built with the default: build it again.
			routes := w.cfg.Routes
			w.cfg.Routes = nil
			w.refresh(t)
			w.cfg.Routes = routes
			w.refresh(t)
		}
		w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
			size, _ := strconv.Atoi(r.URL.Query().Get("size"))
			for i := 0; size > 0; i, size = i+1, size-1024 {
				name := fmt.Sprintf("X-Filler-%04d", i)
				rw.Header().Set(name, strings.Repeat("x", 1024-len(name+": \r\n")))
			}
			io.WriteString(rw, "ok")
			return true
		}
		// The status line, the date and the length take a part of it too.
		rec := w.do("GET", host, fmt.Sprintf("/?size=%d", c.bound-1024), nil, "")
		if rec.Code != 200 || rec.Body.String() != "ok" || len(rec.Header().Get("X-Filler-0000")) < 1000 {
			t.Errorf("set to %d: an answer with less than %d bytes of headers: %d %s", c.set, c.bound, rec.Code, rec.Body)
		}
		if rec = w.do("GET", host, fmt.Sprintf("/?size=%d", c.bound+1024), nil, ""); rec.Code != 502 || len(rec.Header()) > 3 {
			t.Errorf("set to %d: an answer with more than %d bytes of headers: %d, %d headers", c.set, c.bound, rec.Code, len(rec.Header()))
		}
		if l := w.log.String(); !strings.Contains(l, "upstream error") || !strings.Contains(l, fmt.Sprintf("headers exceeded %d bytes", c.bound)) {
			t.Errorf("set to %d: the log doesn't say why:\n%s", c.set, l)
		}
	}
}

// An application that looks for no body in a GET leaves it on the connection,
// where its server reads the next request. No other follows there. Where a
// body is expected, or there is none, connections are kept.
func TestUnexpectedBodyIsTheLastOnItsConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var seen []string // "connection method path" of every request the upstream made out
	go func() {
		for n := 1; ; n++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for br := bufio.NewReader(c); ; {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					method, rest, _ := strings.Cut(line, " ")
					path, _, _ := strings.Cut(rest, " ")
					h, err := textproto.NewReader(br).ReadMIMEHeader()
					if err != nil {
						return
					}
					if size, _ := strconv.Atoi(h.Get("Content-Length")); method == "POST" {
						br.Discard(size)
					}
					mu.Lock()
					seen = append(seen, fmt.Sprint(n, " ", method, " ", path))
					mu.Unlock()
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(path), path)
					if h.Get("Connection") == "close" {
						return
					}
				}
			}()
		}
	}()
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Methods: []string{"GET", "POST", "DELETE"}})
	ap := netip.MustParseAddrPort(ln.Addr().String())
	w.cfg.Routes[0].TargetIP, w.cfg.Routes[0].TargetPort = ap.Addr(), ap.Port()
	w.refresh(t)
	const body = "GET /inner HTTP/1.1\r\nHost: x\r\n\r\n"
	for _, q := range []struct{ method, path, body string }{
		{"GET", "/1", ""}, {"POST", "/2", body}, {"DELETE", "/3", ""}, {"GET", "/4", body},
		{"GET", "/5", ""}, {"DELETE", "/6", body}, {"GET", "/7", ""},
	} {
		if rec := w.do(q.method, host, q.path, nil, q.body); rec.Code != 200 || rec.Body.String() != q.path {
			t.Fatalf("%s %s: %d %s", q.method, q.path, rec.Code, rec.Body)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"1 GET /1", "1 POST /2", "1 DELETE /3", "1 GET /4", "2 GET /5", "2 DELETE /6", "3 GET /7"}; !slices.Equal(seen, want) {
		t.Fatalf("the upstream made out %q, want %q", seen, want)
	}
}

// Round-7 #206: a long poll whose upstream holds back its headers until it
// has something to say is served for as long as the upstream header wait
// allows, however much longer that is than the gate's deadlines on the
// client; past it the gate gives up on the upstream. The wait used to be a
// minute, the same as those deadlines, and cut such polls at 60 s. Scaled
// down here: client deadlines of 100 ms, a header wait of 1.5 s.
func TestLongPollHoldingHeaders(t *testing.T) {
	if UpstreamHeaderTimeout < 5*time.Minute {
		t.Fatalf("default header wait %s: shorter than a long poll may hold", UpstreamHeaderTimeout)
	}
	g := New(nil, nil)
	if g.headerWait != UpstreamHeaderTimeout {
		t.Fatalf("a new gate waits %s for headers", g.headerWait)
	}
	if g.SetUpstreamHeaderTimeout(90 * time.Second); g.headerWait != 90*time.Second {
		t.Fatalf("set to 90s: %s", g.headerWait)
	}
	if g.SetUpstreamHeaderTimeout(0); g.headerWait != UpstreamHeaderTimeout {
		t.Fatalf("set to 0: %s, want the default", g.headerWait)
	}

	const host = "app.midway.test"
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
			w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
				var hold time.Duration
				switch r.URL.Path {
				case "/poll/short":
					hold = 600 * time.Millisecond
				case "/poll/long":
					hold = 10 * time.Second
				default:
					return false
				}
				select {
				case <-time.After(hold):
					io.WriteString(rw, "event")
				case <-r.Context().Done():
				}
				return true
			}
			w.g.writeIdle, w.g.readIdle, w.g.progressGrace = 100*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond
			w.g.SetUpstreamHeaderTimeout(1500 * time.Millisecond)
			// The route's transport was built with the default: build it again.
			routes := w.cfg.Routes
			w.cfg.Routes = nil
			w.refresh(t)
			w.cfg.Routes = routes
			w.refresh(t)
			w.g.mu.RLock()
			got := w.g.routes[host].up.tr.ResponseHeaderTimeout
			w.g.mu.RUnlock()
			if got != 1500*time.Millisecond {
				t.Fatalf("the route's transport waits %s for headers", got)
			}

			srv, client := w.serve(t, h2)
			resp, err := client.Do(w.request(t, srv, "GET", host, "/poll/short", nil))
			if err != nil {
				t.Fatalf("a poll answered within the header wait: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || err != nil || string(body) != "event" {
				t.Fatalf("a poll answered within the header wait: %d %q %v", resp.StatusCode, body, err)
			}

			start := time.Now()
			resp, err = client.Do(w.request(t, srv, "GET", host, "/poll/long", nil))
			took := time.Since(start)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode != http.StatusBadGateway {
					t.Fatalf("a poll past the header wait: %d", resp.StatusCode)
				}
			}
			if took < 1400*time.Millisecond || took > 5*time.Second {
				t.Fatalf("a poll past the header wait ended after %s, want about 1.5s", took)
			}
		})
	}
}
