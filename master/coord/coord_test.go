// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/routes"
	"github.com/team-mirae/subspace/master/store"
)

const rp = "master.example.com"

var host = store.Actor{Host: "host:test"}

type world struct {
	t                 *testing.T
	c                 *coord.Coordinator
	srv               *httptest.Server
	alice             model.User
	key, adminKey     *webauthntest.Key
	core, cloud, edge model.Tranche
	// storeClock is the store's clock when set (setClock); the wall clock
	// otherwise.
	storeClock *atomic.Pointer[func() time.Time]
	// clock is the coordinator's when set (setNow); the wall clock otherwise.
	clock *atomic.Pointer[func() time.Time]
	// keyOf is the key each session (by id) signed in with.
	keyOf *sync.Map
}

// setClock sets the clock of the coordinator and of its store. (setNow alone
// moves the coordinator's only: what it writes, and the certificates it
// issues, are then still dated by the wall clock.)
func (w *world) setClock(now func() time.Time) {
	w.setNow(now)
	w.storeClock.Store(&now)
}

// setNow sets the coordinator's clock. (Not by assigning w.c.Now: the
// server's goroutines read that, also after they have answered.)
func (w *world) setNow(now func() time.Time) { w.clock.Store(&now) }

func setup(t *testing.T) *world { t.Helper(); return setupWith(t, true) }

// setupWith builds a coordinator as master init does; relay=false
// leaves out the relay tranche and ticket key, as on a store from before
// milestone 8.
func setupWith(t *testing.T, relay bool) *world {
	t.Helper()
	clock := &atomic.Pointer[func() time.Time]{}
	s, _, err := store.Open(t.TempDir(), db.Schema, store.Options{Now: func() time.Time {
		if f := clock.Load(); f != nil {
			return (*f)()
		}
		return time.Now()
	}, JournalBudget: db.JournalBudget})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d := validate.Deployment{ControlHost: rp, RPID: rp, MeshDomain: "subspace.example.com", GateDomain: "midway.example.com",
		MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	if _, err := db.Init(s, host, d, "admin", db.HardwareKeysWarn); err != nil {
		t.Fatal(err)
	}
	kek, _ := ca.NewKEK(make([]byte, 32))
	if err := coord.InitPKI(s, host, kek, d, time.Now()); err != nil {
		t.Fatal(err)
	}
	authority, err := coord.LoadAuthority(s, kek)
	if err != nil {
		t.Fatal(err)
	}
	he, _ := hostenv.FromVars(nil)
	a := auth.New(s, &webauthn.Config{RPID: rp, Origin: "https://" + rp, RequireUV: true}, he, "https://"+rp)
	c := coord.New(s, a, authority, kek, d, "https://"+rp, slog.New(slog.NewTextHandler(io.Discard, nil)))
	// Tests ask for "the current map" (version 0) again and again, and are
	// never just restarted: the limits on both get their own tests.
	c.StartHold, c.ResendEvery, c.ChangeDebounce = 0, 0, 0
	w := &world{t: t, c: c, storeClock: clock, clock: &atomic.Pointer[func() time.Time]{}, keyOf: &sync.Map{}}
	c.Now = func() time.Time {
		if f := w.clock.Load(); f != nil {
			return (*f)()
		}
		return time.Now()
	}
	if relay {
		if err := c.EnsureRelay(host); err != nil {
			t.Fatal(err)
		}
	}
	for _, spec := range []coord.TrancheSpec{{Name: "core", Level: 0}, {Name: "cloud", Level: 1, Routable: true}, {Name: "edge", Level: 2, Exposed: true, Routable: true}} {
		tr, err := c.AddTranche(host, spec)
		if err != nil {
			t.Fatal(err)
		}
		switch tr.Name {
		case "core":
			w.core = tr
		case "cloud":
			w.cloud = tr
		case "edge":
			w.edge = tr
		}
	}
	w.alice = model.User{ID: db.NewID(), Username: "alice", Status: model.UserActive, Roles: []string{model.RoleUser},
		EnrollTranches: []string{w.core.ID, w.cloud.ID, w.edge.ID}, CreatedAt: time.Now()}
	s.Update(host, "user.add", func(tx *store.Tx) error { return store.Insert(tx, db.Users, w.alice) })

	// Alice registers a security key.
	w.key = w.registerKey("alice")

	mux := routes.New()
	c.Register(mux)
	w.srv = httptest.NewUnstartedServer(testRemote(mux))
	w.srv.TLS = &tls.Config{}
	c.TLSClientAuth(w.srv.TLS)
	w.srv.StartTLS()
	t.Cleanup(w.srv.Close)
	return w
}

// testRemote lets a test choose the address a request comes from (every
// test client is on 127.0.0.1): the Test-Remote-Addr header replaces it.
func testRemote(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Test-Remote-Addr"); a != "" {
			r.RemoteAddr = a
		}
		h.ServeHTTP(w, r)
	})
}

type fromAddr struct {
	rt   http.RoundTripper
	addr string
}

func (f fromAddr) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Test-Remote-Addr", f.addr)
	return f.rt.RoundTrip(r)
}

// from makes the coordinator see n's requests come from addr (ip:port),
// as if n were behind that public address.
func (w *world) from(n *node, addr string) {
	rt := n.client.Transport
	if f, ok := rt.(fromAddr); ok {
		rt = f.rt // moved: the new address in place of the old one
	}
	n.client = &http.Client{Transport: fromAddr{rt, addr}, Timeout: n.client.Timeout}
}

// restart stands for a restart of the coordinator: a new one on the same
// store, with nothing of what the old one kept in memory, served at a new
// address. Nodes keep their certificates and clients.
func (w *world) restart() *world {
	w.t.Helper()
	c := coord.New(w.c.Store, w.c.Auth, w.c.CA, w.c.KEK, w.c.Deploy, w.c.Origin, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.Now, c.LongPoll, c.ReleaseDir, c.ReleaseKeys = w.c.Now, w.c.LongPoll, w.c.ReleaseDir, w.c.ReleaseKeys
	c.StartHold, c.ResendEvery, c.ChangeDebounce = 0, 0, 0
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

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func unb64(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return b
}

// registerKey registers a new security key for a user.
func (w *world) registerKey(username string) *webauthntest.Key {
	w.t.Helper()
	a := w.c.Auth
	key := webauthntest.New(rp, "https://"+rp, false)
	link, _, err := a.NewRegistrationLink(host, username, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	tok := link[strings.LastIndex(link, "/")+1:]
	id, opts, _ := a.BeginRegistration(tok)
	cd, ao := key.Create(unb64(opts.Challenge), unb64(opts.User.ID))
	var rr auth.RegistrationResponse
	rr.RawID, rr.Type = b64(key.CredentialID), "public-key"
	rr.Response.ClientDataJSON, rr.Response.AttestationObject = b64(cd), b64(ao)
	if _, err := a.FinishRegistration(tok, id, rr, "k"); err != nil {
		w.t.Fatal(err)
	}
	return key
}

// session signs alice in (a fresh session, as on the approval page).
func (w *world) session() (model.Session, model.User) { return w.sessionAs("alice", w.key) }

func (w *world) sessionAs(username string, key *webauthntest.Key) (model.Session, model.User) {
	w.t.Helper()
	id, opts, _ := w.c.Auth.BeginLogin(username)
	cd, ad, sig := key.Get(unb64(opts.Challenge))
	var r auth.AssertionResponse
	r.RawID, r.Type = b64(key.CredentialID), "public-key"
	r.Response.ClientDataJSON, r.Response.AuthenticatorData, r.Response.Signature = b64(cd), b64(ad), b64(sig)
	_, sess, u, err := w.c.Auth.FinishLogin(id, r)
	if err != nil {
		w.t.Fatal(err)
	}
	w.keyOf.Store(sess.ID, key)
	return sess, u
}

// approve approves the enrollment waiting under code as the user would
// on the approval page: a key assertion made for that request, by the key
// sess signed in with. (A code that is unknown, or approved already, is
// sent without one, as a page would after a lost answer.)
func (w *world) approve(sess model.Session, u model.User, code string) (model.Node, error) {
	var ap auth.Approval
	if id, opts, err := w.c.BeginEnrollApproval(sess, u, code); err == nil {
		k, _ := w.keyOf.Load(sess.ID)
		key := k.(*webauthntest.Key)
		cd, ad, sig := key.Get(unb64(opts.Challenge))
		ap.Ceremony = id
		ap.Assertion.RawID, ap.Assertion.Type = b64(key.CredentialID), "public-key"
		ap.Assertion.Response.ClientDataJSON, ap.Assertion.Response.AuthenticatorData, ap.Assertion.Response.Signature = b64(cd), b64(ad), b64(sig)
	}
	return w.c.ApproveEnrollment(sess, u, code, ap)
}

type node struct {
	name   string
	key    *ecdsa.PrivateKey
	result *api.EnrollResult
	client *http.Client
}

// enroll runs the whole device flow for a node (approved by alice) and
// returns an mTLS client.
func (w *world) enroll(name, tranche string) *node {
	w.t.Helper()
	return w.enrollWith(name, tranche, func(code string) error {
		sess, u := w.session()
		_, err := w.approve(sess, u, code)
		return err
	})
}

// enrollWith is enroll with a custom approval step.
func (w *world) enrollWith(name, tranche string, approve func(userCode string) error) *node {
	w.t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkix, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	wg := make([]byte, 32)
	rand.Read(wg)
	req := api.EnrollStart{Name: name, Tranche: tranche, OS: "linux", Arch: "arm64", WGPublicKey: wg,
		MLKEMStatic: newKEMKey(), IdentityKey: pkix}
	if tranche == model.RelayTrancheName {
		req.Datapath = "relay" // as the relay binary sends it
	}
	h := sha256.Sum256(req.SigningBytes())
	req.Sig, _ = ecdsa.SignASN1(rand.Reader, k, h[:])

	// Each from an address of its own: enrollment starts are limited per
	// address, and tests enroll many nodes from 127.0.0.1.
	plain := &http.Client{Transport: fromAddr{w.srv.Client().Transport, nextEnrollAddr()}}
	var start api.EnrollStartResponse
	if code := post(w.t, plain, w.srv.URL+api.PathEnrollStart, req, &start); code != 200 {
		w.t.Fatalf("enroll start: %d", code)
	}
	if code := post(w.t, plain, w.srv.URL+api.PathEnrollPoll, api.EnrollPoll{DeviceCode: start.DeviceCode}, nil); code != http.StatusAccepted {
		w.t.Fatalf("poll before approval: %d", code)
	}
	if info, ok := w.c.LookupEnrollment(strings.ToLower(strings.ReplaceAll(start.UserCode, "-", ""))); !ok || info.Name != name {
		w.t.Fatal("lookup by user code failed")
	}
	if err := approve(start.UserCode); err != nil {
		w.t.Fatal(err)
	}
	var res api.EnrollResult
	if code := post(w.t, plain, w.srv.URL+api.PathEnrollPoll, api.EnrollPoll{DeviceCode: start.DeviceCode}, &res); code != 200 {
		w.t.Fatalf("poll after approval: %d", code)
	}
	if code := post(w.t, plain, w.srv.URL+api.PathEnrollPoll, api.EnrollPoll{DeviceCode: start.DeviceCode}, nil); code != http.StatusGone {
		w.t.Fatal("enrollment result delivered twice")
	}
	return &node{name: name, key: k, result: &res, client: w.mtls(res.CertChain, k)}
}

// approveNew starts an enrollment for a node and returns what its approval
// answers, for approvals that are to be refused.
func (w *world) approveNew(name, tranche string, approve func(userCode string) error) error {
	w.t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkix, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	wg := make([]byte, 32)
	rand.Read(wg)
	req := api.EnrollStart{Name: name, Tranche: tranche, OS: "linux", Arch: "arm64", WGPublicKey: wg,
		MLKEMStatic: newKEMKey(), IdentityKey: pkix}
	h := sha256.Sum256(req.SigningBytes())
	req.Sig, _ = ecdsa.SignASN1(rand.Reader, k, h[:])
	plain := &http.Client{Transport: fromAddr{w.srv.Client().Transport, nextEnrollAddr()}}
	var start api.EnrollStartResponse
	if code := post(w.t, plain, w.srv.URL+api.PathEnrollStart, req, &start); code != 200 {
		w.t.Fatalf("enroll start: %d", code)
	}
	return approve(start.UserCode)
}

// enrollAddrs numbers the addresses enrollWith starts enrollments from.
var enrollAddrs atomic.Uint32

func nextEnrollAddr() string {
	n := enrollAddrs.Add(1)
	return fmt.Sprintf("[2001:db8:%x::1]:4000", n&0xffff)
}

// newKEMKey returns a fresh keyx static public key: enrollment takes
// only keys that parse, and no node's another's.
func newKEMKey() []byte {
	st, err := keyx.GenerateStatic([32]byte{})
	if err != nil {
		panic(err)
	}
	return st.Public()
}

func (w *world) mtls(chain [][]byte, k *ecdsa.PrivateKey) *http.Client {
	tr := w.srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: chain, PrivateKey: k}}
	return &http.Client{Transport: tr, Timeout: 70 * time.Second}
}

func post(t *testing.T, c *http.Client, url string, body, out any) int {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := c.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode == 200 {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode
}

func (w *world) sync(n *node, known uint64) (*api.NetMap, int) {
	return w.syncWith(n, api.SyncRequest{KnownVersion: known, WGPort: 51820, PQPort: 51821,
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.168.1.10:51820")}})
}

func (w *world) syncWith(n *node, req api.SyncRequest) (*api.NetMap, int) {
	var sm api.SignedNetMap
	code := post(w.t, n.client, w.srv.URL+api.PathSync, req, &sm)
	if code != 200 {
		return nil, code
	}
	m, err := sm.Verify(n.result.CoordinatorKey)
	if err != nil {
		w.t.Fatal(err)
	}
	return m, code
}

func peerNames(m *api.NetMap) string {
	var out []string
	for _, p := range m.Peers {
		out = append(out, p.Name+map[bool]string{true: "", false: "(reply-only)"}[p.MayOpen])
	}
	return strings.Join(out, ",")
}

func TestEnrollAndNetMaps(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	web := w.enroll("web1", "edge")
	if mac.result.FQDN != "mac.core.subspace.example.com" {
		t.Fatal(mac.result.FQDN)
	}
	// The approving key is recorded as both the enrollment key and the
	// most recent key, and the enrollment key can't be rewritten.
	var cred model.Credential
	w.c.Store.View(func(v *store.View) error {
		cs := store.List(v, db.Credentials)
		if len(cs) == 1 {
			cred = cs[0]
		}
		n, _ := store.Get(v, db.Nodes, mac.result.NodeID)
		if cred.ID == "" || n.EnrollCredentialID != cred.ID || n.LastCredentialID != cred.ID || n.LastCredentialAt.IsZero() {
			t.Fatalf("node key record: enroll %q last %q at %v, want %q", n.EnrollCredentialID, n.LastCredentialID, n.LastCredentialAt, cred.ID)
		}
		return nil
	})
	if err := w.c.Store.Update(host, "node.tamper", func(tx *store.Tx) error {
		n, _ := store.Get(tx, db.Nodes, mac.result.NodeID)
		n.EnrollCredentialID = "someotherkey"
		return store.Put(tx, db.Nodes, n)
	}); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("enrollment key rewritten: %v", err)
	}
	// Every sign-in's audit entry names the key used.
	w.c.Store.View(func(v *store.View) error {
		logins := 0
		for _, a := range func() []store.AuditEntry { a, _ := store.ListJournal(w.c.Store, store.Audit); return a }() {
			if a.Action == "auth.login" {
				logins++
				if a.Actor.CredentialID != cred.ID {
					t.Fatalf("sign-in audit names key %q, want %q", a.Actor.CredentialID, cred.ID)
				}
			}
		}
		if logins == 0 {
			t.Fatal("no sign-ins audited")
		}
		return nil
	})

	w.sync(mac, 0)
	vm, _ := w.sync(vps, 0)
	wm, _ := w.sync(web, 0)
	mm, _ := w.sync(mac, 0) // after every node has reported its endpoints
	// Default policy: alice reaches all her nodes, but trust flows downhill.
	if got := peerNames(mm); got != "vps,web1" && got != "web1,vps" {
		t.Fatalf("mac peers: %s", got)
	}
	for _, m := range []*api.NetMap{vm, wm} {
		var sees bool
		for _, p := range m.Peers {
			if p.NodeID == mac.result.NodeID {
				sees = true
				if p.MayOpen {
					t.Fatalf("%s may open connections to core", m.Self.Name)
				}
			}
		}
		if !sees {
			t.Fatalf("%s has no peer entry for mac: it couldn't answer mac's connections", m.Self.Name)
		}
	}
	// web (edge) sees mac only as reply-only, and can't resolve its name.
	for _, r := range wm.DNS {
		if strings.HasPrefix(r.Name, "mac.") {
			t.Fatal("edge node can resolve a core name")
		}
	}
	// vps accepts new connections from mac (inbound rule), not from web.
	var fromMac, fromWeb bool
	for _, in := range vm.Inbound {
		fromMac = fromMac || in.Peer == mac.result.NodeID
		fromWeb = fromWeb || in.Peer == web.result.NodeID
	}
	if !fromMac || fromWeb {
		t.Fatalf("vps inbound: mac=%v web=%v", fromMac, fromWeb)
	}
	// Endpoints: reported candidates plus the observed address.
	for _, p := range mm.Peers {
		if len(p.Endpoints) < 2 || p.PQPort != 51821 {
			t.Fatalf("peer %s endpoints %v", p.Name, p.Endpoints)
		}
	}
	// The map tells each node the public address it's seen from, and that
	// address is among the candidates of the peers that may connect to it
	// (same-NAT detection).
	if !vm.Self.PublicAddr.IsValid() {
		t.Fatal("netmap has no self public address")
	}
	for _, p := range mm.Peers {
		if p.Name == "vps" && !slices.ContainsFunc(p.Endpoints, func(e netip.AddrPort) bool { return e.Addr() == vm.Self.PublicAddr }) {
			t.Fatalf("vps's public address %v missing from its candidates %v", vm.Self.PublicAddr, p.Endpoints)
		}
	}

	// Long-poll: nothing new returns 204 at the deadline...
	w.c.LongPoll = 300 * time.Millisecond
	if _, code := w.sync(mac, mm.Version); code != http.StatusNoContent {
		t.Fatalf("idle long-poll: %d", code)
	}
	// ...and a change wakes a waiting poll right away.
	w.c.LongPoll = 30 * time.Second
	type res struct {
		m    *api.NetMap
		took time.Duration
	}
	done := make(chan res)
	go func() {
		start := time.Now()
		m, _ := w.sync(mac, mm.Version)
		done <- res{m, time.Since(start)}
	}()
	time.Sleep(300 * time.Millisecond)
	w.c.Store.Update(host, "node.quarantine", func(tx *store.Tx) error {
		n, _ := store.Get(tx, db.Nodes, vps.result.NodeID)
		n.Status = model.NodeQuarantined
		return store.Put(tx, db.Nodes, n)
	})
	r := <-done
	if r.m == nil || r.took > 5*time.Second || strings.Contains(peerNames(r.m), "vps") {
		t.Fatalf("woken poll: took %v, peers %v", r.took, r.m)
	}
	qm, _ := w.sync(vps, 0)
	if !qm.Quarantined || len(qm.Peers) != 0 {
		t.Fatal("quarantined node got peers")
	}
}

func TestNodeAuthAndRenew(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	// No client certificate.
	if code := post(t, w.srv.Client(), w.srv.URL+api.PathSync, api.SyncRequest{}, nil); code != http.StatusUnauthorized {
		t.Fatalf("no cert: %d", code)
	}
	// A certificate with more than half its life left isn't renewed.
	if code := post(t, mac.client, w.srv.URL+api.PathRenew, api.RenewRequest{}, nil); code != http.StatusTooManyRequests {
		t.Fatalf("early renew: %d", code)
	}
	base := time.Now().Add(4 * 24 * time.Hour)
	w.setNow(func() time.Time { return base })
	// Renew: a new serial. The old certificate is all the node holds until
	// the answer has arrived: it works until the new one is first used
	// (TestRenewAnswerLost), and a minute longer.
	var cr api.CertResponse
	if code := post(t, mac.client, w.srv.URL+api.PathRenew, api.RenewRequest{}, &cr); code != 200 {
		t.Fatalf("renew: %d", code)
	}
	old := mac.client
	if code := post(t, old, w.srv.URL+api.PathSync, api.SyncRequest{}, nil); code != http.StatusOK {
		t.Fatalf("old cert before the new one is used: %d", code)
	}
	mac.client = w.mtls(cr.CertChain, mac.key)
	if _, code := w.sync(mac, 0); code != 200 {
		t.Fatalf("new cert: %d", code)
	}
	w.setNow(func() time.Time { return base.Add(2 * time.Minute) })
	if code := post(t, old, w.srv.URL+api.PathSync, api.SyncRequest{}, nil); code != http.StatusConflict {
		t.Fatalf("old cert once the new one is in use: %d, want 409", code)
	}
	// Service certificate for its own name only.
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&sk.PublicKey)
	var sc api.CertResponse
	if code := post(t, mac.client, w.srv.URL+api.PathServiceCert, api.ServiceCertRequest{Name: "grafana", PublicKey: der}, &sc); code != 200 {
		t.Fatalf("service cert: %d", code)
	}
	leaf, _ := x509.ParseCertificate(sc.CertChain[0])
	if leaf.DNSNames[0] != "grafana.mac.core.subspace.example.com" {
		t.Fatal(leaf.DNSNames)
	}
	// Deleting the node revokes access.
	w.c.Store.Update(host, "node.delete", func(tx *store.Tx) error {
		return store.Delete(tx, db.Nodes, mac.result.NodeID)
	})
	if code := post(t, mac.client, w.srv.URL+api.PathSync, api.SyncRequest{}, nil); code != http.StatusUnauthorized {
		t.Fatalf("deleted node: %d", code)
	}
}

func TestEnrollmentRules(t *testing.T) {
	w := setup(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkix, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	base := api.EnrollStart{Name: "box1", Tranche: "core", OS: "linux", Arch: "amd64", WGPublicKey: make([]byte, 32), MLKEMStatic: newKEMKey(), IdentityKey: pkix}
	sign := func(r api.EnrollStart) api.EnrollStart {
		h := sha256.Sum256(r.SigningBytes())
		r.Sig, _ = ecdsa.SignASN1(rand.Reader, k, h[:])
		return r
	}
	if _, err := w.c.StartEnrollment(base, "x"); err == nil {
		t.Fatal("unsigned request accepted")
	}
	forged := sign(base)
	forged.Name = "other" // signature no longer covers the request
	if _, err := w.c.StartEnrollment(forged, "x"); err == nil {
		t.Fatal("tampered request accepted")
	}
	bad := base
	bad.Tranche = "No Such Tranche"
	if _, err := w.c.StartEnrollment(sign(bad), "x"); err == nil {
		t.Fatal("a tranche that isn't a name was accepted")
	}
	// What the node says about itself is printed by node list: no
	// terminal escapes or other junk.
	for _, f := range []func(*api.EnrollStart){
		func(r *api.EnrollStart) { r.OS = "linux\x1b[2J" },
		func(r *api.EnrollStart) { r.Arch = "" },
		func(r *api.EnrollStart) { r.Arch = "amd64 (trust me)" },
		func(r *api.EnrollStart) { r.Datapath = "magic" },
		func(r *api.EnrollStart) { r.ClientVersion = "1.0\n" },
	} {
		r := base
		f(&r)
		if _, err := w.c.StartEnrollment(sign(r), "x"); err == nil {
			t.Fatalf("bad platform fields accepted: %+v", r)
		}
	}
	// A session alone, however fresh, approves nothing, and nor does an
	// assertion made for another request (round-8 #210).
	resp, err := w.c.StartEnrollment(sign(base), "x")
	if err != nil {
		t.Fatal(err)
	}
	sess, u := w.session()
	if _, err := w.c.ApproveEnrollment(sess, u, resp.UserCode, auth.Approval{}); !errors.Is(err, auth.ErrApprovalNeeded) {
		t.Fatalf("a fresh session approved an enrollment: %v", err)
	}
	other := base
	other.Name = "other"
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other.IdentityKey, _ = x509.MarshalPKIXPublicKey(&k2.PublicKey)
	h := sha256.Sum256(other.SigningBytes())
	other.Sig, _ = ecdsa.SignASN1(rand.Reader, k2, h[:])
	resp2, err := w.c.StartEnrollment(other, "x")
	if err != nil {
		t.Fatal(err)
	}
	id, opts, err := w.c.BeginEnrollApproval(sess, u, resp2.UserCode)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sig := w.key.Get(unb64(opts.Challenge))
	ap := auth.Approval{Ceremony: id}
	ap.Assertion.RawID, ap.Assertion.Type = b64(w.key.CredentialID), "public-key"
	ap.Assertion.Response.ClientDataJSON, ap.Assertion.Response.AuthenticatorData, ap.Assertion.Response.Signature = b64(cd), b64(ad), b64(sig)
	if _, err := w.c.ApproveEnrollment(sess, u, resp.UserCode, ap); !errors.Is(err, auth.ErrBoundMismatch) {
		t.Fatalf("an assertion made for one request approved another: %v", err)
	}
	if _, ok := w.c.LookupEnrollment(resp.UserCode); !ok {
		t.Fatal("a refused approval left the request held")
	}
	// A session past the step-up window approves with its assertion.
	sess.IssuedAt = sess.IssuedAt.Add(-auth.StepUpWindow - time.Second)
	if n, err := w.approve(sess, u, resp2.UserCode); err != nil || n.Name != "other" {
		t.Fatalf("approval with an assertion made for it: %v", err)
	}
	// Tranche outside the user's enroll_tranches.
	w.c.Store.Update(host, "user.tranches", func(tx *store.Tx) error {
		u, _ := store.Get(tx, db.Users, w.alice.ID)
		u.EnrollTranches = []string{w.cloud.ID}
		return store.Put(tx, db.Users, u)
	})
	sess, u = w.session()
	if _, err := w.approve(sess, u, resp.UserCode); err == nil || !strings.Contains(err.Error(), "may not enroll") {
		t.Fatalf("enroll outside allowed tranches: %v", err)
	}
	// Denied requests report denial to the node.
	w.c.DenyEnrollment(resp.UserCode)
	if _, err := w.c.PollEnrollment(resp.DeviceCode); err != coord.ErrEnrollDenied {
		t.Fatalf("denied: %v", err)
	}
}

// Enrollment doesn't tell which tranches and node names exist (finding #85).
// Starting one is unauthenticated: it answers alike for a tranche that
// exists and one that doesn't. Approving one is any signed-in member's: a
// tranche that doesn't exist, one the member may not enroll into and a name
// that another user's node holds get one answer.
func TestEnrollmentDoesNotEnumerate(t *testing.T) {
	w := setup(t)
	bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser},
		EnrollTranches: []string{w.edge.ID}, CreatedAt: time.Now()}
	w.c.Store.Update(host, "user.add", func(tx *store.Tx) error { return store.Insert(tx, db.Users, bob) })
	bobKey := w.registerKey("bob")
	w.enroll("mac", "core") // alice's

	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkix, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	start := func(name, tranche string) (api.EnrollStartResponse, int) {
		wg := make([]byte, 32)
		rand.Read(wg)
		req := api.EnrollStart{Name: name, Tranche: tranche, OS: "linux", Arch: "arm64", WGPublicKey: wg,
			MLKEMStatic: newKEMKey(), IdentityKey: pkix}
		h := sha256.Sum256(req.SigningBytes())
		req.Sig, _ = ecdsa.SignASN1(rand.Reader, k, h[:])
		var resp api.EnrollStartResponse
		code := post(t, &http.Client{Transport: fromAddr{w.srv.Client().Transport, nextEnrollAddr()}}, w.srv.URL+api.PathEnrollStart, req, &resp)
		return resp, code
	}
	approve := func(code string) error {
		sess, u := w.sessionAs("bob", bobKey)
		_, err := w.approve(sess, u, code)
		return err
	}
	// The refusal with the names the request itself carried taken out.
	shape := func(err error, name, tranche string) string {
		if err == nil {
			return "approved"
		}
		return strings.NewReplacer(`"`+name+`"`, "NAME", `"`+tranche+`"`, "TRANCHE").Replace(err.Error())
	}
	var shapes []string
	for _, c := range []struct{ what, name, tranche string }{
		{"a tranche that doesn't exist", "box1", "nosuch"},
		{"a tranche bob may not enroll into", "box2", "core"},
		{"a name another user's node holds", "mac", "edge"},
	} {
		resp, code := start(c.name, c.tranche)
		if code != http.StatusOK || resp.UserCode == "" {
			t.Fatalf("starting an enrollment for %s: %d (an unauthenticated caller can tell it from one that would work)", c.what, code)
		}
		s := shape(approve(resp.UserCode), c.name, c.tranche)
		if s == "approved" {
			t.Fatalf("%s: approved", c.what)
		}
		for _, leak := range []string{"already exists", "no tranche", "unknown"} {
			if strings.Contains(s, leak) {
				t.Errorf("%s: the refusal says %q: %s", c.what, leak, s)
			}
		}
		shapes = append(shapes, s)
	}
	if shapes[0] != shapes[1] || shapes[1] != shapes[2] {
		t.Fatalf("three different refusals:\n%s\n%s\n%s", shapes[0], shapes[1], shapes[2])
	}
	// What works still works, and a user is told when the name is taken by
	// a node of their own.
	resp, _ := start("box1", "edge")
	if err := approve(resp.UserCode); err != nil {
		t.Fatalf("bob enrolling into edge: %v", err)
	}
	resp, _ = start("box1", "edge")
	if err := approve(resp.UserCode); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("bob re-using his own node's name: %v", err)
	}
}

// A page on another site can't start an enrollment through a visitor's
// browser; devices (no Origin header) and the coordinator's own pages can.
func TestEnrollStartRefusesCrossSite(t *testing.T) {
	w := setup(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkix, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	for origin, want := range map[string]int{"": 200, "https://" + rp: 200, "https://evil.example": 403, "null": 403, "https://" + rp + ".evil.example": 403} {
		// Signed anew each time: the same signature twice is a copy.
		req := signed(k, api.EnrollStart{Name: "box1", Tranche: "core", OS: "linux", Arch: "amd64", WGPublicKey: make([]byte, 32),
			MLKEMStatic: newKEMKey(), IdentityKey: pkix})
		body, _ := json.Marshal(req)
		hr, _ := http.NewRequest("POST", w.srv.URL+api.PathEnrollStart, bytes.NewReader(body))
		hr.Header.Set("Content-Type", "text/plain") // what a cross-site form or fetch can send without a preflight
		if origin != "" {
			hr.Header.Set("Origin", origin)
		}
		resp, err := w.srv.Client().Do(hr)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("enroll/start with Origin %q: %d, want %d", origin, resp.StatusCode, want)
		}
	}
}

func TestPolicyDrivesVisibility(t *testing.T) {
	w := setup(t)
	vps := w.enroll("vps", "cloud")
	web := w.enroll("web1", "edge")
	// Replace the default with a rule granting only tcp/443 on edge nodes.
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + w.alice.ID, To: "tranche:" + w.edge.ID, Ports: []model.PortRange{{Proto: "tcp", From: 443, To: 443}}},
		}}})
	})
	vm, _ := w.sync(vps, 0)
	if len(vm.Peers) != 1 || vm.Peers[0].Name != "web1" || len(vm.Peers[0].Ports) != 1 || vm.Peers[0].Ports[0].From != 443 {
		t.Fatalf("vps peers: %+v", vm.Peers)
	}
	wm, _ := w.sync(web, 0)
	if len(wm.Inbound) != 1 || wm.Inbound[0].Ports[0].From != 443 {
		t.Fatalf("web inbound: %+v", wm.Inbound)
	}
}

func TestRotation(t *testing.T) {
	w := setup(t)
	w.setNow(func() time.Time { return time.Now().Add(ca.IntermediateLifetime - ca.RotateBefore + time.Hour) })
	r, err := w.c.RotateIntermediates(host)
	if err != nil || len(r) != 4 { // core, cloud, edge and relay
		t.Fatalf("rotated %v: %v", r, err)
	}
	if r, _ := w.c.RotateIntermediates(host); len(r) != 0 {
		t.Fatal("rotated twice")
	}
}

// A node's managed sshd port is reported, published to peers, opened in the
// filter wherever tcp/22 is granted (and only there), and returned with SSH
// certificates so subspace ssh connects to it.
func TestManagedSSHPort(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	web := w.enroll("web1", "edge")
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + w.alice.ID, To: "tranche:" + w.cloud.ID, Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}, SSHAs: []string{"alice"}},
			{From: "user:" + w.alice.ID, To: "tranche:" + w.edge.ID, Ports: []model.PortRange{{Proto: "tcp", From: 443, To: 443}}},
		}}})
	})
	report := func(n *node, port uint16) {
		w.syncWith(n, api.SyncRequest{WGPort: 51820, PQPort: 51821, SSHPort: port,
			Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.168.1.10:51820")}})
	}
	report(vps, 41822)
	report(web, 41822)
	mm, _ := w.sync(mac, 0)
	for _, p := range mm.Peers {
		has := func(port uint16) bool {
			return slices.ContainsFunc(p.Ports, func(r model.PortRange) bool { return r.Proto == "tcp" && r.From <= port && port <= r.To })
		}
		switch p.Name {
		case "vps":
			if p.SSHPort != 41822 || !has(22) || !has(41822) {
				t.Fatalf("vps: ssh port %d, ports %+v", p.SSHPort, p.Ports)
			}
		case "web1": // tcp/22 isn't granted, so the sshd port isn't either
			if has(41822) || has(22) {
				t.Fatalf("web: ports %+v", p.Ports)
			}
		}
	}
	vm, _ := w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, SSHPort: 41822})
	var inbound bool
	for _, r := range vm.Inbound {
		if r.Peer == mac.result.NodeID {
			inbound = slices.ContainsFunc(r.Ports, func(pr model.PortRange) bool { return pr.Proto == "tcp" && pr.From <= 41822 && 41822 <= pr.To })
		}
	}
	if !inbound {
		t.Fatalf("vps inbound doesn't open its sshd port to mac: %+v", vm.Inbound)
	}

	sshCert := func() (api.SSHCertResponse, int) {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
		var r api.SSHCertResponse
		code := post(t, mac.client, w.srv.URL+api.PathSSHCert, api.SSHCertRequest{Target: "vps", Principal: "alice", PublicKey: line}, &r)
		return r, code
	}
	if r, code := sshCert(); code != 200 || r.Port != 41822 || r.Certificate == "" {
		t.Fatalf("ssh cert: %d port %d", code, r.Port)
	}
	// sshd stopped: no port, so subspace ssh falls back to 22.
	report(vps, 0)
	if r, code := sshCert(); code != 200 || r.Port != 0 {
		t.Fatalf("ssh cert after sshd stopped: %d port %d", code, r.Port)
	}
}

// A name freed by deleting its node can be enrolled again, also by a
// request that was already waiting while the name was held. Either way the
// coordinator certifies the key that request proved it holds and records
// that request's WireGuard and ML-KEM keys in a new node record: nothing of
// the deleted node is reused. (On 2026-11-26 macbook-neo re-enrolled under
// its old name and got a certificate that wasn't for its identity key; this
// is the coordinator's half of that flow. The stale key came from the
// client: client/daemon TestLogoutEndsPendingEnrollment.)
func TestReenrollSameName(t *testing.T) {
	w := setup(t)
	old := w.enroll("laptop", "core")
	if _, code := w.sync(old, 0); code != 200 {
		t.Fatalf("first node's sync: %d", code)
	}

	// A second device asks for the same name.
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkix, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	wg, kem := make([]byte, 32), newKEMKey()
	rand.Read(wg)
	req := api.EnrollStart{Name: "laptop", Tranche: "core", OS: "darwin", Arch: "arm64", WGPublicKey: wg, MLKEMStatic: kem, IdentityKey: pkix}
	h := sha256.Sum256(req.SigningBytes())
	req.Sig, _ = ecdsa.SignASN1(rand.Reader, k, h[:])
	plain := w.srv.Client()
	var start api.EnrollStartResponse
	if code := post(t, plain, w.srv.URL+api.PathEnrollStart, req, &start); code != 200 {
		t.Fatalf("enroll start: %d", code)
	}
	approve := func() (model.Node, error) {
		sess, u := w.session()
		return w.approve(sess, u, start.UserCode)
	}
	// While a node holds the name, it can't be approved ...
	if _, err := approve(); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("approval while the name is held: %v", err)
	}
	// ... until that node is deleted (master node delete) ...
	if err := w.c.Store.Update(host, "node.delete", func(tx *store.Tx) error {
		n := store.Filter(tx, db.Nodes, func(n *model.Node) bool { return n.Name == "laptop" })[0]
		if err := coord.RetireNodeCerts(tx, n); err != nil {
			return err
		}
		return store.Delete(tx, db.Nodes, n.ID)
	}); err != nil {
		t.Fatal(err)
	}
	if _, code := w.sync(old, 0); code != http.StatusUnauthorized {
		t.Fatalf("deleted node's sync: %d, want 401", code)
	}
	// ... and then the same request goes through.
	if _, err := approve(); err != nil {
		t.Fatalf("approval after the name was freed: %v", err)
	}
	var res api.EnrollResult
	if code := post(t, plain, w.srv.URL+api.PathEnrollPoll, api.EnrollPoll{DeviceCode: start.DeviceCode}, &res); code != 200 {
		t.Fatalf("poll after approval: %d", code)
	}

	leaf, err := x509.ParseCertificate(res.CertChain[0])
	if err != nil {
		t.Fatal(err)
	}
	if !k.PublicKey.Equal(leaf.PublicKey) {
		t.Fatal("the certificate is not for the key the enrollment request proved")
	}
	if old.key.PublicKey.Equal(leaf.PublicKey) || res.NodeID == old.result.NodeID {
		t.Fatal("the new enrollment reused the deleted node's key or record")
	}
	var rec model.Node
	w.c.Store.View(func(v *store.View) error {
		rec, _ = store.Get(v, db.Nodes, res.NodeID)
		return nil
	})
	if !bytes.Equal(rec.WGPublicKey, wg) || !bytes.Equal(rec.MLKEMStatic, kem) || rec.CertSerial != leaf.SerialNumber.Text(16) {
		t.Fatal("the node record doesn't hold the new request's WireGuard key, ML-KEM key and certificate")
	}
	n := &node{name: "laptop", key: k, result: &res, client: w.mtls(res.CertChain, k)}
	m, code := w.sync(n, 0)
	if code != 200 || m.Self.NodeID != res.NodeID || m.Self.Name != "laptop" {
		t.Fatalf("re-enrolled node's sync: %d %+v", code, m)
	}
	if _, code := w.sync(old, 0); code != http.StatusUnauthorized {
		t.Fatalf("deleted node's sync after the re-enrollment: %d, want 401", code)
	}
}
