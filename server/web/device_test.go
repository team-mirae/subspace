// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/server/auth"
	"github.com/team-mirae/subspace/server/ca"
	"github.com/team-mirae/subspace/server/coord"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/hostenv"
	"github.com/team-mirae/subspace/server/store"
	"github.com/team-mirae/subspace/server/web"
	"github.com/team-mirae/subspace/server/webauthn"
	"github.com/team-mirae/subspace/server/webauthn/webauthntest"
)

// newCoordHarness is newHarness with a coordinator (enrollment approval)
// and a "core" tranche admin may enroll into.
func newCoordHarness(t *testing.T) (*harness, *coord.Coordinator) {
	t.Helper()
	s, _, err := store.Open(t.TempDir(), db.Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	host := store.Actor{Host: "test"}
	d := validate.Deployment{ControlHost: "hyperspace.teammirae.dev", RPID: "hyperspace.teammirae.dev", MeshDomain: "subspace.teammirae.dev",
		GateDomain: "zeropoint.teammirae.dev", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	admin, err := db.Init(s, host, d, "admin")
	if err != nil {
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
	h := &harness{t: t}
	var handler http.Handler
	// As hyperspace serve sets it up: client certificates are asked for and
	// checked if given, so nodes can call the node API on the same server.
	h.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	h.srv.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: authority.RootPool()}
	h.srv.StartTLS()
	t.Cleanup(h.srv.Close)
	h.origin = h.srv.URL
	he, _ := hostenv.FromVars(nil)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h.a = auth.New(s, &webauthn.Config{RPID: "127.0.0.1", Origin: h.origin, RequireUV: true}, he, h.origin)
	c := coord.New(s, h.a, authority, kek, d, h.origin, log)
	tr, err := c.AddTranche(host, coord.TrancheSpec{Name: "core", Level: 0})
	if err != nil {
		t.Fatal(err)
	}
	s.Update(host, "user.tranches", func(tx *store.Tx) error {
		u, _ := store.Get(tx, db.Users, admin.ID)
		u.EnrollTranches = []string{tr.ID}
		return store.Put(tx, db.Users, u)
	})
	ws, err := web.New(h.a, h.origin, log, web.WithCoordinator(c))
	if err != nil {
		t.Fatal(err)
	}
	handler = ws
	jar, _ := cookiejar.New(nil)
	h.client = h.srv.Client()
	h.client.Jar = jar
	h.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return h, c
}

func startEnrollment(t *testing.T, c *coord.Coordinator, name, remote string) api.EnrollStartResponse {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkix, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	req := api.EnrollStart{Name: name, Tranche: "core", OS: "linux", Arch: "arm64", WGPublicKey: make([]byte, 32),
		MLKEMStatic: make([]byte, model.MLKEM768PublicKeySize), IdentityKey: pkix}
	rand.Read(req.WGPublicKey)
	hs := sha256.Sum256(req.SigningBytes())
	req.Sig, _ = ecdsa.SignASN1(rand.Reader, k, hs[:])
	resp, err := c.StartEnrollment(req, remote)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// Finding #20: the approval page never takes the code from the link; the
// user types it, and a request from another network is flagged.
func TestDeviceApprovalNeedsTypedCode(t *testing.T) {
	h, c := newCoordHarness(t)
	far := startEnrollment(t, c, "box", "203.0.113.9")
	if strings.Contains(far.VerificationURL, far.UserCode) || strings.Contains(far.VerificationURL, "code=") {
		t.Fatalf("verification URL carries the code: %s", far.VerificationURL)
	}
	// Signed out: back to /device after sign-in, without any code.
	resp, _ := h.get("/device?code=" + far.UserCode)
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || strings.Contains(loc, far.UserCode) || !strings.Contains(loc, "next=%2Fdevice") {
		t.Fatalf("signed-out device page: %d %q", resp.StatusCode, loc)
	}
	h.signUp(webauthntest.New("127.0.0.1", h.origin, false), "")
	// A phishing link with the code shows nothing about the request.
	resp, body := h.get("/device?code=" + far.UserCode)
	if resp.StatusCode != 200 || strings.Contains(body, far.UserCode) || strings.Contains(body, "box") || !strings.Contains(body, `id="user-code"`) {
		t.Fatalf("device page: %d, shows the linked request or no code field", resp.StatusCode)
	}
	// Typed code: details, and a warning, since the request came from
	// elsewhere.
	r, out := h.post("/api/device/lookup", map[string]string{"code": strings.ToLower(far.UserCode)}, nil)
	if r.StatusCode != 200 || out["name"] != "box" || out["code"] != far.UserCode || out["sameNetwork"] != false || out["remote"] != "203.0.113.9" {
		t.Fatalf("lookup: %d %v", r.StatusCode, out)
	}
	near := startEnrollment(t, c, "laptop", "127.0.0.1")
	if _, out := h.post("/api/device/lookup", map[string]string{"code": near.UserCode}, nil); out["sameNetwork"] != true {
		t.Fatalf("same-network request flagged: %v", out)
	}
	if r, _ := h.post("/api/device/lookup", map[string]string{"code": "BCDF-GHJK"}, nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown code: %d", r.StatusCode)
	}
	if r, out := h.post("/api/device/approve", map[string]string{"code": near.UserCode}, nil); r.StatusCode != 200 || out["node"] != "laptop" {
		t.Fatalf("approve: %d %v", r.StatusCode, out)
	}
	// Signed out, lookup is refused.
	h.client.Jar, _ = cookiejar.New(nil)
	if r, _ := h.post("/api/device/lookup", map[string]string{"code": far.UserCode}, nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("signed-out lookup: %d", r.StatusCode)
	}
}
