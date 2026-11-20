// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/server/auth"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/hostenv"
	"github.com/team-mirae/subspace/server/store"
	"github.com/team-mirae/subspace/server/web"
	"github.com/team-mirae/subspace/server/webauthn"
	"github.com/team-mirae/subspace/server/webauthn/webauthntest"
)

type harness struct {
	t      *testing.T
	srv    *httptest.Server
	origin string
	a      *auth.Service
	client *http.Client
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	s, _, err := store.Open(t.TempDir(), db.Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d := validate.Deployment{ControlHost: "hyperspace.teammirae.dev", RPID: "hyperspace.teammirae.dev", MeshDomain: "subspace.teammirae.dev",
		GateDomain: "zeropoint.teammirae.dev", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	if _, err := db.Init(s, store.Actor{Host: "test"}, d, "admin"); err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t}
	// httptest.NewTLSServer: the session cookie is Secure.
	var handler http.Handler
	h.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(h.srv.Close)
	h.origin = h.srv.URL
	he, _ := hostenv.FromVars(nil)
	h.a = auth.New(s, &webauthn.Config{RPID: "127.0.0.1", Origin: h.origin, RequireUV: true}, he, h.origin)
	ws, err := web.New(h.a, h.origin, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	handler = ws
	jar, _ := cookiejar.New(nil)
	h.client = h.srv.Client()
	h.client.Jar = jar
	h.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return h
}

func (h *harness) post(path string, body any, hdr map[string]string) (*http.Response, map[string]any) {
	h.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", h.srv.URL+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", h.origin)
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func (h *harness) get(path string) (*http.Response, string) {
	h.t.Helper()
	resp, err := h.client.Get(h.srv.URL + path)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func unb64(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return b
}

func TestFullFlowOverHTTP(t *testing.T) {
	h := newHarness(t)
	link, _, err := h.a.NewRegistrationLink(store.Actor{Host: "test"}, "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	tok := link[strings.LastIndex(link, "/")+1:]

	// Registration page.
	resp, body := h.get("/register/" + tok)
	if resp.StatusCode != 200 || !strings.Contains(body, `data-testid="reg-username">admin<`) {
		t.Fatalf("register page: %d", resp.StatusCode)
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("security headers missing")
	}

	k := webauthntest.New("127.0.0.1", h.origin, false)
	resp, out := h.post("/api/register/begin", map[string]string{"token": tok}, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("register begin: %d %v", resp.StatusCode, out)
	}
	pk := out["publicKey"].(map[string]any)
	if pk["authenticatorSelection"].(map[string]any)["userVerification"] != "required" {
		t.Fatal("UV must be required")
	}
	cd, ao := k.Create(unb64(pk["challenge"].(string)), unb64(pk["user"].(map[string]any)["id"].(string)))
	resp, out = h.post("/api/register/finish", map[string]any{
		"token": tok, "ceremony": out["ceremony"], "nickname": "primary",
		"credential": map[string]any{"id": b64(k.CredentialID), "rawId": b64(k.CredentialID), "type": "public-key",
			"response": map[string]string{"clientDataJSON": b64(cd), "attestationObject": b64(ao)}},
	}, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("register finish: %d %v", resp.StatusCode, out)
	}
	if resp, _ := h.get("/register/" + tok); resp.StatusCode != 404 {
		t.Fatal("used link still shows the registration page")
	}

	// Sign in.
	resp, out = h.post("/api/login/begin", map[string]string{"username": "admin"}, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("login begin: %d", resp.StatusCode)
	}
	pk = out["publicKey"].(map[string]any)
	cd, ad, sig := k.Get(unb64(pk["challenge"].(string)))
	resp, out = h.post("/api/login/finish", map[string]any{
		"ceremony": out["ceremony"],
		"credential": map[string]any{"id": b64(k.CredentialID), "rawId": b64(k.CredentialID), "type": "public-key",
			"response": map[string]string{"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig)}},
	}, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("login finish: %d %v", resp.StatusCode, out)
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == web.SessionCookie {
			cookie = c
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Fatalf("session cookie flags: %+v", cookie)
	}

	// Home page: signed in, warns about the missing backup key and shows
	// the sunset date.
	resp, body = h.get("/home")
	if resp.StatusCode != 200 || !strings.Contains(body, `data-testid="whoami">admin<`) ||
		!strings.Contains(body, `data-testid="backup-warning"`) || !strings.Contains(body, "2027-06-30") {
		t.Fatalf("home page (%d) missing content", resp.StatusCode)
	}
	// The sign-in just made is listed with the key that made it.
	if i := strings.Index(body, `data-testid="signins"`); i < 0 || !strings.Contains(body[i:], "<td>primary</td>") {
		t.Fatal("home page doesn't list the sign-in with its key")
	}
	if resp, _ := h.get("/"); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("signed-in user should be redirected from / to /home")
	}

	// Sign out.
	h.post("/api/logout", map[string]any{}, nil)
	if resp, _ := h.get("/home"); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("home still reachable after logout")
	}
}

func TestCSRFAndLimits(t *testing.T) {
	h := newHarness(t)
	for name, hdr := range map[string]map[string]string{
		"no origin":      {"Origin": ""},
		"foreign origin": {"Origin": "https://evil.example"},
		"form post":      {"Content-Type": "application/x-www-form-urlencoded"},
	} {
		if resp, _ := h.post("/api/login/begin", map[string]string{}, hdr); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
	big := map[string]string{"username": strings.Repeat("x", 70<<10)}
	if resp, _ := h.post("/api/login/begin", big, nil); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d", resp.StatusCode)
	}
	if resp, _ := h.post("/api/keys/begin", map[string]string{}, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("add key without session: %d", resp.StatusCode)
	}
	if resp, body := h.get("/register/bogus"); resp.StatusCode != 404 || !strings.Contains(body, "invalid") {
		t.Errorf("bogus link page: %d", resp.StatusCode)
	}
}
