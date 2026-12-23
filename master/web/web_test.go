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
	"sync"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/store"
	"github.com/team-mirae/subspace/master/web"
)

type harness struct {
	t      *testing.T
	srv    *httptest.Server
	ws     *web.Server
	origin string
	a      *auth.Service
	client *http.Client
	logs   *logBuffer        // what the web server logs (newHarness)
	key    *webauthntest.Key // the key this browser last signed in with
}

// logBuffer is a log sink several goroutines write to.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	s, _, err := store.Open(t.TempDir(), db.Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d := validate.Deployment{ControlHost: "master.example.com", RPID: "master.example.com", MeshDomain: "subspace.example.com",
		GateDomain: "midway.example.com", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	if _, err := db.Init(s, store.Actor{Host: "test"}, d, "admin", db.HardwareKeysWarn); err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, logs: &logBuffer{}}
	// httptest.NewTLSServer: the session cookie is Secure.
	var handler http.Handler
	h.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(h.srv.Close)
	h.origin = h.srv.URL
	he, _ := hostenv.FromVars(nil)
	h.a = auth.New(s, &webauthn.Config{RPID: "127.0.0.1", Origin: h.origin, RequireUV: true}, he, h.origin)
	ws, err := web.New(h.a, h.origin, slog.New(slog.NewTextHandler(h.logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	handler, h.ws = ws, ws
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

// signUp registers admin's first key through a link and signs in with it.
func (h *harness) signUp(k *webauthntest.Key, nickname string) {
	h.t.Helper()
	h.signUpAs("admin", k, nickname)
}

// another returns the same server seen from another browser (its own
// cookies), signed in as a new user with key k.
func (h *harness) another(username string, k *webauthntest.Key) *harness {
	h.t.Helper()
	if err := h.a.Store.Update(store.Actor{Host: "test"}, "user.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: username, Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: tx.Now()})
	}); err != nil {
		h.t.Fatal(err)
	}
	o := *h
	jar, _ := cookiejar.New(nil)
	c := *h.client
	c.Jar = jar
	o.client = &c
	o.signUpAs(username, k, "")
	return &o
}

func (h *harness) signUpAs(username string, k *webauthntest.Key, nickname string) {
	h.t.Helper()
	link, _, err := h.a.NewRegistrationLink(store.Actor{Host: "test"}, username, 0)
	if err != nil {
		h.t.Fatal(err)
	}
	tok := link[strings.LastIndex(link, "/")+1:]
	_, out := h.post("/api/register/begin", map[string]string{"token": tok}, nil)
	pk := out["publicKey"].(map[string]any)
	cd, ao := k.Create(unb64(pk["challenge"].(string)), unb64(pk["user"].(map[string]any)["id"].(string)))
	if resp, out := h.post("/api/register/finish", map[string]any{
		"token": tok, "ceremony": out["ceremony"], "nickname": nickname,
		"credential": map[string]any{"rawId": b64(k.CredentialID), "type": "public-key",
			"response": map[string]string{"clientDataJSON": b64(cd), "attestationObject": b64(ao)}},
	}, nil); resp.StatusCode != 200 {
		h.t.Fatalf("register: %d %v", resp.StatusCode, out)
	}
	h.signInAs(username, k)
}

func (h *harness) signIn(k *webauthntest.Key) { h.t.Helper(); h.signInAs("admin", k) }

func (h *harness) signInAs(username string, k *webauthntest.Key) {
	h.t.Helper()
	h.key = k
	_, out := h.post("/api/login/begin", map[string]string{"username": username}, nil)
	cd, ad, sig := k.Get(unb64(out["publicKey"].(map[string]any)["challenge"].(string)))
	if resp, out := h.post("/api/login/finish", map[string]any{
		"ceremony": out["ceremony"],
		"credential": map[string]any{"rawId": b64(k.CredentialID), "type": "public-key",
			"response": map[string]string{"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig)}},
	}, nil); resp.StatusCode != 200 {
		h.t.Fatalf("sign in: %d %v", resp.StatusCode, out)
	}
}

func (h *harness) addKey(k *webauthntest.Key, nickname string) string {
	h.t.Helper()
	_, out := h.post("/api/keys/begin", map[string]any{}, nil)
	pk := out["publicKey"].(map[string]any)
	cd, ao := k.Create(unb64(pk["challenge"].(string)), unb64(pk["user"].(map[string]any)["id"].(string)))
	resp, out := h.post("/api/keys/finish", map[string]any{
		"ceremony": out["ceremony"], "nickname": nickname, "approval": h.approval(out["approval"].(map[string]any)),
		"credential": map[string]any{"rawId": b64(k.CredentialID), "type": "public-key",
			"response": map[string]string{"clientDataJSON": b64(cd), "attestationObject": b64(ao)}},
	}, nil)
	if resp.StatusCode != 200 {
		h.t.Fatalf("add key: %d %v", resp.StatusCode, out)
	}
	return out["credential"].(string)
}

// approval is the key assertion, by the key this browser signed in with,
// for the ceremony a begin call answered (as the page sends it).
func (h *harness) approval(begin map[string]any) map[string]any {
	h.t.Helper()
	if begin["publicKey"] == nil {
		return map[string]any{}
	}
	return map[string]any{"ceremony": begin["ceremony"], "credential": assert(h.key, begin)}
}

// removeKey removes key id as the account page does: an assertion made
// for removing it, then the removal.
func (h *harness) removeKey(id string) (*http.Response, map[string]any) {
	h.t.Helper()
	_, begin := h.post("/api/keys/remove/begin", map[string]string{"id": id}, nil)
	in := h.approval(begin)
	in["id"] = id
	return h.post("/api/keys/remove", in, nil)
}

// approveDevice approves the enrollment under code as the device page
// does: an assertion made for that request, then the approval.
func (h *harness) approveDevice(code string) (*http.Response, map[string]any) {
	h.t.Helper()
	_, begin := h.post("/api/device/approve/begin", map[string]string{"code": code}, nil)
	in := h.approval(begin)
	in["code"] = code
	return h.post("/api/device/approve", in, nil)
}

// keyIDs lists the key ids in the account page's keys table, in order.
func keyIDs(body string) []string {
	var ids []string
	for _, part := range strings.Split(body, `data-key-id="`)[1:] {
		ids = append(ids, part[:strings.IndexByte(part, '"')])
	}
	return ids
}

func TestKeyManagementOverHTTP(t *testing.T) {
	h := newHarness(t)
	k1, k2 := webauthntest.New("127.0.0.1", h.origin, false), webauthntest.New("127.0.0.1", h.origin, false)
	h.signUp(k1, "primary")
	id2 := h.addKey(k2, "backup")
	_, body := h.get("/home")
	ids := keyIDs(body)
	if len(ids) != 2 || ids[1] != id2 {
		t.Fatalf("keys table: %v", ids)
	}
	id1 := ids[0]

	// Rename.
	if resp, out := h.post("/api/keys/rename", map[string]string{"id": id2, "nickname": " blue <key> "}, nil); resp.StatusCode != 200 || out["label"] != "blue <key>" {
		t.Fatalf("rename: %d %v", resp.StatusCode, out)
	}
	if _, body := h.get("/home"); !strings.Contains(body, `<span class="key-name">blue &lt;key&gt;</span>`) {
		t.Fatal("renamed key not shown (escaped)")
	}
	if resp, out := h.post("/api/keys/rename", map[string]string{"id": id2, "nickname": "a\nb"}, nil); resp.StatusCode != 400 || out["error"] != auth.ErrBadNickname.Error() {
		t.Fatalf("bad nickname: %d %v", resp.StatusCode, out)
	}
	if resp, _ := h.post("/api/keys/rename", map[string]string{"id": "nope", "nickname": "x"}, nil); resp.StatusCode != 404 {
		t.Fatalf("rename unknown key: %d", resp.StatusCode)
	}

	// Reorder.
	if resp, out := h.post("/api/keys/reorder", map[string]any{"ids": []string{id2, id1}}, nil); resp.StatusCode != 200 {
		t.Fatalf("reorder: %d %v", resp.StatusCode, out)
	}
	if _, body := h.get("/home"); strings.Join(keyIDs(body), ",") != id2+","+id1 {
		t.Fatalf("order after reorder: %v", keyIDs(body))
	}
	if resp, _ := h.post("/api/keys/reorder", map[string]any{"ids": []string{id1}}, nil); resp.StatusCode != 409 {
		t.Fatalf("stale reorder: %d", resp.StatusCode)
	}

	// Remove the key this session didn't sign in with: the session goes on,
	// the key leaves the table, and the sign-in it made is labelled removed.
	h.signIn(k2)
	if resp, out := h.removeKey(id1); resp.StatusCode != 200 || out["signedOut"] != false {
		t.Fatalf("remove: %d %v", resp.StatusCode, out)
	}
	resp, body := h.get("/home")
	if resp.StatusCode != 200 || strings.Join(keyIDs(body), ",") != id2 || !strings.Contains(body, `data-testid="backup-warning"`) {
		t.Fatalf("home after removal: %d %v", resp.StatusCode, keyIDs(body))
	}
	if i := strings.Index(body, `data-testid="signins"`); i < 0 || !strings.Contains(body[i:], "<td>primary (removed)</td>") {
		t.Fatal("sign-in with the removed key isn't labelled removed")
	}
	// The last key can't be removed.
	if resp, out := h.removeKey(id2); resp.StatusCode != 409 || out["error"] != auth.ErrLastKey.Error() {
		t.Fatalf("remove last key: %d %v", resp.StatusCode, out)
	}

	// Removing the key this session signed in with ends the session.
	k3 := webauthntest.New("127.0.0.1", h.origin, false)
	id3 := h.addKey(k3, "third")
	h.signIn(k3)
	resp, out := h.removeKey(id3)
	if resp.StatusCode != 200 || out["signedOut"] != true {
		t.Fatalf("remove own key: %d %v", resp.StatusCode, out)
	}
	if resp, _ := h.get("/home"); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("session survives removal of its key")
	}
	if resp, _ := h.post("/api/keys/rename", map[string]string{"id": id2, "nickname": "x"}, nil); resp.StatusCode != 401 {
		t.Fatalf("rename without session: %d", resp.StatusCode)
	}
}
