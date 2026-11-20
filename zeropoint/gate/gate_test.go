// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

type world struct {
	g        *Gate
	upstream *httptest.Server
	key      ed25519.PrivateKey
	cfg      *api.GateConfig
	now      time.Time
}

// upstream echoes what it received as JSON.
func newWorld(t *testing.T, routes ...api.GateRoute) *world {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		json.NewEncoder(w).Encode(map[string]any{"host": r.Host, "path": r.URL.Path, "headers": r.Header, "body": len(body)})
	}))
	t.Cleanup(up.Close)
	ap := netip.MustParseAddrPort(strings.TrimPrefix(up.URL, "http://"))
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	w := &world{upstream: up, key: priv, now: time.Now()}
	for i := range routes {
		routes[i].TargetIP, routes[i].TargetPort, routes[i].UpstreamScheme = ap.Addr(), ap.Port(), "http"
		routes[i].TargetFQDN = "web.cloud.subspace.test"
		if routes[i].ID == "" {
			routes[i].ID = routes[i].Host
		}
	}
	w.cfg = &api.GateConfig{Version: 1, LeaseExpires: w.now.Add(time.Hour), GateDomain: "zeropoint.test",
		SignInURL: "https://hyperspace.test/zp/authorize", AssertionKey: pub, Routes: routes}
	w.g = New(func(context.Context) (*api.GateConfig, error) { return w.cfg, nil }, nil)
	w.g.now = func() time.Time { return w.now }
	if err := w.g.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) do(method, host, target string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+host+target, strings.NewReader(body))
	r.RemoteAddr = "203.0.113.7:51000"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	w.g.ServeHTTP(rec, r)
	return rec
}

func TestPublicRouteRules(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "mcp.zeropoint.test", Access: "public", Paths: []string{"/mcp"}, Methods: []string{"GET", "POST"}, BodyLimit: 100})
	ok := w.do("GET", "mcp.zeropoint.test", "/mcp/tools", nil, "")
	if ok.Code != 200 {
		t.Fatalf("allowed path: %d %s", ok.Code, ok.Body)
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"other path":   w.do("GET", "mcp.zeropoint.test", "/admin", nil, ""),
		"prefix trick": w.do("GET", "mcp.zeropoint.test", "/mcpx", nil, ""),
		"traversal":    w.do("GET", "mcp.zeropoint.test", "/mcp/../admin", nil, ""),
		"method":       w.do("DELETE", "mcp.zeropoint.test", "/mcp", nil, ""),
		"unknown host": w.do("GET", "other.zeropoint.test", "/mcp", nil, ""),
	} {
		if rec.Code != 404 {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if rec := w.do("POST", "mcp.zeropoint.test", "/mcp", nil, strings.Repeat("x", 500)); rec.Code == 200 {
		var got map[string]any
		json.Unmarshal(rec.Body.Bytes(), &got)
		if got["body"].(float64) > 100 {
			t.Fatal("body limit not enforced")
		}
	}
	if rec := w.do("GET", "zeropoint.test", "/", nil, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "zeropoint") {
		t.Fatal("apex landing")
	}
}

func TestHeaderHygiene(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	rec := w.do("GET", "app.zeropoint.test", "/", map[string]string{
		"X-Forwarded-For": "10.0.0.1", "X-Real-IP": "10.0.0.1", "Forwarded": "for=10.0.0.1",
		"Zeropoint-Client-IP": "10.0.0.1", "Zeropoint-User": "admin",
		"Cookie": "__Host-zp_session=forged; app=keep",
	}, "")
	var got struct {
		Host    string              `json:"host"`
		Headers map[string][]string `json:"headers"`
	}
	json.Unmarshal(rec.Body.Bytes(), &got)
	h := got.Headers
	if got.Host != "app.zeropoint.test" {
		t.Fatalf("Host not preserved: %q", got.Host)
	}
	if strings.Join(h["Zeropoint-Client-Ip"], "") != "203.0.113.7" || !strings.Contains(strings.Join(h["Forwarded"], ""), "for=203.0.113.7") {
		t.Fatalf("client IP not from the TCP connection: %v", h)
	}
	if h["X-Real-Ip"] != nil || h["Zeropoint-User"] != nil {
		t.Fatalf("client-sent headers leaked: %v", h)
	}
	if xff := h["X-Forwarded-For"]; xff != nil && strings.Contains(strings.Join(xff, ","), "10.0.0.1") {
		t.Fatalf("spoofed X-Forwarded-For passed: %v", xff)
	}
	if c := strings.Join(h["Cookie"], ";"); strings.Contains(c, "zp_session") || !strings.Contains(c, "app=keep") {
		t.Fatalf("cookies: %q", c)
	}
}

func TestRateAndJail(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "r.zeropoint.test", Access: "public", Paths: []string{"/ok"}, Rate: "5/s", Jail: "3/1m"})
	codes := map[int]int{}
	for i := 0; i < 8; i++ {
		codes[w.do("GET", "r.zeropoint.test", "/ok", nil, "").Code]++
	}
	if codes[429] == 0 {
		t.Fatalf("no rate limiting: %v", codes)
	}
	// Enough strikes jail the client even on allowed paths.
	w.now = w.now.Add(10 * time.Second)
	for i := 0; i < 3; i++ {
		w.do("GET", "r.zeropoint.test", "/nope", nil, "")
	}
	if rec := w.do("GET", "r.zeropoint.test", "/ok", nil, ""); rec.Code != 403 {
		t.Fatalf("jailed client served: %d", rec.Code)
	}
	w.now = w.now.Add(2 * time.Minute)
	if rec := w.do("GET", "r.zeropoint.test", "/ok", nil, ""); rec.Code != 200 {
		t.Fatalf("jail did not expire: %d", rec.Code)
	}
}

func TestLeaseAndMeshFailClosed(t *testing.T) {
	w := newWorld(t,
		api.GateRoute{Host: "p.zeropoint.test", Access: "public", Paths: []string{"/"}},
		api.GateRoute{Host: "m.zeropoint.test", Access: "mesh", Paths: []string{"/"}},
		api.GateRoute{Host: "g.zeropoint.test", Access: "public", Paths: []string{"/"}, Geo: "allow:KR"})
	if rec := w.do("GET", "g.zeropoint.test", "/", nil, ""); rec.Code != 403 {
		t.Fatalf("geo rule without data must fail closed: %d", rec.Code)
	}
	if rec := w.do("GET", "m.zeropoint.test", "/", nil, ""); rec.Code != 403 {
		t.Fatalf("mesh mode must fail closed: %d", rec.Code)
	}
	w.now = w.now.Add(2 * time.Hour)
	if rec := w.do("GET", "p.zeropoint.test", "/", nil, ""); rec.Code != 503 {
		t.Fatalf("expired lease served: %d", rec.Code)
	}
}

func TestUserAccessFlow(t *testing.T) {
	host := "cal.zeropoint.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "user", Paths: []string{"/"}})
	// API call without a session: 401. Navigation: redirect to sign-in.
	if rec := w.do("GET", host, "/events", map[string]string{"Accept": "application/json"}, ""); rec.Code != 401 {
		t.Fatalf("non-navigation: %d", rec.Code)
	}
	rec := w.do("GET", host, "/events?x=1", map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": "navigate"}, "")
	if rec.Code != 302 {
		t.Fatalf("navigation: %d", rec.Code)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	state := loc.Query().Get("state")
	if loc.Host != "hyperspace.test" || loc.Query().Get("host") != host || loc.Query().Get("return") != "/events?x=1" || state == "" {
		t.Fatalf("redirect: %s", loc)
	}
	var stateCookieVal string
	for _, c := range rec.Result().Cookies() {
		if c.Name == stateCookie {
			stateCookieVal = c.Value
		}
	}
	sign := func(aud, nonce, jti string, exp time.Duration) string {
		return api.SignAssertion(w.key, api.Assertion{Aud: aud, Sub: "u1", Name: "alice", Nonce: nonce, JTI: jti,
			IAT: w.now, EXP: w.now.Add(exp), Auth: "classical", SessionMax: w.now.Add(15 * time.Minute)})
	}
	callback := func(tok, st string) *httptest.ResponseRecorder {
		form := url.Values{"assertion": {tok}, "state": {st}, "return": {"/events?x=1"}}
		r := httptest.NewRequest("POST", "https://"+host+callbackPath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: stateCookie, Value: stateCookieVal})
		r.RemoteAddr = "203.0.113.7:1"
		rr := httptest.NewRecorder()
		w.g.ServeHTTP(rr, r)
		return rr
	}
	// Wrong audience, wrong state, expired: all refused.
	if rr := callback(sign("other.zeropoint.test", state, "j0", 30*time.Second), state); rr.Code != 403 {
		t.Fatalf("wrong audience: %d", rr.Code)
	}
	if rr := callback(sign(host, state, "j1", 30*time.Second), "forged-state"); rr.Code != 403 {
		t.Fatalf("state mismatch: %d", rr.Code)
	}
	if rr := callback(sign(host, state, "j2", 2*time.Minute), state); rr.Code != 403 {
		t.Fatalf("over-long assertion: %d", rr.Code)
	}
	// Good assertion: session cookie and a same-origin redirect.
	tok := sign(host, state, "j3", 30*time.Second)
	rr := callback(tok, state)
	if rr.Code != 303 || rr.Header().Get("Location") != "/events?x=1" {
		t.Fatalf("callback: %d %s", rr.Code, rr.Body)
	}
	var sess *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookie {
			sess = c
		}
	}
	if sess == nil || !sess.Secure || !sess.HttpOnly {
		t.Fatal("session cookie missing or weak")
	}
	// Replay of the same assertion: refused.
	if rr := callback(tok, state); rr.Code != 403 {
		t.Fatalf("replayed assertion: %d", rr.Code)
	}
	// With the session: proxied, and the upstream learns the user.
	r := httptest.NewRequest("GET", "https://"+host+"/events", nil)
	r.AddCookie(sess)
	r.RemoteAddr = "203.0.113.7:2"
	out := httptest.NewRecorder()
	w.g.ServeHTTP(out, r)
	if out.Code != 200 || !strings.Contains(out.Body.String(), `"Zeropoint-User":["alice"]`) {
		t.Fatalf("with session: %d %s", out.Code, out.Body)
	}
	// The session is bound to this route and expires.
	w.now = w.now.Add(16 * time.Minute)
	out = httptest.NewRecorder()
	w.g.ServeHTTP(out, r)
	if out.Code == 200 {
		t.Fatal("expired session accepted")
	}
	_ = strconv.Itoa
}
