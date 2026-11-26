// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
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
	log      *logBuf // everything the gate logged
}

// upstream echoes what it received as JSON.
func newWorld(t *testing.T, routes ...api.GateRoute) *world {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cookies" {
			for _, c := range []string{"a=1; Domain=zeropoint.test; Path=/; Secure", "b=2; Path=/; domain=.app.zeropoint.test; HttpOnly",
				"c=3; Path=/", "__Host-zp_session=forged; Path=/; Secure", "d=4;Domain=evil.example"} {
				w.Header().Add("Set-Cookie", c)
			}
		}
		body, _ := io.ReadAll(r.Body)
		json.NewEncoder(w).Encode(map[string]any{"host": r.Host, "path": r.URL.Path, "headers": r.Header, "body": len(body)})
	}))
	t.Cleanup(up.Close)
	ap := netip.MustParseAddrPort(strings.TrimPrefix(up.URL, "http://"))
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	w := &world{upstream: up, key: priv, now: time.Now(), log: &logBuf{}}
	for i := range routes {
		routes[i].TargetIP, routes[i].TargetPort, routes[i].UpstreamScheme = ap.Addr(), ap.Port(), "http"
		routes[i].TargetFQDN = "web.cloud.subspace.test"
		if routes[i].ID == "" {
			routes[i].ID = routes[i].Host
		}
	}
	w.cfg = &api.GateConfig{Version: 1, LeaseExpires: w.now.Add(time.Hour), GateDomain: "zeropoint.test",
		SignInURL: "https://hyperspace.test/zp/authorize", AssertionKey: pub, Routes: routes}
	w.g = New(func(context.Context) (*api.GateConfig, error) { return w.cfg, nil }, slog.New(slog.NewTextHandler(w.log, nil)))
	w.g.now = func() time.Time { return w.now }
	if err := w.g.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) do(method, host, target string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	return w.doFrom("203.0.113.7:51000", method, host, target, hdr, body)
}

func (w *world) doFrom(remote, method, host, target string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+host+target, strings.NewReader(body))
	r.RemoteAddr = remote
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
		"method":       w.do("DELETE", "mcp.zeropoint.test", "/mcp", nil, ""),
		"unknown host": w.do("GET", "other.zeropoint.test", "/mcp", nil, ""),
	} {
		if rec.Code != 404 {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if rec := w.do("GET", "mcp.zeropoint.test", "/mcp/../admin", nil, ""); rec.Code != 400 {
		t.Errorf("traversal: %d", rec.Code)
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

// echo decodes the upstream's echo.
type echo struct {
	Host    string              `json:"host"`
	Path    string              `json:"path"`
	Headers map[string][]string `json:"headers"`
}

func decodeEcho(t *testing.T, rec *httptest.ResponseRecorder) echo {
	t.Helper()
	var e echo
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &e) != nil {
		t.Fatalf("not proxied: %d %s", rec.Code, rec.Body)
	}
	return e
}

// rawSend writes one raw HTTP/1.1 request to a real server running the gate.
func rawSend(t *testing.T, srv *httptest.Server, raw string) string {
	t.Helper()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, raw)
	b, _ := io.ReadAll(c)
	return string(b)
}

// Finding #14: headers that CGI/WSGI/PHP upstreams fold into the trusted
// ones, and headers named in Connection to strip ours, don't get through.
func TestSpoofedHeaders(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	e := decodeEcho(t, w.do("GET", "app.zeropoint.test", "/", map[string]string{
		"Zeropoint_User": "admin", "Zeropoint_Client_IP": "6.6.6.6", "X_Forwarded_For": "6.6.6.6",
		"X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http",
		"Connection": "Zeropoint-Client-IP, Forwarded, X-Forwarded-For",
	}, ""))
	for k, v := range e.Headers {
		if strings.Contains(k, "_") {
			t.Errorf("underscore header passed: %s=%v", k, v)
		}
		if j := strings.Join(v, ","); strings.Contains(j, "6.6.6.6") || strings.Contains(j, "evil.example") || strings.Contains(j, "admin") {
			t.Errorf("spoofed value passed in %s: %v", k, v)
		}
	}
	h := e.Headers
	if strings.Join(h["Zeropoint-Client-Ip"], "") != "203.0.113.7" || strings.Join(h["X-Forwarded-For"], "") != "203.0.113.7" ||
		strings.Join(h["X-Forwarded-Host"], "") != "app.zeropoint.test" || strings.Join(h["X-Forwarded-Proto"], "") != "https" ||
		strings.Join(h["Forwarded"], "") != "for=203.0.113.7;proto=https;host=app.zeropoint.test" {
		t.Fatalf("trusted headers wrong or stripped: %v", h)
	}
	if h["Zeropoint-User"] != nil {
		t.Fatalf("user header on a public route: %v", h["Zeropoint-User"])
	}
}

// Finding #14: Host must be exactly the route host (optionally with the
// gate's own port), and the upstream gets the route host, not the client's.
func TestHostValidation(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	do := func(host string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://app.zeropoint.test/", nil)
		r.Host = host
		r.RemoteAddr = "203.0.113.7:1"
		rec := httptest.NewRecorder()
		w.g.ServeHTTP(rec, r)
		return rec
	}
	for _, h := range []string{"app.zeropoint.test", "APP.zeropoint.test", "app.zeropoint.test:443"} {
		if e := decodeEcho(t, do(h)); e.Host != "app.zeropoint.test" || !strings.HasSuffix(strings.Join(e.Headers["Forwarded"], ""), "host=app.zeropoint.test") {
			t.Errorf("Host %q: upstream saw %q %v", h, e.Host, e.Headers["Forwarded"])
		}
	}
	for _, h := range []string{"app.zeropoint.test:1,for=6.6.6.6", "app.zeropoint.test:8443", "app.zeropoint.test:",
		"app.zeropoint.test;for=6.6.6.6", `app.zeropoint.test"`, "", "app.zeropoint.test:443:443", "[::1]:443"} {
		if rec := do(h); rec.Code != 400 {
			t.Errorf("Host %q: %d", h, rec.Code)
		}
	}
	if rec := do("app.zeropoint.test."); rec.Code != 404 {
		t.Errorf("trailing-dot Host: %d", rec.Code)
	}
	w.g.SetPort("8443")
	if rec := do("app.zeropoint.test:8443"); rec.Code != 200 {
		t.Errorf("own port: %d", rec.Code)
	}
	if rec := do("app.zeropoint.test:443"); rec.Code != 400 {
		t.Errorf("other port: %d", rec.Code)
	}
}

// Finding #14 over a real connection: the server's own parsing doesn't let
// an underscore header or a bad Host through.
func TestSpoofOverWire(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	srv := httptest.NewServer(w.g)
	t.Cleanup(srv.Close)
	got := rawSend(t, srv, "GET / HTTP/1.1\r\nHost: app.zeropoint.test\r\nZeropoint_User: admin\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(got, "HTTP/1.1 200") || strings.Contains(got, "admin") || strings.Contains(got, "Zeropoint_") {
		t.Fatalf("underscore header over the wire: %s", got)
	}
	got = rawSend(t, srv, "GET / HTTP/1.1\r\nHost: app.zeropoint.test:1,for=6.6.6.6\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(got, "HTTP/1.1 400") {
		t.Fatalf("bad Host over the wire: %s", got)
	}
}

// Finding #15: every non-canonical path form is refused before the
// allowlist; canonical ones are forwarded unchanged.
func TestNonCanonicalPaths(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "p.zeropoint.test", Access: "public", Paths: []string{"/public"}, Rate: "1000/s", Jail: "1000/1m"})
	srv := httptest.NewServer(w.g)
	t.Cleanup(srv.Close)
	send := func(target string) string {
		return rawSend(t, srv, "GET "+target+" HTTP/1.1\r\nHost: p.zeropoint.test\r\nConnection: close\r\n\r\n")
	}
	for _, p := range []string{"/public/x", "/public", "/public/", "/public/a%20b", "/public/x?q=..;%2f"} {
		if got := send(p); !strings.HasPrefix(got, "HTTP/1.1 200") {
			t.Errorf("canonical %q refused: %.80s", p, got)
		}
	}
	for _, p := range []string{
		"/public/..;/admin", "/public/..%3b/admin", "/public;x=1/a", // ';' (Tomcat/Spring path parameters)
		"/public/../admin", "/public/./x", "/public//x", "/public/x/..", // not clean
		"/public/%2e%2e/admin", "/public%2f..%2fadmin", "/public/a%2fb", "/public/%41", // RawPath (any unneeded escape)
		"/public/%252e%252e/admin", "/public/%25", // '%' after decoding (double encoding)
		`/public/..\admin`, "/public/..%5cadmin", // backslash
		"/public/%09x", "/public/%00", "/public/%7f", // control bytes
		"*",
	} {
		if got := send(p); !strings.HasPrefix(got, "HTTP/1.1 400") {
			t.Errorf("non-canonical %q: %.80s", p, got)
		}
	}
	if e := decodeEcho(t, w.do("GET", "p.zeropoint.test", "/public/a/b", nil, "")); e.Path != "/public/a/b" {
		t.Errorf("forwarded path %q", e.Path)
	}
	// Non-canonical paths count as strikes.
	w2 := newWorld(t, api.GateRoute{Host: "p.zeropoint.test", Access: "public", Paths: []string{"/public"}, Jail: "2/1m"})
	w2.do("GET", "p.zeropoint.test", "/public/./x", nil, "")
	w2.do("GET", "p.zeropoint.test", "/public//x", nil, "")
	if rec := w2.do("GET", "p.zeropoint.test", "/public/x", nil, ""); rec.Code != 403 {
		t.Errorf("non-canonical paths don't strike: %d", rec.Code)
	}
}

func TestCanonicalPathUnit(t *testing.T) {
	for raw, want := range map[string]bool{
		"/": true, "/a/b": true, "/a/b/": true, "/a%20b": true,
		"": false, "a": false, "/a//b": false, "/a/../b": false, "/..": false, "/.": false,
		"/a;b": false, "/a%3Bb": false, "/a%2Fb": false, "/a%5Cb": false, "/a%252F": false, "/a%0d%0a": false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		if got := canonicalPath(u); got != want {
			t.Errorf("canonicalPath(%q) = %v", raw, got)
		}
	}
}

// Finding #16: the post-sign-in redirect only goes to same-origin paths.
func TestCallbackReturnValidation(t *testing.T) {
	host := "cal.zeropoint.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "user", Paths: []string{"/"}, Rate: "1000/s"})
	n := 0
	callback := func(ret string) string {
		n++
		state := "st" + strconv.Itoa(n)
		tok := api.SignAssertion(w.key, api.Assertion{Aud: host, Sub: "u1", Name: "alice", Nonce: state, JTI: "j" + strconv.Itoa(n),
			IAT: w.now, EXP: w.now.Add(30 * time.Second), Auth: "classical", SessionMax: w.now.Add(15 * time.Minute)})
		form := url.Values{"assertion": {tok}, "state": {state}, "return": {ret}}
		r := httptest.NewRequest("POST", "https://"+host+callbackPath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: stateCookie, Value: state})
		r.RemoteAddr = "203.0.113.7:1"
		rr := httptest.NewRecorder()
		w.g.ServeHTTP(rr, r)
		if rr.Code != 303 {
			t.Fatalf("callback %q: %d %s", ret, rr.Code, rr.Body)
		}
		return rr.Header().Get("Location")
	}
	for _, ret := range []string{"/events?x=1", "/a/b#frag", "/%E2%9C%93"} {
		if got := callback(ret); got != ret {
			t.Errorf("good return %q became %q", ret, got)
		}
	}
	for _, ret := range []string{
		"/\t/evil.com", "/%09/evil.com", "/\n/evil.com", "/\r/evil.com", "/%0d%0a/evil.com", "/\x00/evil.com", "/\x7f/evil.com",
		"//evil.com", "/\\evil.com", "\\\\evil.com", "/%5Cevil.com", "/%2Fevil.com", "https://evil.com", "http:evil.com",
		"evil.com", "", "javascript:alert(1)", " /x", "/@evil.com\\@x",
	} {
		if got := callback(ret); got != "/" {
			t.Errorf("unsafe return %q passed as %q", ret, got)
		}
	}
}

// Low: upstream cookies become host-only, and zeropoint's own names are dropped.
func TestUpstreamCookieDomain(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	rec := w.do("GET", "app.zeropoint.test", "/cookies", nil, "")
	got := rec.Result().Header.Values("Set-Cookie")
	want := []string{"a=1; Path=/; Secure", "b=2; Path=/; HttpOnly", "c=3; Path=/", "d=4"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("Set-Cookie:\n got %q\nwant %q", got, want)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Domain != "" || strings.HasPrefix(c.Name, "__Host-zp_") {
			t.Errorf("cookie %v", c)
		}
	}
}

// Low: an IPv6 client is its /64, so rotating addresses inside it doesn't
// escape the rate limit or the jail; IPv4 stays per address.
func TestIPv6Aggregation(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "r.zeropoint.test", Access: "public", Paths: []string{"/ok"}, Rate: "3/m", Jail: "3/1m"})
	codes := map[int]int{}
	for i := range 10 {
		codes[w.doFrom("[2001:db8:1:2::"+strconv.FormatInt(int64(i+1), 16)+"]:443", "GET", "r.zeropoint.test", "/ok", nil, "").Code]++
	}
	if codes[200] != 3 {
		t.Fatalf("rotating within a /64 escaped the rate limit: %v", codes)
	}
	if rec := w.doFrom("[2001:db8:1:3::1]:443", "GET", "r.zeropoint.test", "/ok", nil, ""); rec.Code != 200 {
		t.Fatalf("another /64 limited: %d", rec.Code)
	}
	if rec := w.doFrom("[2001:db8:1:2:ffff::9]:443", "GET", "r.zeropoint.test", "/ok", nil, ""); rec.Code != 403 {
		t.Fatalf("the /64 isn't jailed after its strikes: %d", rec.Code)
	}
	if _, ok := w.g.Jailed()["2001:db8:1:2::/64"]; !ok {
		t.Fatalf("jail keys: %v", w.g.Jailed())
	}
	// The upstream still learns the exact address.
	w2 := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	e := decodeEcho(t, w2.doFrom("[2001:db8::5]:443", "GET", "app.zeropoint.test", "/", nil, ""))
	if strings.Join(e.Headers["Zeropoint-Client-Ip"], "") != "2001:db8::5" || strings.Join(e.Headers["Forwarded"], "") != `for="[2001:db8::5]";proto=https;host=app.zeropoint.test` {
		t.Fatalf("exact client address: %v", e.Headers)
	}
	for ip, want := range map[string]string{"198.51.100.1": "198.51.100.1", "::ffff:198.51.100.1": "198.51.100.1",
		"2001:db8:a:b:c:d:e:f": "2001:db8:a:b::/64"} {
		if got := clientKey(ip); got != want {
			t.Errorf("clientKey(%s) = %s", ip, got)
		}
	}
}

// Low: full tables evict the least recently used entry instead of being
// wiped, so a flood of new clients doesn't reset an active offender.
func TestLRUEviction(t *testing.T) {
	c := newLRU[int](3)
	c.put("a", 1)
	c.put("b", 2)
	c.put("c", 3)
	c.get("a") // a is now most recent
	c.put("d", 4)
	if _, ok := c.get("b"); ok {
		t.Fatal("least recently used entry not evicted")
	}
	for _, k := range []string{"a", "c", "d"} {
		if _, ok := c.get(k); !ok {
			t.Fatalf("%s evicted", k)
		}
	}
	if c.len() != 3 {
		t.Fatalf("len %d", c.len())
	}

	w := newWorld(t, api.GateRoute{Host: "r.zeropoint.test", Access: "public", Paths: []string{"/ok"}, Rate: "2/m", Jail: "1000/1m"})
	w.g.limiter.buckets = newLRU[*bucket](3)
	w.g.jail.strikes = newLRU[[]time.Time](3)
	attacker := "198.51.100.66:1"
	for range 3 {
		w.doFrom(attacker, "GET", "r.zeropoint.test", "/ok", nil, "")
	}
	for i := range 50 {
		w.doFrom("192.0.2."+strconv.Itoa(i+1)+":1", "GET", "r.zeropoint.test", "/ok", nil, "")
		// The attacker keeps hammering, so its bucket stays recent.
		if rec := w.doFrom(attacker, "GET", "r.zeropoint.test", "/ok", nil, ""); rec.Code != 429 {
			t.Fatalf("attacker's bucket reset after %d new clients: %d", i+1, rec.Code)
		}
	}
	if w.g.limiter.buckets.len() != 3 || w.g.jail.strikes.len() > 3 {
		t.Fatalf("tables grew: %d %d", w.g.limiter.buckets.len(), w.g.jail.strikes.len())
	}
}

// Low: the port-80 handler redirects only known names, never an arbitrary Host.
func TestRedirectHandler(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	h := w.g.RedirectHandler()
	do := func(host, target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://app.zeropoint.test"+target, nil)
		r.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	if rec := do("app.zeropoint.test", "/x?y=1"); rec.Code != 301 || rec.Header().Get("Location") != "https://app.zeropoint.test/x?y=1" {
		t.Fatalf("route redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := do("zeropoint.test:443", "/"); rec.Code != 301 || rec.Header().Get("Location") != "https://zeropoint.test/" {
		t.Fatalf("gate domain redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := do("evil.example", "/"); rec.Code != 404 {
		t.Fatalf("unknown host: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := do("app.zeropoint.test@evil.example", "/"); rec.Code != 400 {
		t.Fatalf("bad host: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := do("app.zeropoint.test", "//evil.example/"); rec.Code != 400 {
		t.Fatalf("scheme-relative path: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// An upstream presenting a revoked mesh certificate is refused once the
// config lists it (findings round 2: clients ignored RevokedSerials).
func TestRevokedUpstreamCert(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mesh root"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial := big.NewInt(0xbeef42)
	leafTmpl := &x509.Certificate{SerialNumber: serial, DNSNames: []string{"web.cloud.subspace.test"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	up.StartTLS()
	defer up.Close()

	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	ap := netip.MustParseAddrPort(strings.TrimPrefix(up.URL, "https://"))
	w.cfg.Routes[0].TargetIP, w.cfg.Routes[0].TargetPort, w.cfg.Routes[0].UpstreamScheme = ap.Addr(), ap.Port(), "https"
	w.cfg.MeshRoot = caDER
	if err := w.g.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec := w.do("GET", "app.zeropoint.test", "/", nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("valid upstream: %d %s", rec.Code, rec.Body)
	}
	w.cfg.RevokedSerials = []string{serial.Text(16)}
	if err := w.g.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	// New connections only (an idle keep-alive one would be reused).
	w.g.mu.RLock()
	for _, rt := range w.g.routes {
		rt.proxy.Transport.(*http.Transport).CloseIdleConnections()
	}
	w.g.mu.RUnlock()
	if rec := w.do("GET", "app.zeropoint.test", "/", nil, ""); rec.Code == http.StatusOK {
		t.Fatal("revoked upstream certificate accepted")
	}
}

// Only a WebSocket upgrade reaches the upstream as an upgrade: anything
// else (h2c above all) arrives as a plain request, so a protocol switch
// can't carry requests the gate never checks.
func TestOnlyWebSocketUpgrades(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	srv := httptest.NewServer(w.g)
	t.Cleanup(srv.Close)
	send := func(hdrs string) string {
		t.Helper()
		got := rawSend(t, srv, "GET / HTTP/1.1\r\nHost: app.zeropoint.test\r\n"+hdrs+"\r\n")
		if !strings.HasPrefix(got, "HTTP/1.1 200") {
			t.Fatalf("%q: %s", hdrs, got)
		}
		return strings.ToLower(got)
	}
	for _, hdrs := range []string{
		"Connection: Upgrade, HTTP2-Settings, close\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n",
		"Connection: upgrade, close\r\nUpgrade: websocket, h2c\r\n",
		"Connection: close\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUpgrade: h2c\r\n",
		"Connection: Upgrade, close\r\nUpgrade: TLS/1.3\r\n",
	} {
		if got := send(hdrs); strings.Contains(got, `"upgrade"`) || strings.Contains(got, "h2c") || strings.Contains(got, "http2-settings") {
			t.Errorf("%q reached the upstream as an upgrade: %s", hdrs, got)
		}
	}
	if got := send("Connection: Upgrade, close\r\nUpgrade: WebSocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"); !strings.Contains(got, `"upgrade":["websocket"]`) {
		t.Errorf("a WebSocket upgrade didn't reach the upstream: %s", got)
	}
}
