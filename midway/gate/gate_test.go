// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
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
	log      *logBuf      // everything the gate logged
	hits     atomic.Int32 // requests that reached the upstream

	// Requests for /hold... stay in the upstream until release is closed;
	// held counts the ones that arrived.
	held    atomic.Int32
	release chan struct{}
	// /big answers with far more than fits in any buffer on the way and
	// reports here how its writing ended. /sse sends one event, waits for
	// ssePause and sends another.
	bigDone  chan error
	ssePause time.Duration
	// answer, if set, gets every upstream request first and reports whether
	// it answered it.
	answer func(http.ResponseWriter, *http.Request) bool
	// fetch, if set, is the gate's configuration source instead of cfg.
	fetch func(ctx context.Context, known uint64) (*api.GateConfig, error)
}

// newWorld is a gate with the given routes, all pointing at one upstream
// that echoes what it received as JSON.
func newWorld(t *testing.T, routes ...api.GateRoute) *world {
	t.Helper()
	w := &world{now: time.Now(), log: &logBuf{}, release: make(chan struct{}), bigDone: make(chan error, 16)}
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.hits.Add(1)
		if w.answer != nil && w.answer(rw, r) {
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/hold"):
			w.held.Add(1)
			<-w.release
		case r.URL.Path == "/big":
			chunk := make([]byte, 64<<10)
			var err error
			for i := 0; i < 4096 && err == nil; i++ {
				_, err = rw.Write(chunk)
			}
			w.bigDone <- err
			return
		case r.URL.Path == "/sse":
			rw.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(rw, "data: 1\n\n")
			rw.(http.Flusher).Flush()
			time.Sleep(w.ssePause)
			io.WriteString(rw, "data: 2\n\n")
			return
		case r.URL.Path == "/early": // 103 Early Hints before the answer
			rw.Header().Set("Link", "</style.css>; rel=preload")
			rw.Header().Set("Set-Cookie", "tossed=1; Domain=midway.test")
			rw.Header().Set("Clear-Site-Data", `"cookies"`)
			rw.WriteHeader(http.StatusEarlyHints)
			rw.Header().Del("Set-Cookie")
			rw.Header().Del("Clear-Site-Data")
		}
		if r.URL.Path == "/cookies" {
			for _, c := range []string{"a=1; Domain=midway.test; Path=/; Secure", "b=2; Path=/; domain=.app.midway.test; HttpOnly",
				"c=3; Path=/", "__Host-mw_session=forged; Path=/; Secure", "d=4;Domain=evil.example"} {
				rw.Header().Add("Set-Cookie", c)
			}
		}
		body, _ := io.ReadAll(r.Body)
		json.NewEncoder(rw).Encode(map[string]any{"host": r.Host, "path": r.URL.Path, "headers": r.Header, "body": len(body)})
	}))
	t.Cleanup(up.Close)
	t.Cleanup(w.letGo)
	ap := netip.MustParseAddrPort(strings.TrimPrefix(up.URL, "http://"))
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	w.upstream, w.key = up, priv
	for i := range routes {
		routes[i].TargetIP, routes[i].TargetPort, routes[i].UpstreamScheme = ap.Addr(), ap.Port(), "http"
		routes[i].TargetFQDN = "web.cloud.subspace.test"
		if routes[i].ID == "" {
			routes[i].ID = routes[i].Host
		}
	}
	w.cfg = &api.GateConfig{Version: 1, LeaseExpires: w.now.Add(time.Hour), GateDomain: "midway.test",
		SignInURL: "https://hyperspace.test/midway/authorize", AssertionKey: pub, Routes: routes}
	w.g = New(func(ctx context.Context, known uint64) (*api.GateConfig, error) {
		if w.fetch != nil {
			return w.fetch(ctx, known)
		}
		return w.snapshot(), nil
	}, slog.New(slog.NewTextHandler(w.log, nil)))
	w.g.now = func() time.Time { return w.now }
	if err := w.g.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return w
}

// snapshot is what the source hands the gate: a copy of cfg as it is now,
// like a configuration that came over the wire. Tests change cfg and
// refresh.
func (w *world) snapshot() *api.GateConfig {
	c := *w.cfg
	c.Routes = slices.Clone(w.cfg.Routes)
	c.RevokedSerials = slices.Clone(w.cfg.RevokedSerials)
	return &c
}

// letGo releases the requests held in the upstream.
func (w *world) letGo() {
	select {
	case <-w.release:
	default:
		close(w.release)
	}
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
	w := newWorld(t, api.GateRoute{Host: "mcp.midway.test", Access: "public", Paths: []string{"/mcp"}, Methods: []string{"GET", "POST"}, BodyLimit: 100})
	ok := w.do("GET", "mcp.midway.test", "/mcp/tools", nil, "")
	if ok.Code != 200 {
		t.Fatalf("allowed path: %d %s", ok.Code, ok.Body)
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"other path":   w.do("GET", "mcp.midway.test", "/admin", nil, ""),
		"prefix trick": w.do("GET", "mcp.midway.test", "/mcpx", nil, ""),
		"method":       w.do("DELETE", "mcp.midway.test", "/mcp", nil, ""),
		"unknown host": w.do("GET", "other.midway.test", "/mcp", nil, ""),
	} {
		if rec.Code != 404 {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if rec := w.do("GET", "mcp.midway.test", "/mcp/../admin", nil, ""); rec.Code != 400 {
		t.Errorf("traversal: %d", rec.Code)
	}
	if rec := w.do("POST", "mcp.midway.test", "/mcp", nil, strings.Repeat("x", 500)); rec.Code == 200 {
		var got map[string]any
		json.Unmarshal(rec.Body.Bytes(), &got)
		if got["body"].(float64) > 100 {
			t.Fatal("body limit not enforced")
		}
	}
	if rec := w.do("GET", "midway.test", "/", nil, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "midway") {
		t.Fatal("apex landing")
	}
}

func TestHeaderHygiene(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	rec := w.do("GET", "app.midway.test", "/", map[string]string{
		"X-Forwarded-For": "10.0.0.1", "X-Real-IP": "10.0.0.1", "Forwarded": "for=10.0.0.1",
		"Midway-Client-IP": "10.0.0.1", "Midway-User": "admin",
		"Cookie": "__Host-mw_session=forged; app=keep",
	}, "")
	var got struct {
		Host    string              `json:"host"`
		Headers map[string][]string `json:"headers"`
	}
	json.Unmarshal(rec.Body.Bytes(), &got)
	h := got.Headers
	if got.Host != "app.midway.test" {
		t.Fatalf("Host not preserved: %q", got.Host)
	}
	if strings.Join(h["Midway-Client-Ip"], "") != "203.0.113.7" || !strings.Contains(strings.Join(h["Forwarded"], ""), "for=203.0.113.7") {
		t.Fatalf("client IP not from the TCP connection: %v", h)
	}
	if h["X-Real-Ip"] != nil || h["Midway-User"] != nil {
		t.Fatalf("client-sent headers leaked: %v", h)
	}
	if xff := h["X-Forwarded-For"]; xff != nil && strings.Contains(strings.Join(xff, ","), "10.0.0.1") {
		t.Fatalf("spoofed X-Forwarded-For passed: %v", xff)
	}
	if c := strings.Join(h["Cookie"], ";"); strings.Contains(c, "mw_session") || !strings.Contains(c, "app=keep") {
		t.Fatalf("cookies: %q", c)
	}
}

func TestLeaseAndMeshFailClosed(t *testing.T) {
	w := newWorld(t,
		api.GateRoute{Host: "p.midway.test", Access: "public", Paths: []string{"/"}},
		api.GateRoute{Host: "m.midway.test", Access: "mesh", Paths: []string{"/"}},
		api.GateRoute{Host: "g.midway.test", Access: "public", Paths: []string{"/"}, Geo: "allow:KR"})
	if rec := w.do("GET", "g.midway.test", "/", nil, ""); rec.Code != 403 {
		t.Fatalf("geo rule without data must fail closed: %d", rec.Code)
	}
	if rec := w.do("GET", "m.midway.test", "/", nil, ""); rec.Code != 403 {
		t.Fatalf("mesh mode must fail closed: %d", rec.Code)
	}
	w.now = w.now.Add(2 * time.Hour)
	if rec := w.do("GET", "p.midway.test", "/", nil, ""); rec.Code != 503 {
		t.Fatalf("expired lease served: %d", rec.Code)
	}
}

func TestUserAccessFlow(t *testing.T) {
	host := "cal.midway.test"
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
	if rr := callback(sign("other.midway.test", state, "j0", 30*time.Second), state); rr.Code != 403 {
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
	if out.Code != 200 || !strings.Contains(out.Body.String(), `"Midway-User":["alice"]`) {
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
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	e := decodeEcho(t, w.do("GET", "app.midway.test", "/", map[string]string{
		"Midway_User": "admin", "Midway_Client_IP": "6.6.6.6", "X_Forwarded_For": "6.6.6.6",
		"X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http",
		"Connection": "Midway-Client-IP, Forwarded, X-Forwarded-For",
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
	if strings.Join(h["Midway-Client-Ip"], "") != "203.0.113.7" || strings.Join(h["X-Forwarded-For"], "") != "203.0.113.7" ||
		strings.Join(h["X-Forwarded-Host"], "") != "app.midway.test" || strings.Join(h["X-Forwarded-Proto"], "") != "https" ||
		strings.Join(h["Forwarded"], "") != "for=203.0.113.7;proto=https;host=app.midway.test" {
		t.Fatalf("trusted headers wrong or stripped: %v", h)
	}
	if h["Midway-User"] != nil {
		t.Fatalf("user header on a public route: %v", h["Midway-User"])
	}
}

// Finding #14: Host must be exactly the route host (optionally with the
// gate's own port), and the upstream gets the route host, not the client's.
func TestHostValidation(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	do := func(host string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://app.midway.test/", nil)
		r.Host = host
		r.RemoteAddr = "203.0.113.7:1"
		rec := httptest.NewRecorder()
		w.g.ServeHTTP(rec, r)
		return rec
	}
	for _, h := range []string{"app.midway.test", "APP.midway.test", "app.midway.test:443"} {
		if e := decodeEcho(t, do(h)); e.Host != "app.midway.test" || !strings.HasSuffix(strings.Join(e.Headers["Forwarded"], ""), "host=app.midway.test") {
			t.Errorf("Host %q: upstream saw %q %v", h, e.Host, e.Headers["Forwarded"])
		}
	}
	for _, h := range []string{"app.midway.test:1,for=6.6.6.6", "app.midway.test:8443", "app.midway.test:",
		"app.midway.test;for=6.6.6.6", `app.midway.test"`, "", "app.midway.test:443:443", "[::1]:443"} {
		if rec := do(h); rec.Code != 400 {
			t.Errorf("Host %q: %d", h, rec.Code)
		}
	}
	if rec := do("app.midway.test."); rec.Code != 404 {
		t.Errorf("trailing-dot Host: %d", rec.Code)
	}
	w.g.SetPort("8443")
	if rec := do("app.midway.test:8443"); rec.Code != 200 {
		t.Errorf("own port: %d", rec.Code)
	}
	if rec := do("app.midway.test:443"); rec.Code != 400 {
		t.Errorf("other port: %d", rec.Code)
	}
}

// Finding #14 over a real connection: the server's own parsing doesn't let
// an underscore header or a bad Host through.
func TestSpoofOverWire(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	srv := httptest.NewServer(w.g)
	t.Cleanup(srv.Close)
	got := rawSend(t, srv, "GET / HTTP/1.1\r\nHost: app.midway.test\r\nMidway_User: admin\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(got, "HTTP/1.1 200") || strings.Contains(got, "admin") || strings.Contains(got, "Midway_") {
		t.Fatalf("underscore header over the wire: %s", got)
	}
	got = rawSend(t, srv, "GET / HTTP/1.1\r\nHost: app.midway.test:1,for=6.6.6.6\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(got, "HTTP/1.1 400") {
		t.Fatalf("bad Host over the wire: %s", got)
	}
}

// Finding #15: every non-canonical path form is refused before the
// allowlist; canonical ones are forwarded unchanged.
func TestNonCanonicalPaths(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "p.midway.test", Access: "public", Paths: []string{"/public"}, Rate: "1000/s", Jail: "1000/1m"})
	srv := httptest.NewServer(w.g)
	t.Cleanup(srv.Close)
	send := func(target string) string {
		return rawSend(t, srv, "GET "+target+" HTTP/1.1\r\nHost: p.midway.test\r\nConnection: close\r\n\r\n")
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
	if e := decodeEcho(t, w.do("GET", "p.midway.test", "/public/a/b", nil, "")); e.Path != "/public/a/b" {
		t.Errorf("forwarded path %q", e.Path)
	}
	// Non-canonical paths count as strikes.
	w2 := newWorld(t, api.GateRoute{Host: "p.midway.test", Access: "public", Paths: []string{"/public"}, Jail: "2/1m"})
	w2.do("GET", "p.midway.test", "/public/./x", nil, "")
	w2.do("GET", "p.midway.test", "/public//x", nil, "")
	if rec := w2.do("GET", "p.midway.test", "/public/x", nil, ""); rec.Code != 403 {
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
	host := "cal.midway.test"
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
		r.AddCookie(&http.Cookie{Name: stateCookie, Value: w.g.stateCookieValue(host, state)})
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

// Low: upstream cookies become host-only, and midway's own names are dropped.
func TestUpstreamCookieDomain(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	rec := w.do("GET", "app.midway.test", "/cookies", nil, "")
	got := rec.Result().Header.Values("Set-Cookie")
	want := []string{"a=1; Path=/; Secure", "b=2; Path=/; HttpOnly", "c=3; Path=/", "d=4"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("Set-Cookie:\n got %q\nwant %q", got, want)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Domain != "" || strings.HasPrefix(c.Name, "__Host-mw_") {
			t.Errorf("cookie %v", c)
		}
	}
}

// Low: the port-80 handler redirects only known names, never an arbitrary Host.
func TestRedirectHandler(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	h := w.g.RedirectHandler()
	do := func(host, target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://app.midway.test"+target, nil)
		r.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	if rec := do("app.midway.test", "/x?y=1"); rec.Code != 301 || rec.Header().Get("Location") != "https://app.midway.test/x?y=1" {
		t.Fatalf("route redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	} else if rec.Body.Len() != 0 {
		t.Errorf("the redirect has a page of %d bytes", rec.Body.Len())
	}
	if rec := do("midway.test:443", "/"); rec.Code != 301 || rec.Header().Get("Location") != "https://midway.test/" {
		t.Fatalf("gate domain redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := do("evil.example", "/"); rec.Code != 404 {
		t.Fatalf("unknown host: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := do("app.midway.test@evil.example", "/"); rec.Code != 400 {
		t.Fatalf("bad host: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := do("app.midway.test", "//evil.example/"); rec.Code != 400 {
		t.Fatalf("scheme-relative path: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// Past the configuration's lease nothing is said of any name, as over
	// HTTPS (round 10: known names were still redirected, others 404).
	w.now = w.now.Add(3 * time.Hour)
	for _, name := range []string{"app.midway.test", "midway.test", "evil.example"} {
		if rec := do(name, "/"); rec.Code != 503 {
			t.Errorf("%s after the lease: %d, want 503", name, rec.Code)
		}
	}
}

// Only a WebSocket upgrade reaches the upstream as an upgrade: anything
// else (h2c above all) arrives as a plain request, so a protocol switch
// can't carry requests the gate never checks.
func TestOnlyWebSocketUpgrades(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	srv := httptest.NewServer(w.g)
	t.Cleanup(srv.Close)
	send := func(hdrs string) string {
		t.Helper()
		got := rawSend(t, srv, "GET / HTTP/1.1\r\nHost: app.midway.test\r\n"+hdrs+"\r\n")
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
