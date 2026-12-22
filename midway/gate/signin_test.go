// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"crypto/tls"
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

// A sign-in callback counts only with a state cookie this gate issued for
// this route, and only when posted from the coordinator's page.
func TestCallbackStateAndOrigin(t *testing.T) {
	const host = "cal.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "user", Paths: []string{"/"}, Rate: "1000/s"},
		api.GateRoute{Host: "other.midway.test", Access: "user", Paths: []string{"/"}})
	n := 0
	post := func(state, cookie, origin string) int {
		t.Helper()
		n++
		tok := api.SignAssertion(w.key, api.Assertion{Aud: host, Sub: "u1", Name: "mallory", Nonce: state, JTI: "j" + strconv.Itoa(n),
			IAT: w.now, EXP: w.now.Add(30 * time.Second), Auth: "classical", SessionMax: w.now.Add(15 * time.Minute)})
		form := url.Values{"assertion": {tok}, "state": {state}, "return": {"/"}}
		r := httptest.NewRequest("POST", "https://"+host+callbackPath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Cookie", stateCookie+"="+cookie)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.RemoteAddr = "203.0.113.7:1"
		rec := httptest.NewRecorder()
		w.g.ServeHTTP(rec, r)
		return rec.Code
	}
	// A state the attacker made up and planted as a cookie: no MAC.
	if code := post("S", "S", ""); code != http.StatusForbidden {
		t.Fatalf("planted state without the gate's MAC: %d", code)
	}
	// One the gate issued for another route.
	if code := post("S", w.g.stateCookieValue("other.midway.test", "S"), ""); code != http.StatusForbidden {
		t.Fatalf("state issued for another route: %d", code)
	}
	// A coordinator before v0.5.11: its page sends Origin null. A page of
	// another origin (a route's, same-site) is refused.
	if code := post("S", w.g.stateCookieValue(host, "S"), "https://other.midway.test"); code != http.StatusForbidden {
		t.Fatalf("callback posted from another route's page: %d", code)
	}
	for _, o := range []string{"null", "", "https://hyperspace.test"} {
		if code := post("S"+o, w.g.stateCookieValue(host, "S"+o), o); code != http.StatusSeeOther {
			t.Fatalf("callback from an older coordinator's page (Origin %q): %d", o, code)
		}
	}
	// A coordinator that names its origin: only that one.
	w.cfg.CallbackOrigin = "https://hyperspace.test"
	w.cfg.Version++
	w.refresh(t)
	for _, o := range []string{"null", "", "https://other.midway.test", "https://hyperspace.test.evil"} {
		if code := post("T"+o, w.g.stateCookieValue(host, "T"+o), o); code != http.StatusForbidden {
			t.Fatalf("callback with Origin %q accepted: %d", o, code)
		}
	}
	if code := post("T", w.g.stateCookieValue(host, "T"), "https://HYPERSPACE.test"); code != http.StatusSeeOther {
		t.Fatalf("callback from the coordinator's page: %d", code)
	}
	// What startSignIn hands out verifies.
	rec := w.do("GET", host, "/", map[string]string{"Sec-Fetch-Mode": "navigate"}, "")
	loc, _ := url.Parse(rec.Header().Get("Location"))
	var cookie string
	for _, c := range rec.Result().Cookies() {
		if c.Name == stateCookie {
			cookie = c.Value
		}
	}
	if st := loc.Query().Get("state"); cookie != w.g.stateCookieValue(host, st) || post(st, cookie, "https://hyperspace.test") != http.StatusSeeOther {
		t.Fatalf("issued state cookie %q for state %q", cookie, st)
	}
}

// A request over TLS must name in Host the server name it connected with:
// 421 otherwise, so one route's certificate doesn't carry another's
// requests.
func TestHostMustMatchServerName(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "a.midway.test", Access: "public", Paths: []string{"/"}},
		api.GateRoute{Host: "b.midway.test", Access: "public", Paths: []string{"/"}})
	send := func(sni, host string) int {
		r := httptest.NewRequest("GET", "https://"+host+"/", nil)
		r.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: sni}
		r.RemoteAddr = "203.0.113.7:1"
		rec := httptest.NewRecorder()
		w.g.ServeHTTP(rec, r)
		return rec.Code
	}
	if code := send("a.midway.test", "b.midway.test"); code != http.StatusMisdirectedRequest {
		t.Fatalf("Host b on a connection for a: %d", code)
	}
	for sni, host := range map[string]string{"a.midway.test": "a.midway.test", "A.midway.test.": "a.midway.test", "b.midway.test": "B.midway.test:443"} {
		if code := send(sni, host); code != http.StatusOK {
			t.Errorf("SNI %q, Host %q: %d", sni, host, code)
		}
	}
}

// What an authenticating proxy says about the user is said by midway
// alone, in Midway-User: the client's versions don't reach the upstream.
func TestProxyIdentityHeadersStripped(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "user", Paths: []string{"/"}})
	sent := map[string]string{
		"Remote-User": "admin", "X-Remote-User": "admin", "X-Forwarded-User": "admin", "X-Forwarded-Email": "admin@x",
		"X-Auth-Request-User": "admin", "X-Auth-Request-Email": "admin@x", "X-Auth-Request-Access-Token": "admin",
		"X-Webauth-User": "admin", "X-Remote-Group": "admin", "Remote-Groups": "admin", "X-Authentik-Username": "admin",
		"X-Ms-Client-Principal-Name": "admin", "Cf-Access-Authenticated-User-Email": "admin@x", "X-Pomerium-Claim-Email": "admin@x",
		"X-Goog-Authenticated-User-Email": "admin@x", "X-Amzn-Oidc-Identity": "admin", "X-Ssl-Client-S-Dn": "CN=admin",
		"Ssl-Client-Verify": "SUCCESS", "X-Client-Cert": "admin", "X-User": "admin", "X-Email": "admin@x",
		"X-Authenticated-User": "admin", "X-Consumer-Username": "admin",
		"X-Request-Id": "keep-me", "Authorization": "Bearer keep-me",
	}
	sess := w.sessionFor(host, "alice")
	hdr := map[string]string{"Cookie": sess.String()}
	for k, v := range sent {
		hdr[k] = v
	}
	e := decodeEcho(t, w.do("GET", host, "/", hdr, ""))
	for k, v := range e.Headers {
		if j := strings.Join(v, ","); strings.Contains(j, "admin") {
			t.Errorf("%s: %v reached the upstream", k, v)
		}
	}
	if strings.Join(e.Headers["Midway-User"], "") != "alice" || strings.Join(e.Headers["X-Request-Id"], "") != "keep-me" ||
		strings.Join(e.Headers["Authorization"], "") != "Bearer keep-me" {
		t.Errorf("headers the upstream should see: %v", e.Headers)
	}
}

// testConn is a limitedConn from addr that records whether it was closed.
type testConn struct {
	net.Conn
	closed bool
}

func (c *testConn) Close() error { c.closed = true; return nil }

func (l *ConnLimiter) testAdmit(addr string) (*limitedConn, *testConn, bool) {
	tc := &testConn{}
	lc := &limitedConn{Conn: tc, l: l}
	lc.src, lc.site = sourceOf(net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr)))
	return lc, tc, l.admit(lc)
}

// Connections are bounded per client, per site and in all; a full listener
// makes room by closing the longest-idle connection of whoever holds the
// most, and refuses only when none is idle.
func TestConnLimiter(t *testing.T) {
	l := NewConnLimiter(6, 3, 4)
	clk := time.Unix(1000, 0)
	l.now = func() time.Time { clk = clk.Add(time.Second); return clk }
	var conns []*limitedConn
	var raw []*testConn
	admit := func(addr string) bool {
		lc, tc, ok := l.testAdmit(addr)
		if ok {
			conns, raw = append(conns, lc), append(raw, tc)
		}
		return ok
	}
	for range 3 {
		if !admit("198.51.100.1:1") {
			t.Fatal("refused within the per-client limit")
		}
	}
	// (With a request at an upstream on each: a client or a site at its
	// share makes room with another connection of its own,
	// TestConnLimiterMakesRoomWithinAClientsShare.)
	var done []func()
	busy := func() {
		for _, c := range conns[len(done):] {
			l.ConnState(c, http.StateActive)
			done = append(done, c.atUpstream())
		}
	}
	busy()
	if admit("198.51.100.1:2") {
		t.Fatal("a fourth connection of one client admitted while its three are busy")
	}
	// The /24 is a site: four in all.
	if !admit("198.51.100.2:1") {
		t.Fatal("per-site limit")
	}
	busy()
	if admit("198.51.100.3:1") {
		t.Fatal("per-site limit")
	}
	// IPv6: the /64 is one client.
	if !admit("[2001:db8:0:1::1]:1") || !admit("[2001:db8:0:1::2]:1") {
		t.Fatal("refused within the limits")
	}
	if l.Conns() != 6 {
		t.Fatalf("%d connections", l.Conns())
	}
	for i, c := range conns {
		if i < len(done) {
			done[i]()
		}
		l.ConnState(c, http.StateIdle)
	}
	// Full. Every connection is idle (no request yet): the oldest of the
	// biggest holder (198.51.100.1, three) makes room.
	if !admit("192.0.2.1:1") || !raw[0].closed || l.Conns() != 6 {
		t.Fatalf("full listener: new connection refused, or the wrong one closed (%v)", raw[0].closed)
	}
	// With every connection busy, a newcomer from the site holding the
	// most can't make room (fair shares are TestConnLimiterFairShare's).
	for _, c := range conns {
		l.ConnState(c, http.StateActive)
	}
	if admit("198.51.100.3:1") {
		t.Fatal("admitted with every connection busy, from the biggest site")
	}
	// Closing gives the slot back.
	conns[1].Close()
	if l.Conns() != 5 || !admit("192.0.2.3:1") {
		t.Fatal("slot not given back on close")
	}
}
