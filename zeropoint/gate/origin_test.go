// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// sessionFor returns a valid session cookie for a user route.
func (w *world) sessionFor(host, user string) *http.Cookie {
	return &http.Cookie{Name: sessionCookie, Value: w.g.signSession(session{Sub: "u-" + user, Name: user, Aud: host, Exp: w.now.Add(10 * time.Minute)})}
}

// send is do with cookies.
func (w *world) send(method, host, target string, hdr map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+host+target, strings.NewReader(""))
	r.RemoteAddr = "203.0.113.7:51000"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	w.g.ServeHTTP(rec, r)
	return rec
}

// Finding #39: routes are same-site with each other, so on a route where a
// session counts, another origin's page may not send state-changing
// requests or open WebSockets with the visitor's session.
func TestCrossOriginWrites(t *testing.T) {
	const host = "admin.zeropoint.test"
	methods := []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
	w := newWorld(t,
		api.GateRoute{Host: host, Access: "user", Paths: []string{"/"}, Methods: methods, Jail: "3/1m"},
		api.GateRoute{Host: "api.zeropoint.test", Access: "user", Paths: []string{"/"}, Methods: methods, CrossOrigin: true},
		api.GateRoute{Host: "mcp.zeropoint.test", Access: "public", Paths: []string{"/"}, Methods: methods})
	sess := w.sessionFor(host, "alice")
	ws := map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
	with := func(base map[string]string, kv ...string) map[string]string {
		h := map[string]string{}
		for k, v := range base {
			h[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			h[kv[i]] = kv[i+1]
		}
		return h
	}
	for _, c := range []struct {
		name, method string
		hdr          map[string]string
		want         int
	}{
		{"the route's own page", "POST", with(nil, "Sec-Fetch-Site", "same-origin", "Origin", "https://"+host), 200},
		{"typed or bookmarked", "POST", with(nil, "Sec-Fetch-Site", "none"), 200},
		{"another route's page", "POST", with(nil, "Sec-Fetch-Site", "same-site", "Origin", "https://mcp.zeropoint.test"), 403},
		{"another site's page", "POST", with(nil, "Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example"), 403},
		{"a value no browser sends", "POST", with(nil, "Sec-Fetch-Site", "whatever"), 403},
		{"not a browser", "POST", nil, 200},
		{"old browser, own origin", "POST", with(nil, "Origin", "https://"+host), 200},
		{"old browser, own origin in capitals", "POST", with(nil, "Origin", "HTTPS://ADMIN.zeropoint.test"), 200},
		{"old browser, another route", "POST", with(nil, "Origin", "https://mcp.zeropoint.test"), 403},
		{"old browser, the gate domain", "POST", with(nil, "Origin", "https://zeropoint.test"), 403},
		{"old browser, plain http", "POST", with(nil, "Origin", "http://"+host), 403},
		{"old browser, another port", "POST", with(nil, "Origin", "https://"+host+":8443"), 403},
		{"old browser, a look-alike", "POST", with(nil, "Origin", "https://"+host+".evil.example"), 403},
		{"old browser, opaque origin", "POST", with(nil, "Origin", "null"), 403},
		{"DELETE from another site", "DELETE", with(nil, "Sec-Fetch-Site", "cross-site"), 403},
		{"PUT from another site", "PUT", with(nil, "Sec-Fetch-Site", "cross-site"), 403},
		{"PATCH from another route", "PATCH", with(nil, "Sec-Fetch-Site", "same-site"), 403},
		{"reading from another site", "GET", with(nil, "Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example"), 200},
		{"HEAD from another site", "HEAD", with(nil, "Sec-Fetch-Site", "cross-site"), 200},
		{"preflight from another site", "OPTIONS", with(nil, "Sec-Fetch-Site", "cross-site"), 200},
		{"WebSocket from the route's page", "GET", with(ws, "Sec-Fetch-Site", "same-origin"), 200},
		{"WebSocket from another site", "GET", with(ws, "Sec-Fetch-Site", "cross-site"), 403},
		{"WebSocket from another route", "GET", with(ws, "Sec-Fetch-Site", "same-site"), 403},
		{"WebSocket, old browser, another route", "GET", with(ws, "Origin", "https://mcp.zeropoint.test"), 403},
		{"WebSocket, old browser, own origin", "GET", with(ws, "Origin", "https://"+host), 200},
		{"WebSocket, not a browser", "GET", ws, 200},
		{"WebSocket among other upgrades", "GET", with(ws, "Upgrade", "h2c, WebSocket", "Sec-Fetch-Site", "cross-site"), 403},
	} {
		if rec := w.send(c.method, host, "/x", c.hdr, sess); rec.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, rec.Code, c.want)
		}
	}
	// None of the refusals was a strike (the jail is at three).
	if rec := w.send("GET", host, "/x", nil, sess); rec.Code != 200 || len(w.g.Jailed()) != 0 {
		t.Fatalf("cross-origin refusals jailed the visitor: %d %+v", rec.Code, w.g.Jailed())
	}
	// Refused before the session is looked at, so the answer doesn't say
	// whether the visitor is signed in.
	if rec := w.send("POST", host, "/x", map[string]string{"Sec-Fetch-Site": "cross-site"}); rec.Code != 403 {
		t.Errorf("cross-site POST without a session: %d", rec.Code)
	}
	// A route that opted out, and public routes, take them as before.
	cross := map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://claude.ai"}
	if rec := w.send("POST", "api.zeropoint.test", "/x", cross, w.sessionFor("api.zeropoint.test", "alice")); rec.Code != 200 {
		t.Errorf("cross_origin route: %d", rec.Code)
	}
	if rec := w.send("POST", "mcp.zeropoint.test", "/x", cross); rec.Code != 200 {
		t.Errorf("public route: %d", rec.Code)
	}
	if rec := w.send("GET", "mcp.zeropoint.test", "/x", with(ws, "Sec-Fetch-Site", "cross-site")); rec.Code != 200 {
		t.Errorf("public route, WebSocket: %d", rec.Code)
	}
	// With the listener on another port, the origin has it.
	w.g.SetPort("8443")
	if rec := w.send("POST", host, "/x", map[string]string{"Origin": "https://" + host + ":8443"}, sess); rec.Code != 200 {
		t.Errorf("own origin on port 8443: %d", rec.Code)
	}
	if rec := w.send("POST", host, "/x", map[string]string{"Origin": "https://" + host}, sess); rec.Code != 403 {
		t.Errorf("port 443 origin on a port 8443 gate: %d", rec.Code)
	}
}

// The sign-in callback is a POST from the coordinator's page by design; the
// cross-origin rule doesn't apply to it (its own state and nonce checks do).
func TestCallbackIsCrossOriginByDesign(t *testing.T) {
	const host = "cal.zeropoint.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "user", Paths: []string{"/"}})
	tok := api.SignAssertion(w.key, api.Assertion{Aud: host, Sub: "u1", Name: "alice", Nonce: "st", JTI: "j1",
		IAT: w.now, EXP: w.now.Add(30 * time.Second), Auth: "classical", SessionMax: w.now.Add(15 * time.Minute)})
	form := url.Values{"assertion": {tok}, "state": {"st"}, "return": {"/"}}
	r := httptest.NewRequest("POST", "https://"+host+callbackPath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-site")
	r.Header.Set("Origin", "https://hyperspace.test")
	r.AddCookie(&http.Cookie{Name: stateCookie, Value: w.g.stateCookieValue(host, "st")})
	r.RemoteAddr = "203.0.113.7:1"
	rec := httptest.NewRecorder()
	w.g.ServeHTTP(rec, r)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("callback from the coordinator's page: %d %s", rec.Code, rec.Body)
	}
}
