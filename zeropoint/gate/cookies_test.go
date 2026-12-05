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

// Finding #126: the upstream gets the client's cookies byte for byte, less
// zeropoint's own. Values with quotes, spaces or non-ASCII text used to be
// dropped on the way.
func TestCookieHeaderForwardedAsSent(t *testing.T) {
	for in, want := range map[string]string{
		`plain=1; json={"a":1}; uni=héllo; spaced=a b; __Host-zp_session=SECRET; q="quoted"`: `plain=1; json={"a":1}; uni=héllo; spaced=a b; q="quoted"`,
		`a=1;b=2;  c=3`:                          `a=1;b=2;  c=3`,
		`__Host-zp_session=S; a=1`:               `a=1`,
		`a=1; __Host-zp_session=S`:               `a=1`,
		`__Host-zp_session=S`:                    ``,
		`__Host-zp_state=x; __Host-zp_session=S`: ``,
		`a=1; __host-zp_session=S; b=2`:          `a=1; b=2`,
		`a=1; __HOST-ZP_future=S; b=2`:           `a=1; b=2`,
		`a=1; =__Host-zp_session=S; b=2`:         `a=1; b=2`,
		`a=1; __Host-zp_session; b=2`:            `a=1; b=2`,
		`a=1;  __Host-zp_session = S ;b=2`:       `a=1;b=2`,
		`a=__Host-zp_session=S; zp=__Host-zp_x`:  `a=__Host-zp_session=S; zp=__Host-zp_x`,
		`x__Host-zp_session=S`:                   `x__Host-zp_session=S`,
		`a=1; ; b`:                               `a=1; ; b`,
		``:                                       ``,
	} {
		if got := withoutOwnCookies(in); got != want {
			t.Errorf("withoutOwnCookies(%q) = %q, want %q", in, got, want)
		}
	}

	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	var got []string
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		got = r.Header["Cookie"]
		return false
	}
	r := httptest.NewRequest("GET", "https://app.zeropoint.test/", nil)
	r.RemoteAddr = "203.0.113.7:1"
	r.Header["Cookie"] = []string{`json={"a":1}; uni=héllo; __Host-zp_session=SECRET; q="quoted"`, `__Host-zp_state=x`, `second=line`}
	rec := httptest.NewRecorder()
	w.g.ServeHTTP(rec, r)
	// The line that held only zeropoint's cookie is gone; the others are
	// still two lines.
	if j := strings.Join(got, "|"); rec.Code != 200 || j != `json={"a":1}; uni=héllo; q="quoted"|second=line` {
		t.Fatalf("cookies at the upstream: %d %q", rec.Code, got)
	}
	r = httptest.NewRequest("GET", "https://app.zeropoint.test/", nil)
	r.RemoteAddr = "203.0.113.7:1"
	r.Header.Set("Cookie", "__Host-zp_session=only")
	got = []string{"unset"}
	w.g.ServeHTTP(httptest.NewRecorder(), r)
	if got != nil {
		t.Fatalf("a Cookie header with nothing left in it was sent: %q", got)
	}
}

// Upstream cookies become host-only, and nothing in zeropoint's namespace
// passes, whatever the spelling; a cookie without a name whose value would
// come back under the session's name is among those (finding #126).
func TestUpstreamSetCookieVariants(t *testing.T) {
	cases := [][2]string{
		{"a1=b; DOMAIN=zeropoint.test", "a1=b"},
		{"a2=b;domain = zeropoint.test", "a2=b"},
		{"a3=b; Domain", "a3=b"},
		{"a4=b;\tDomain=zeropoint.test; Path=/", "a4=b; Path=/"},
		{"a5=b; Path=/; domain=.zeropoint.test; Secure", "a5=b; Path=/; Secure"},
		{"a6=__Host-zp_session=in-a-value; Path=/", "a6=__Host-zp_session=in-a-value; Path=/"},
		{"__Host-zp_session =x; Path=/", ""},
		{"__Host-zp_state=x", ""},
		{"__host-zp_session=lower; Path=/", ""},
		{"__HOST-ZP_SESSION=upper", ""},
		{"=__Host-zp_session=nameless", ""},
		{"= __Host-zp_session=nameless; Domain=zeropoint.test", ""},
		{"__Host-zp_session", ""},
		{"__Host-zp_anything-else=1", ""},
	}
	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		for _, c := range cases {
			rw.Header().Add("Set-Cookie", c[0])
		}
		return false
	}
	var want []string
	for _, c := range cases {
		if c[1] != "" {
			want = append(want, c[1])
		}
	}
	got := w.do("GET", "app.zeropoint.test", "/", nil, "").Result().Header.Values("Set-Cookie")
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("Set-Cookie:\n got %q\nwant %q", got, want)
	}
}

// Finding #116: an upstream can clear its own origin's cache and storage,
// but not the cookies of the whole gate domain.
func TestClearSiteData(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	for _, c := range []struct {
		in   []string
		want string
	}{
		{[]string{`"cookies", "storage"`}, `"storage"`},
		{[]string{`"cookies"`}, ``},
		{[]string{`"*"`}, ``},
		{[]string{`"cache"`, `"cookies"`}, `"cache"`},
		{[]string{`"storage","cookies" ,"executionContexts"`}, `"storage", "executionContexts"`},
		{[]string{`"cache", "*"`}, `"cache"`},
		{[]string{`cookies`}, ``},
		{[]string{`"Cookies", "COOKIES", "cookies "`}, ``},
		{[]string{`"cookies`, `"storage"`}, `"storage"`},
		{[]string{`"something new"`}, ``},
		{[]string{`"cache", "storage", "clientHints"`}, `"cache", "storage", "clientHints"`},
	} {
		w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
			for _, v := range c.in {
				rw.Header().Add("Clear-Site-Data", v)
			}
			return false
		}
		got := w.do("GET", "app.zeropoint.test", "/", nil, "").Result().Header.Values("Clear-Site-Data")
		if strings.Join(got, "|") != c.want {
			t.Errorf("Clear-Site-Data %q passed on as %q, want %q", c.in, got, c.want)
		}
	}
}

// A cookie planted under the session's or the state's name doesn't hide the
// real one: every cookie of that name is tried.
func TestPlantedCookiesDontShadow(t *testing.T) {
	const host = "cal.zeropoint.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "user", Paths: []string{"/"}})
	real := w.sessionFor(host, "alice")
	for _, cookies := range []string{
		"__Host-zp_session=forged; " + real.String(),
		real.String() + "; __Host-zp_session=forged",
		"__Host-zp_session=a.b; __Host-zp_session=; " + real.String() + "; app=1",
	} {
		e := decodeEcho(t, w.do("GET", host, "/", map[string]string{"Cookie": cookies}, ""))
		if strings.Join(e.Headers["Zeropoint-User"], "") != "alice" {
			t.Errorf("Cookie %q: user %v", cookies, e.Headers["Zeropoint-User"])
		}
		if c := strings.Join(e.Headers["Cookie"], ";"); strings.Contains(c, "zp_") {
			t.Errorf("zeropoint cookies reached the upstream: %q", c)
		}
	}
	// Only forged ones: no session.
	if rec := w.do("GET", host, "/", map[string]string{"Cookie": "__Host-zp_session=forged; __Host-zp_session=a.b"}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged session cookies: %d", rec.Code)
	}

	tok := api.SignAssertion(w.key, api.Assertion{Aud: host, Sub: "u1", Name: "alice", Nonce: "real-state", JTI: "j1",
		IAT: w.now, EXP: w.now.Add(30 * time.Second), Auth: "classical", SessionMax: w.now.Add(15 * time.Minute)})
	form := url.Values{"assertion": {tok}, "state": {"real-state"}, "return": {"/"}}
	r := httptest.NewRequest("POST", "https://"+host+callbackPath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Cookie", "__Host-zp_state=planted; __Host-zp_state="+w.g.stateCookieValue(host, "real-state"))
	r.RemoteAddr = "203.0.113.7:1"
	rec := httptest.NewRecorder()
	w.g.ServeHTTP(rec, r)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("callback with a planted state cookie ahead of the real one: %d %s", rec.Code, rec.Body)
	}
	// The planted value alone is no state this browser was given for the
	// assertion.
	tok2 := api.SignAssertion(w.key, api.Assertion{Aud: host, Sub: "u1", Name: "alice", Nonce: "real-state", JTI: "j2",
		IAT: w.now, EXP: w.now.Add(30 * time.Second), Auth: "classical", SessionMax: w.now.Add(15 * time.Minute)})
	form = url.Values{"assertion": {tok2}, "state": {"planted"}, "return": {"/"}}
	r = httptest.NewRequest("POST", "https://"+host+callbackPath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Cookie", "__Host-zp_state=planted; __Host-zp_state="+w.g.stateCookieValue(host, "real-state"))
	r.RemoteAddr = "203.0.113.7:1"
	rec = httptest.NewRecorder()
	w.g.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("an assertion for another state: %d", rec.Code)
	}
}

// Finding #126: creating a session on a user route leaves one access record
// in the log: who, which route, from where. No secrets.
func TestSessionCreatedIsLogged(t *testing.T) {
	const host = "cal.zeropoint.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "user", Paths: []string{"/"}})
	tok := api.SignAssertion(w.key, api.Assertion{Aud: host, Sub: "user-id-1", Name: "alice", Nonce: "state-secret", JTI: "jti-secret",
		IAT: w.now, EXP: w.now.Add(30 * time.Second), Auth: "classical", SessionMax: w.now.Add(15 * time.Minute)})
	post := func(tok string) *httptest.ResponseRecorder {
		form := url.Values{"assertion": {tok}, "state": {"state-secret"}, "return": {"/"}}
		r := httptest.NewRequest("POST", "https://"+host+callbackPath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: stateCookie, Value: w.g.stateCookieValue(host, "state-secret")})
		r.RemoteAddr = "[2001:db8::7]:4711"
		rec := httptest.NewRecorder()
		w.g.ServeHTTP(rec, r)
		return rec
	}
	rec := post(tok)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("callback: %d", rec.Code)
	}
	var line string
	for _, l := range strings.Split(w.log.String(), "\n") {
		if strings.Contains(l, "session created") {
			if line != "" {
				t.Fatalf("more than one record:\n%s", w.log)
			}
			line = l
		}
	}
	for _, want := range []string{"user=alice", "user_id=user-id-1", "route=" + host, "client=2001:db8::7", "auth=classical", "until="} {
		if !strings.Contains(line, want) {
			t.Errorf("record lacks %s: %s", want, line)
		}
	}
	var cookie string
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c.Value
		}
	}
	for name, secret := range map[string]string{"assertion": tok, "state": "state-secret", "jti": "jti-secret", "session cookie": cookie} {
		if secret == "" || strings.Contains(w.log.String(), secret) {
			t.Errorf("the log holds the %s", name)
		}
	}
	// A refused sign-in leaves no such record.
	post(tok) // replay
	if strings.Count(w.log.String(), "session created") != 1 {
		t.Fatalf("a refused sign-in was recorded as a session:\n%s", w.log)
	}
}
