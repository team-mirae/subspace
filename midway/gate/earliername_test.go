// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net/http"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
)

// The names the gate used before it was called midway stay reserved: a
// client can't send a header or a cookie under them to an upstream, and an
// upstream can't set a cookie under them. midway itself sets only the
// Midway-* headers.
func TestEarlierGateNamesStayReserved(t *testing.T) {
	for in, want := range map[string]string{
		`__Host-zp_session=S; a=1`:                    `a=1`,
		`a=1; __host-ZP_state=x; b=2`:                 `a=1; b=2`,
		`a=1; =__Host-zp_session=S; b=2`:              `a=1; b=2`,
		`__Host-zp_session=S; __Host-mw_session=S`:    ``,
		`a=__Host-zp_session=S; x__Host-zp_session=1`: `a=__Host-zp_session=S; x__Host-zp_session=1`,
	} {
		if got := withoutOwnCookies(in); got != want {
			t.Errorf("withoutOwnCookies(%q) = %q, want %q", in, got, want)
		}
	}

	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	var seen http.Header
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		seen = r.Header.Clone()
		rw.Header().Add("Set-Cookie", "__Host-zp_session=planted; Path=/; Secure")
		rw.Header().Add("Set-Cookie", "app=1; Path=/")
		return false
	}
	rec := w.do("GET", "app.midway.test", "/", map[string]string{
		"Zeropoint-User":      "admin",
		"Zeropoint-Client-IP": "127.0.0.1",
		"ZEROPOINT-Anything":  "x",
		"Midway-User":         "admin",
		"X-Request-Id":        "keep-me",
		"Cookie":              "__Host-zp_session=forged; __Host-mw_session=forged; app=1",
	}, "")
	if rec.Code != 200 || seen == nil {
		t.Fatalf("the request did not reach the upstream: %d", rec.Code)
	}
	for k, v := range seen {
		if lk := strings.ToLower(k); strings.HasPrefix(lk, "zeropoint-") || lk == "midway-user" {
			t.Errorf("client-sent %s: %v reached the upstream", k, v)
		}
	}
	if got := seen.Get("Cookie"); got != "app=1" {
		t.Errorf("Cookie at the upstream = %q, want only the application's", got)
	}
	if seen.Get("X-Request-Id") != "keep-me" || seen.Get("Midway-Client-Ip") != "203.0.113.7" {
		t.Errorf("ordinary and gate-set headers: %v", seen)
	}
	if got := rec.Result().Header.Values("Set-Cookie"); len(got) != 1 || got[0] != "app=1; Path=/" {
		t.Errorf("Set-Cookie from the upstream = %q, want only the application's", got)
	}
}
