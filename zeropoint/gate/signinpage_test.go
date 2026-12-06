// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net/http"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
)

// Finding #39: the coordinator's sign-in page signs and posts an assertion
// without a click while its session lasts. A navigation to a user route
// that another route's page (same-site) or another site's page started is
// not sent there: it gets a page with a link, and no state cookie, so a
// route's page can't open a session on another route for its visitor.
// The route's own navigations, typed addresses and bookmarks (same-origin,
// none) and browsers without Sec-Fetch-Site are sent on as before.
func TestCrossRouteSignInNeedsAClick(t *testing.T) {
	const host = "admin.zeropoint.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "user", Paths: []string{"/"}, Rate: "1000/s"})
	stateSet := func(r http.Header) bool {
		for _, c := range r.Values("Set-Cookie") {
			if strings.HasPrefix(c, stateCookie+"=") {
				return true
			}
		}
		return false
	}
	for _, site := range []string{"same-site", "cross-site"} {
		rec := w.do("GET", host, "/app/x?y=<z>", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": site}, "")
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("Location") != "" || stateSet(rec.Header()) {
			t.Fatalf("%s navigation: %d to %q, state cookie %v", site, rec.Code, rec.Header().Get("Location"), stateSet(rec.Header()))
		}
		body := rec.Body.String()
		if !strings.Contains(body, `href="/app/x?y=%3Cz%3E"`) && !strings.Contains(body, `href="/app/x?y=&lt;z&gt;"`) {
			t.Fatalf("%s navigation: no link back to the page: %s", site, body)
		}
		if strings.Contains(body, "<z>") {
			t.Fatalf("%s navigation: the target is not escaped: %s", site, body)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatalf("%s navigation: the page can be framed: %v", site, rec.Header())
		}
		if p := rec.Header().Get("Referrer-Policy"); p != "origin" {
			t.Fatalf("%s navigation: Referrer-Policy %q; the click must reach the coordinator with the route's origin", site, p)
		}
		// A fetch with an HTML Accept header from another route's page.
		rec = w.do("GET", host, "/", map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Site": site}, "")
		if rec.Header().Get("Location") != "" || stateSet(rec.Header()) {
			t.Fatalf("%s fetch: sent to sign in", site)
		}
	}
	for _, site := range []string{"same-origin", "none", ""} {
		hdr := map[string]string{"Sec-Fetch-Mode": "navigate"}
		if site != "" {
			hdr["Sec-Fetch-Site"] = site
		}
		rec := w.do("GET", host, "/app", hdr, "")
		if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), w.cfg.SignInURL+"?") || !stateSet(rec.Header()) {
			t.Fatalf("navigation with Sec-Fetch-Site %q: %d to %q", site, rec.Code, rec.Header().Get("Location"))
		}
		// The coordinator learns that the browser comes from the route
		// (and only its origin), and posts the assertion without a click.
		if p := rec.Header().Get("Referrer-Policy"); p != "origin" {
			t.Fatalf("navigation with Sec-Fetch-Site %q: Referrer-Policy %q", site, p)
		}
	}
}
