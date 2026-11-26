// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// logBuf collects the gate's log for tests.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (w *world) refresh(t *testing.T) {
	t.Helper()
	if err := w.g.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Finding #74: a rate or jail that doesn't parse closes the route (503)
// and is reported once; it is never replaced by a default or by no limit.
func TestRouteRulesMustParse(t *testing.T) {
	bad := []api.GateRoute{
		{Host: "a.zeropoint.test", Rate: "5/min"}, {Host: "b.zeropoint.test", Rate: "100/d"},
		{Host: "c.zeropoint.test", Rate: "NaN/s"}, {Host: "d.zeropoint.test", Rate: "Inf/s"},
		{Host: "e.zeropoint.test", Jail: "5/1d"}, {Host: "f.zeropoint.test", Jail: "5/0s"},
		{Host: "g.zeropoint.test", Jail: "5/-1m"}, {Host: "h.zeropoint.test", Rate: "0/s"},
	}
	routes := []api.GateRoute{{Host: "ok.zeropoint.test", Rate: "5/m", Jail: "3/1h"}}
	routes = append(routes, bad...)
	for i := range routes {
		routes[i].Access, routes[i].Paths = "public", []string{"/"}
	}
	w := newWorld(t, routes...)
	log := w.log
	for range 3 {
		w.refresh(t)
	}
	if rec := w.do("GET", "ok.zeropoint.test", "/", nil, ""); rec.Code != 200 {
		t.Fatalf("good route: %d %s", rec.Code, rec.Body)
	}
	if why := Unserved(routes[0], "zeropoint.test"); why != "" {
		t.Errorf("Unserved says of a route that is served: %s", why)
	}
	for _, r := range bad {
		// Several requests: a route that fell back to "no limit" or to the
		// default would serve them.
		for range 3 {
			if rec := w.do("GET", r.Host, "/", nil, ""); rec.Code != http.StatusServiceUnavailable {
				t.Errorf("%s (rate %q, jail %q): %d", r.Host, r.Rate, r.Jail, rec.Code)
			}
		}
		if n := strings.Count(log.String(), "route="+r.Host+" "); n != 1 {
			t.Errorf("%s reported %d times in three refreshes:\n%s", r.Host, n, log)
		}
		// What `zeropoint routes` would have said beforehand is what the
		// gate then reports.
		why := Unserved(r, "zeropoint.test")
		if why == "" || !strings.Contains(log.String(), "why="+strconv.Quote(why)) {
			t.Errorf("%s: Unserved says %q, the gate's report differs:\n%s", r.Host, why, log)
		}
	}
	// Once fixed, the route is served; broken again, it is reported again.
	w.cfg.Routes[1].Rate = "5/m"
	w.refresh(t)
	if rec := w.do("GET", "a.zeropoint.test", "/", nil, ""); rec.Code != 200 {
		t.Fatalf("fixed route: %d", rec.Code)
	}
	w.cfg.Routes[1].Rate = "5/min"
	w.refresh(t)
	if n := strings.Count(log.String(), "route=a.zeropoint.test "); n != 2 {
		t.Errorf("re-broken route reported %d times", n)
	}

	for _, s := range []string{"5/min", "100/d", "NaN/s", "Inf/s", "+Inf/s", "1e999/s", "-1/s", "0/s", "5", "/s", "5/", " 5/s", "5/s ", "5/S"} {
		if _, err := parseRate(s); err == nil {
			t.Errorf("parseRate(%q) accepted", s)
		}
	}
	for _, s := range []string{"5/1d", "5/0s", "5/-1m", "0/1m", "-3/1m", "x/1m", "5", "5/", "/1m", "5.5/1m", "5/m"} {
		if _, err := parseJail(s); err == nil {
			t.Errorf("parseJail(%q) accepted", s)
		}
	}
	if r, err := parseRate("90/m"); err != nil || r.per != 1.5 || r.burst != 90 {
		t.Errorf("parseRate(90/m) = %+v, %v", r, err)
	}
	if j, err := parseJail("7/90s"); err != nil || j.strikes != 7 || j.window != 90*time.Second {
		t.Errorf("parseJail(7/90s) = %+v, %v", j, err)
	}
}

// Finding #91: a route whose name isn't directly under the gate domain is
// not a route of this gate: no listener entry, so no certificate either.
func TestRouteHostUnderGateDomain(t *testing.T) {
	foreign := []string{"evil.example", "zeropoint.test", "a.b.zeropoint.test", "App.zeropoint.test", "zeropoint.test.evil.example",
		"xzeropoint.test", ".zeropoint.test", "-a.zeropoint.test", "a_b.zeropoint.test", "a.zeropoint.test.", ""}
	routes := []api.GateRoute{{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}}}
	for _, h := range foreign {
		routes = append(routes, api.GateRoute{ID: "id-" + h, Host: h, Access: "public", Paths: []string{"/"}})
	}
	w := newWorld(t, routes...)
	log := w.log
	w.refresh(t)
	w.refresh(t)
	if got := w.g.Hosts(); len(got) != 1 || got[0] != "app.zeropoint.test" {
		t.Fatalf("hosts that would get a certificate: %q", got)
	}
	if n := strings.Count(log.String(), "route not served"); n != len(foreign) {
		t.Errorf("%d reports for %d foreign routes:\n%s", n, len(foreign), log)
	}
	if why := Unserved(routes[0], "zeropoint.test"); why != "" {
		t.Errorf("Unserved says of a route that is served: %s", why)
	}
	for _, r := range routes[1:] {
		if Unserved(r, "zeropoint.test") == "" {
			t.Errorf("Unserved has nothing to say about %q, which the gate doesn't serve", r.Host)
		}
	}
	if Unserved(routes[0], "zeropoint.test/x") == "" {
		t.Error("Unserved accepts a gate domain that isn't a domain")
	}
	if rec := w.do("GET", "evil.example", "/", nil, ""); rec.Code != 404 {
		t.Errorf("foreign host served: %d", rec.Code)
	}
	if rec := w.do("GET", "zeropoint.test", "/", nil, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "zeropoint") {
		t.Errorf("the apex is the landing page, never a route: %d %s", rec.Code, rec.Body)
	}
	// A gate domain that isn't a domain serves nothing.
	w.cfg.GateDomain = "zeropoint.test/x"
	w.refresh(t)
	if got := w.g.Hosts(); len(got) != 0 {
		t.Fatalf("routes under a bad gate domain: %q", got)
	}
}
