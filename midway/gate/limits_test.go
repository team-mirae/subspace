// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

func (w *world) jailedOn(route, client string) bool {
	for _, j := range w.g.Jailed() {
		if j.Route == route && j.Client == client {
			return true
		}
	}
	return false
}

func TestRateAndJail(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "r.midway.test", Access: "public", Paths: []string{"/ok"}, Rate: "5/s", Jail: "3/1m"})
	codes := map[int]int{}
	for i := 0; i < 8; i++ {
		codes[w.do("GET", "r.midway.test", "/ok", nil, "").Code]++
	}
	if codes[200] != 5 || codes[429] != 3 {
		t.Fatalf("rate limiting: %v", codes)
	}
	// Enough strikes jail the client even on allowed paths.
	w.now = w.now.Add(10 * time.Second)
	for i := 0; i < 3; i++ {
		w.do("GET", "r.midway.test", "/nope", nil, "")
	}
	if rec := w.do("GET", "r.midway.test", "/ok", nil, ""); rec.Code != 403 {
		t.Fatalf("jailed client served: %d", rec.Code)
	}
	if !strings.Contains(w.log.String(), "client jailed") || !strings.Contains(w.log.String(), "client=203.0.113.7") {
		t.Errorf("jailing not logged:\n%s", w.log)
	}
	w.now = w.now.Add(2 * time.Minute)
	if rec := w.do("GET", "r.midway.test", "/ok", nil, ""); rec.Code != 200 {
		t.Fatalf("jail did not expire: %d", rec.Code)
	}
}

// Finding #114: strikes and the jail belong to one route. A client jailed
// on one route is served on the others, and strikes on different routes
// don't add up.
func TestJailIsPerRoute(t *testing.T) {
	w := newWorld(t,
		api.GateRoute{Host: "a.midway.test", Access: "public", Paths: []string{"/ok"}, Jail: "4/1m"},
		api.GateRoute{Host: "b.midway.test", Access: "public", Paths: []string{"/ok"}, Jail: "4/1m"})
	for i := range 3 {
		w.do("GET", "a.midway.test", "/nope"+strconv.Itoa(i), nil, "")
		w.do("GET", "b.midway.test", "/nope"+strconv.Itoa(i), nil, "")
	}
	// Six strikes in all, three per route: nobody is jailed anywhere.
	for _, h := range []string{"a.midway.test", "b.midway.test"} {
		if rec := w.do("GET", h, "/ok", nil, ""); rec.Code != 200 {
			t.Fatalf("%s after 3 of its 4 strikes: %d", h, rec.Code)
		}
	}
	w.do("GET", "a.midway.test", "/nope", nil, "")
	if rec := w.do("GET", "a.midway.test", "/ok", nil, ""); rec.Code != 403 {
		t.Fatalf("not jailed on the route it struck: %d", rec.Code)
	}
	if rec := w.do("GET", "b.midway.test", "/ok", nil, ""); rec.Code != 200 {
		t.Fatalf("jailed on a route it didn't strike out on: %d", rec.Code)
	}
	if !w.jailedOn("a.midway.test", "203.0.113.7") || w.jailedOn("b.midway.test", "203.0.113.7") || len(w.g.Jailed()) != 1 {
		t.Fatalf("jail: %+v", w.g.Jailed())
	}
}

// Finding #114: a burst of allowed requests that overruns the rate is one
// strike, not one per refused request, so it can't jail its own user.
func TestRateRefusalIsOneStrikePerWindow(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "r.midway.test", Access: "public", Paths: []string{"/ok"}}) // default 20/s burst 40, 30/10m
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := w.do("GET", "r.midway.test", "/ok", nil, "").Code
			mu.Lock()
			codes[c]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[200] != 40 || codes[429] != 160 || codes[403] != 0 {
		t.Fatalf("burst of 200 allowed requests: %v", codes)
	}
	w.now = w.now.Add(5 * time.Second)
	if rec := w.do("GET", "r.midway.test", "/ok", nil, ""); rec.Code != 200 {
		t.Fatalf("the burst jailed its own client: %d", rec.Code)
	}
	// It is still a strike: one per window, added to the others.
	w2 := newWorld(t, api.GateRoute{Host: "r.midway.test", Access: "public", Paths: []string{"/ok"}, Rate: "1/s", Jail: "3/1m"})
	for range 10 {
		w2.do("GET", "r.midway.test", "/ok", nil, "")
	}
	w2.now = w2.now.Add(10 * time.Second)
	w2.do("GET", "r.midway.test", "/nope", nil, "")
	if rec := w2.do("GET", "r.midway.test", "/ok", nil, ""); rec.Code == 403 {
		t.Fatal("jailed after two strikes of three")
	}
	w2.now = w2.now.Add(10 * time.Second)
	w2.do("GET", "r.midway.test", "/nope", nil, "")
	if rec := w2.do("GET", "r.midway.test", "/ok", nil, ""); rec.Code != 403 {
		t.Fatalf("rate strike plus two path strikes didn't jail: %d", rec.Code)
	}
}

// Finding #114: requests another site's page makes a browser send are
// refused as usual but never strike, so a web page can't get its visitors
// jailed. Another route's page ("same-site") is treated the same.
func TestCrossSiteRequestsDontStrike(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "r.midway.test", Access: "public", Paths: []string{"/ok"}, Rate: "1000/s", Jail: "5/1m"})
	for _, site := range []string{"cross-site", "same-site"} {
		for i := range 40 {
			h := map[string]string{"Sec-Fetch-Site": site}
			if rec := w.do("GET", "r.midway.test", "/img"+strconv.Itoa(i)+".png", h, ""); rec.Code != 404 {
				t.Fatalf("%s request for a path that isn't served: %d", site, rec.Code)
			}
			if rec := w.do("GET", "r.midway.test", "/ok/../x", h, ""); rec.Code != 400 {
				t.Fatalf("%s request for a non-canonical path: %d", site, rec.Code)
			}
		}
	}
	if rec := w.do("GET", "r.midway.test", "/ok", nil, ""); rec.Code != 200 || len(w.g.Jailed()) != 0 {
		t.Fatalf("a page's requests jailed its visitor: %d %+v", rec.Code, w.g.Jailed())
	}
	// The same requests from the user's own navigation, or from a client
	// that says nothing, do count.
	for i, site := range []string{"none", "same-origin", "", "none", "same-origin"} {
		h := map[string]string{}
		if site != "" {
			h["Sec-Fetch-Site"] = site
		}
		if rec := w.do("GET", "r.midway.test", "/nope", h, ""); rec.Code != 404 {
			t.Fatalf("strike %d: %d", i, rec.Code)
		}
	}
	if rec := w.do("GET", "r.midway.test", "/ok", nil, ""); rec.Code != 403 {
		t.Fatalf("five strikes of five: %d", rec.Code)
	}
}

// An IPv6 client is its /64, so rotating addresses inside it doesn't
// escape the rate limit or the jail; IPv4 stays per address.
func TestIPv6Aggregation(t *testing.T) {
	const host = "r.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/ok"}, Rate: "3/m", Jail: "3/1m"})
	codes := map[int]int{}
	for i := range 10 {
		codes[w.doFrom("[2001:db8:1:2::"+strconv.FormatInt(int64(i+1), 16)+"]:443", "GET", host, "/ok", nil, "").Code]++
	}
	if codes[200] != 3 || codes[429] != 7 {
		t.Fatalf("rotating within a /64: %v", codes)
	}
	if rec := w.doFrom("[2001:db8:1:3::1]:443", "GET", host, "/ok", nil, ""); rec.Code != 200 {
		t.Fatalf("another /64 limited: %d", rec.Code)
	}
	w.now = w.now.Add(time.Minute)
	for i := range 3 {
		w.doFrom("[2001:db8:1:2:"+strconv.Itoa(i+1)+"::1]:443", "GET", host, "/nope", nil, "")
	}
	if rec := w.doFrom("[2001:db8:1:2:ffff::9]:443", "GET", host, "/ok", nil, ""); rec.Code != 403 {
		t.Fatalf("the /64 isn't jailed after its strikes: %d", rec.Code)
	}
	if !w.jailedOn(host, "2001:db8:1:2::/64") {
		t.Fatalf("jail: %+v", w.g.Jailed())
	}
	// The upstream still learns the exact address.
	w2 := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	e := decodeEcho(t, w2.doFrom("[2001:db8::5]:443", "GET", "app.midway.test", "/", nil, ""))
	if strings.Join(e.Headers["Midway-Client-Ip"], "") != "2001:db8::5" || strings.Join(e.Headers["Forwarded"], "") != `for="[2001:db8::5]";proto=https;host=app.midway.test` {
		t.Fatalf("exact client address: %v", e.Headers)
	}
	for ip, want := range map[string][]string{"198.51.100.1": {"198.51.100.1"}, "::ffff:198.51.100.1": {"198.51.100.1"},
		"2001:db8:a:bcd:c:d:e:f": {"2001:db8:a:bcd::/64", "2001:db8:a:b00::/56", "2001:db8:a::/48"}, "not an address": {"not an address"}} {
		keys, n := clientKeys(ip)
		if strings.Join(keys[:n], " ") != strings.Join(want, " ") {
			t.Errorf("clientKeys(%s) = %q", ip, keys[:n])
		}
	}
}

// Finding #73: a /48 is 65,536 /64s. Its /56 and the /48 itself are
// counted too, with 4 and 16 times one client's allowance, so rotating
// through /64s buys a few clients' worth and not 65,536.
func TestIPv6WiderPrefixes(t *testing.T) {
	const host = "r.midway.test"
	addr := func(site, subnet, n int) string { // 2001:db8:<site>:<subnet>::<n>
		return "[2001:db8:" + strconv.FormatInt(int64(site), 16) + ":" + strconv.FormatInt(int64(subnet), 16) + "::" + strconv.FormatInt(int64(n+1), 16) + "]:443"
	}
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/ok"}, Rate: "10/h", Jail: "5/1h"})
	// A new /64 for every request, all in one /56: 4 clients' worth.
	codes := map[int]int{}
	for i := range 100 {
		codes[w.doFrom(addr(1, i, 0), "GET", host, "/ok", nil, "").Code]++
	}
	if codes[200] != 40 {
		t.Fatalf("rotating /64s inside one /56: %v, want 40 served", codes)
	}
	// A new /56 for every request, all in one /48: 16 clients' worth, of
	// which the first /56 already used 40.
	codes = map[int]int{}
	for i := range 250 {
		codes[w.doFrom(addr(1, (i+1)<<8, 0), "GET", host, "/ok", nil, "").Code]++
	}
	if codes[200] != 120 {
		t.Fatalf("rotating /56s inside one /48: %v, want 120 more served", codes)
	}
	// Another /48 has its own allowance; so does an IPv4 address.
	if rec := w.doFrom(addr(2, 0, 0), "GET", host, "/ok", nil, ""); rec.Code != 200 {
		t.Fatalf("another /48: %d", rec.Code)
	}

	// Strikes spread over /64s add up at the /56 (4 times the threshold)
	// and the /48 (16 times), and the prefix is jailed.
	w = newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/ok"}, Rate: "100000/s", Jail: "5/1h"})
	for i := range 19 {
		w.doFrom(addr(1, i, 0), "GET", host, "/nope", nil, "")
	}
	if rec := w.doFrom(addr(1, 200, 0), "GET", host, "/ok", nil, ""); rec.Code != 200 {
		t.Fatalf("19 strikes from 19 /64s jailed the /56 (threshold 20): %d", rec.Code)
	}
	w.doFrom(addr(1, 19, 0), "GET", host, "/nope", nil, "")
	if rec := w.doFrom(addr(1, 200, 0), "GET", host, "/ok", nil, ""); rec.Code != 403 || !w.jailedOn(host, "2001:db8:1::/56") {
		t.Fatalf("20 strikes from 20 /64s of one /56: %d %+v", rec.Code, w.g.Jailed())
	}
	if rec := w.doFrom(addr(1, 0x100, 0), "GET", host, "/ok", nil, ""); rec.Code != 200 {
		t.Fatalf("the next /56 is jailed with it: %d", rec.Code)
	}
	for i := range 60 { // 20 so far; 60 more from other /56s make 80 = 16 x 5
		w.doFrom(addr(1, (i+1)<<8, 0), "GET", host, "/nope", nil, "")
	}
	if rec := w.doFrom(addr(1, 0xff00, 0), "GET", host, "/ok", nil, ""); rec.Code != 403 || !w.jailedOn(host, "2001:db8:1::/48") {
		t.Fatalf("80 strikes from one /48: %d %+v", rec.Code, w.g.Jailed())
	}
	if rec := w.doFrom(addr(2, 0, 0), "GET", host, "/ok", nil, ""); rec.Code != 200 {
		t.Fatalf("another /48 jailed too: %d", rec.Code)
	}
}

// Finding #73: a client may have only so many requests in flight on a
// route (twice the burst, at least 16), however slowly it sends or reads
// them; other clients and other routes are not affected.
func TestInFlightCap(t *testing.T) {
	w := newWorld(t,
		api.GateRoute{Host: "a.midway.test", Access: "public", Paths: []string{"/"}, Rate: "8/s"},
		api.GateRoute{Host: "b.midway.test", Access: "public", Paths: []string{"/"}, Rate: "8/s"})
	var wg sync.WaitGroup
	hold := func(remote string, n int) {
		before := w.held.Load()
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if rec := w.doFrom(remote, "GET", "a.midway.test", "/hold", nil, ""); rec.Code != 200 {
					t.Errorf("held request: %d", rec.Code)
				}
			}()
		}
		for i := 0; w.held.Load() != before+int32(n); i++ {
			if i > 2000 {
				t.Fatalf("%d of %d requests reached the upstream", w.held.Load()-before, n)
			}
			time.Sleep(time.Millisecond)
		}
	}
	const client = "203.0.113.7:1"
	hold(client, 8)
	w.now = w.now.Add(time.Second) // the rate allows 8 more
	hold(client, 8)
	w.now = w.now.Add(time.Second)
	// 16 in flight: the rate has room, the client doesn't.
	if rec := w.doFrom(client, "GET", "a.midway.test", "/", nil, ""); rec.Code != 429 {
		t.Fatalf("17th request in flight: %d", rec.Code)
	}
	if rec := w.doFrom("203.0.113.8:1", "GET", "a.midway.test", "/", nil, ""); rec.Code != 200 {
		t.Fatalf("another client: %d", rec.Code)
	}
	if rec := w.doFrom(client, "GET", "b.midway.test", "/", nil, ""); rec.Code != 200 {
		t.Fatalf("the same client on another route: %d", rec.Code)
	}
	w.letGo()
	wg.Wait()
	if rec := w.doFrom(client, "GET", "a.midway.test", "/", nil, ""); rec.Code != 200 {
		t.Fatalf("after the held requests finished: %d", rec.Code)
	}
	w.g.limits.mu.Lock()
	n := len(w.g.limits.inflight)
	w.g.limits.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d in-flight entries left with nothing in flight", n)
	}
}

// Full tables evict the least recently used entry instead of being wiped,
// so a flood of new clients doesn't reset an active offender.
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

	w := newWorld(t, api.GateRoute{Host: "r.midway.test", Access: "public", Paths: []string{"/ok"}, Rate: "2/m", Jail: "1000/1m"})
	w.g.limits.buckets = newLRU[*bucket](3)
	w.g.limits.strikes = newLRU[*strikes](3)
	attacker := "198.51.100.66:1"
	for range 3 {
		w.doFrom(attacker, "GET", "r.midway.test", "/ok", nil, "")
	}
	for i := range 50 {
		w.doFrom("192.0.2."+strconv.Itoa(i+1)+":1", "GET", "r.midway.test", "/ok", nil, "")
		// The attacker keeps hammering, so its bucket stays recent.
		if rec := w.doFrom(attacker, "GET", "r.midway.test", "/ok", nil, ""); rec.Code != 429 {
			t.Fatalf("attacker's bucket reset after %d new clients: %d", i+1, rec.Code)
		}
	}
	if w.g.limits.buckets.len() != 3 || w.g.limits.strikes.len() > 3 {
		t.Fatalf("tables grew: %d %d", w.g.limits.buckets.len(), w.g.limits.strikes.len())
	}
}

// The sliding strike count forgets old strikes and never grows per client.
func TestStrikeWindow(t *testing.T) {
	var s strikes
	t0 := time.Unix(1_000_000, 0)
	const win = time.Minute
	if n := s.add(t0, win); n != 1 {
		t.Fatalf("first strike counts %v", n)
	}
	if n := s.add(t0.Add(30*time.Second), win); n != 2 {
		t.Fatalf("second strike in the window counts %v", n)
	}
	// 70 s in: the first window's two strikes still weigh 50/60.
	if n := s.add(t0.Add(70*time.Second), win); n < 2.6 || n > 2.7 {
		t.Fatalf("strike in the next window counts %v", n)
	}
	// Three windows later nothing is left of them.
	if n := s.add(t0.Add(5*time.Minute), win); n != 1 {
		t.Fatalf("strike after a quiet time counts %v", n)
	}
}

// Round 10: the lookups an MCP client makes before its first request (OAuth
// protected-resource and authorization-server metadata, OIDC discovery)
// were each a strike on a route that serves only /mcp. A few connects
// jailed the address, which for a hosted connector is shared by everyone
// who uses it. They are answered 404 and are no strikes; other paths
// outside the route's, and writes under /.well-known/, still are.
func TestDiscoveryProbesAreNoStrikes(t *testing.T) {
	const host = "mcp.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/mcp"}, Methods: []string{"GET", "POST"}})
	const egress = "192.0.2.10:40000"
	for connect := 0; connect < 20; connect++ {
		w.now = w.now.Add(5 * time.Second) // within the route's rate
		for _, p := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource",
			"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
			if rec := w.doFrom(egress, "GET", host, p, nil, ""); rec.Code != http.StatusNotFound {
				t.Fatalf("GET %s: %d, want 404", p, rec.Code)
			}
		}
		if rec := w.doFrom(egress, "POST", host, "/mcp", nil, "{}"); rec.Code != http.StatusOK {
			t.Fatalf("after %d connects /mcp answers %d", connect+1, rec.Code)
		}
	}
	// Anything else outside the route still counts.
	const scanner = "192.0.2.11:40000"
	jailed := false
	for i := 0; i < 40 && !jailed; i++ {
		w.now = w.now.Add(5 * time.Second)
		w.doFrom(scanner, "POST", host, "/.well-known/x", nil, "{}")
		w.doFrom(scanner, "GET", host, "/admin", nil, "")
		jailed = w.doFrom(scanner, "POST", host, "/mcp", nil, "{}").Code == http.StatusForbidden
	}
	if !jailed {
		t.Fatal("requests outside the route's paths no longer jail")
	}
}
