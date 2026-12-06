// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// A request may wait for its upstream's headers past LongWaitAfter only
// while its site holds fewer than its share of such waits; others end with
// 504 then, as all did before round 7. A site that sends requests to a
// hung upstream path holds its connections for LongWaitAfter, not for the
// whole header timeout, and long polls of other sites keep working.
// Scaled down: 150 ms before a wait is long, 2 long waits per site.
func TestLongWaitsPerSite(t *testing.T) {
	if LongWaitAfter > time.Minute || DefaultMaxLongWaitsPerSite <= 0 {
		t.Fatalf("long waits: after %s, %d per site", LongWaitAfter, DefaultMaxLongWaitsPerSite)
	}
	const host = "app.zeropoint.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Rate: "100/s"})
	release := make(chan struct{})
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/poll":
			select {
			case <-release:
				io.WriteString(rw, "event")
			case <-r.Context().Done():
			}
		case "/quick":
			io.WriteString(rw, "now")
		default:
			return false
		}
		return true
	}
	w.g.waitAfter = 150 * time.Millisecond
	w.g.SetMaxLongWaitsPerSite(2)
	site := netip.MustParseAddr("198.51.100.0")

	// Answers within waitAfter take no long wait.
	for range 5 {
		if rec := w.doFrom("198.51.100.1:1000", "GET", host, "/quick", nil, ""); rec.Code != 200 {
			t.Fatalf("a quick answer: %d", rec.Code)
		}
	}
	if n := w.g.longWaits.held(site); n != 0 {
		t.Fatalf("quick answers hold %d long waits", n)
	}

	type result struct {
		code int
		took time.Duration
	}
	poll := func(remote string, out chan<- result) {
		start := time.Now()
		rec := w.doFrom(remote, "GET", host, "/poll", nil, "")
		out <- result{rec.Code, time.Since(start)}
	}
	held := make(chan result, 8)
	for i := range 2 {
		go poll("198.51.100."+string(rune('1'+i))+":1000", held)
	}
	time.Sleep(300 * time.Millisecond)
	if n := w.g.longWaits.held(site); n != 2 {
		t.Fatalf("two polls past waitAfter hold %d long waits", n)
	}
	// The site's third ends at waitAfter with 504.
	cut := make(chan result, 1)
	go poll("198.51.100.9:1000", cut)
	select {
	case r := <-cut:
		if r.code != http.StatusGatewayTimeout || r.took > 2*time.Second {
			t.Fatalf("a third long wait of one site: %d after %s", r.code, r.took)
		}
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("a third long wait of one site waits on")
	}
	// Another site's long poll waits on.
	other := make(chan result, 1)
	go poll("203.0.113.5:1000", other)
	time.Sleep(300 * time.Millisecond)
	if n := w.g.longWaits.held(netip.MustParseAddr("203.0.113.0")); n != 1 {
		t.Fatalf("another site's poll holds %d long waits", n)
	}

	// The answers come: every waiting poll gets it, and the long waits are
	// given back.
	close(release)
	for range 2 {
		if r := <-held; r.code != 200 {
			t.Fatalf("a poll within the site's long waits: %d", r.code)
		}
	}
	if r := <-other; r.code != 200 {
		t.Fatalf("another site's poll: %d", r.code)
	}
	if n := w.g.longWaits.held(site); n != 0 {
		t.Fatalf("%d long waits still held after the answers", n)
	}
}
