// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// A proxied request is checked once, when it starts, and its answer is then
// copied for as long as both ends like: an upgraded connection (a
// WebSocket) byte for byte, an event stream, a chunked body or a long poll
// just the same. The gate keeps track of the open ones so that they end
// when what admitted them does: the visitor's session, the route as it
// was, or the gate's lease on its configuration (finding #91). Only
// upgraded connections used to be tracked, and a stream that was no
// upgrade went on after all three (round 10). A request that is over
// before any of them is not affected.

// upgrades are the proxied requests in progress, upgraded or not.
type upgrades struct {
	mu   sync.Mutex
	open map[*exchange]struct{}
	// bySite counts the upgrade requests being served (from before the
	// upstream answers until the connection ends), by site.
	bySite map[netip.Addr]int
	// stopping: endless streams end, those that are open and those that
	// still begin (Gate.EndStreams).
	stopping bool
}

// endless reports whether an answer is a stream of events that a page listens
// to (an EventSource, the GET stream of an MCP client), which only its reader
// ends. The answer to a POST may have the same type and is as long as what
// was asked for: a tool's result, a model's text.
func endless(resp *http.Response) bool {
	ct, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	return resp.Request.Method == http.MethodGet && strings.EqualFold(strings.TrimSpace(ct), "text/event-stream")
}

// EndStreams ends the event streams that never finish (endless), now and from
// here on. For a server that stops: http.Server.Shutdown waits for requests in
// progress, so one page that listens would hold it up for as long as it
// waits. (It doesn't wait for WebSockets.) A browser opens the stream again by
// itself.
func (g *Gate) EndStreams() {
	u := &g.upgrades
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stopping = true
	for x := range u.open {
		if x.endless {
			x.end()
		}
	}
}

// isEndless notes that x's answer never finishes.
func (u *upgrades) isEndless(x *exchange) {
	u.mu.Lock()
	defer u.mu.Unlock()
	x.endless = true
	if u.stopping {
		x.end()
	}
}

// reserve counts an upgrade request from site in, unless the site has max
// being served already.
func (u *upgrades) reserve(site netip.Addr, max int) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.bySite[site] >= max {
		return false
	}
	if u.bySite == nil {
		u.bySite = map[netip.Addr]int{}
	}
	u.bySite[site]++
	return true
}

func (u *upgrades) unreserve(site netip.Addr) {
	u.mu.Lock()
	if u.bySite[site]--; u.bySite[site] <= 0 {
		delete(u.bySite, site)
	}
	u.mu.Unlock()
}

// add registers a proxied request and starts its session's clock.
func (u *upgrades) add(x *exchange) {
	u.mu.Lock()
	if u.open == nil {
		u.open = map[*exchange]struct{}{}
	}
	u.open[x] = struct{}{}
	if !x.until.IsZero() {
		x.timer = time.AfterFunc(x.until.Sub(x.g.now()), x.end)
	}
	u.mu.Unlock()
}

func (u *upgrades) remove(x *exchange) {
	u.mu.Lock()
	delete(u.open, x)
	if x.timer != nil {
		x.timer.Stop()
	}
	u.mu.Unlock()
}

// close ends the requests of the route filed under key, or all of them if
// key is empty, and returns how many.
func (u *upgrades) close(key string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for x := range u.open {
		if key == "" || x.rt.key() == key {
			x.end() // the proxy ends the answer (closes both ends of an upgraded connection), and the exchange removes itself
			n++
		}
	}
	return n
}

// end ends a request in progress because what admitted it has ended.
func (x *exchange) end() {
	x.endCut.Store(true)
	x.cancel()
}

// continues reports whether a connection admitted on the route as it was
// would be admitted on the route as it is now, by the same rules and to the
// same target. A change of rate, jail, body limit or review date doesn't
// concern a connection that is already open.
func continues(was, now *route) bool {
	if now == nil || now.broken != "" || now.up != was.up {
		return false
	}
	a, b := &was.GateRoute, &now.GateRoute
	return a.ID == b.ID && a.Host == b.Host && a.Access == b.Access && a.CrossOrigin == b.CrossOrigin &&
		slices.Equal(a.Paths, b.Paths) && slices.Equal(a.Methods, b.Methods) &&
		a.Geo == b.Geo && a.DenyAnonymizer == b.DenyAnonymizer
}

// routeEnded reports whether the route a connection was admitted on is no
// longer what the gate serves.
func (g *Gate) routeEnded(was *route) bool {
	g.mu.RLock()
	cfg, now := g.cfg, g.routes[was.Host]
	g.mu.RUnlock()
	return cfg == nil || g.now().After(cfg.LeaseExpires) || !continues(was, now)
}

// endRoutes ends the requests in progress on every route in old that
// doesn't continue in the routes now served.
func (g *Gate) endRoutes(old, routes map[string]*route) {
	for host, was := range old {
		if !continues(was, routes[host]) {
			if n := g.upgrades.close(was.key()); n > 0 {
				g.log.Info("open requests ended: the route ended or changed", "route", host, "requests", n)
			}
		}
	}
}

// watchLease arranges for the requests in progress to end with cfg's lease,
// unless a later configuration replaces it first. Called with installMu
// held.
func (g *Gate) watchLease(cfg *api.GateConfig) {
	if g.lease != nil {
		g.lease.Stop()
	}
	g.lease = time.AfterFunc(max(cfg.LeaseExpires.Sub(g.now()), 0)+time.Millisecond, func() {
		g.installMu.Lock()
		defer g.installMu.Unlock()
		if g.Config() != cfg {
			return
		}
		if !g.now().After(cfg.LeaseExpires) { // the clock was set back meanwhile
			g.watchLease(cfg)
			return
		}
		if n := g.upgrades.close(""); n > 0 {
			g.log.Info("open requests ended: the configuration lease ended", "requests", n)
		}
	})
}
