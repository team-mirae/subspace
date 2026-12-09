// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// An upgraded connection (a WebSocket) is checked once, when it is opened,
// and then copied byte for byte for as long as both ends like. The gate
// keeps track of the open ones so that they end when what admitted them
// does: the visitor's session, the route as it was, or the gate's lease on
// its configuration (finding #91). An ordinary request is not cut short
// that way; it was allowed when it started and ends by itself.

// upgrades are the open upgraded connections.
type upgrades struct {
	mu   sync.Mutex
	open map[*exchange]struct{}
	// bySite counts the upgrade requests being served (from before the
	// upstream answers until the connection ends), by site.
	bySite map[netip.Addr]int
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

// add registers an upgraded connection and starts its session's clock.
func (u *upgrades) add(x *exchange) {
	u.mu.Lock()
	if u.open == nil {
		u.open = map[*exchange]struct{}{}
	}
	u.open[x] = struct{}{}
	if !x.until.IsZero() {
		x.timer = time.AfterFunc(x.until.Sub(x.g.now()), x.cancel)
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

// close ends the connections of the route filed under key, or all of them
// if key is empty, and returns how many.
func (u *upgrades) close(key string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for x := range u.open {
		if key == "" || x.rt.key() == key {
			x.cancel() // the proxy closes both ends, and the exchange removes itself
			n++
		}
	}
	return n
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

// endRoutes closes the upgraded connections of every route in old that
// doesn't continue in the routes now served.
func (g *Gate) endRoutes(old, routes map[string]*route) {
	for host, was := range old {
		if !continues(was, routes[host]) {
			if n := g.upgrades.close(was.key()); n > 0 {
				g.log.Info("upgraded connections closed: the route ended or changed", "route", host, "connections", n)
			}
		}
	}
}

// watchLease arranges for the upgraded connections to end with cfg's lease,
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
			g.log.Info("upgraded connections closed: the configuration lease ended", "connections", n)
		}
	})
}
