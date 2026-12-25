// SPDX-License-Identifier: BSD-2-Clause

// Package gate is midway, subspace's inbound gate (docs/spec.md §3e): it
// terminates TLS for published routes, applies each route's rules, checks
// access, and proxies to the mesh target over ordinary sockets (the local
// subspace daemon's tunnel).
//
// Rules per route: canonical paths only, path-prefix allowlist (no paths =
// nothing served), method allowlist (default GET, HEAD), body limit, and per
// client a rate, a number of requests in flight and a jail for repeat
// offenders (a client is an IPv4 address or an IPv6 /64, which is also
// counted as its /56 and /48). A request that stands still is cut off. A
// route whose rules can't be read is not served.
//
// Header hygiene: Host must name the route; client-sent forwarding,
// method-override, URL-rewrite and client-address headers, midway headers
// and cookies, and any header whose name contains "_" are stripped;
// Forwarded, X-Forwarded-* and Midway-Client-IP are set from the accepted
// TCP connection and the route; upstream cookies are made host-only and
// Clear-Site-Data origin-only.
//
// Access modes: public, and user (a coordinator-signed assertion turned
// into a short session; pages of other origins can't write or open
// WebSockets there). The mesh mode (device presence) fails closed until its
// design decision is made (spec §3e open question).
//
// The files: gate.go has the configuration and the request path, limits.go
// the per-client limits, exchange.go the per-request state and deadlines,
// headers.go the header rules, session.go user access, proxy.go the
// upstream transports, upgrades.go the lifetime of WebSockets and
// compress.go the optional gzip.
package gate

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/validate"
)

// ConfigSource returns the gate configuration. known is the Version of the
// configuration the gate holds, or 0 when it wants the configuration
// whatever its version (it has none, its lease is half over, or the lease
// is too short to wait in). A source that can wait may hold a call with a
// known version until the configuration is at another version, for a minute
// or two at most (see holdRoom), and returns ErrUnchanged when it gave up
// waiting. A source that can't wait ignores known and returns the
// configuration at once, as every source did before v0.5.8.
type ConfigSource func(ctx context.Context, known uint64) (*api.GateConfig, error)

// ErrUnchanged is a ConfigSource's answer when the configuration is still
// at the version the gate named. The gate keeps what it has. Its lease is
// not extended: only a configuration does that.
var ErrUnchanged = errors.New("gate: configuration unchanged")

// Gate serves routes. It is safe for concurrent use.
type Gate struct {
	source ConfigSource
	log    *slog.Logger
	// errLog is where the proxies report what they can't answer for (an
	// upstream that broke off mid-body). Through the structured handler,
	// like everything else: the texts quote what the other side sent.
	errLog *stdlog.Logger
	now    func() time.Time
	secret []byte // session HMAC key (sessions don't survive restarts)
	port   string // the public listener's port, the only one accepted in Host

	// How long a read of a request body, and a write of a response, may
	// stand still (ReadIdle, WriteIdle).
	readIdle, writeIdle time.Duration
	// The slowest a transfer may be (MinRate, ProgressGrace); none if
	// minRate is 0.
	minRate       int64
	progressGrace time.Duration
	// upgradesPerSite is how many WebSockets one site may have open
	// (DefaultMaxUpgradesPerSite); no limit if 0.
	upgradesPerSite int
	// headerWait is how long an upstream may take to start its answer
	// (UpstreamHeaderTimeout), and maxHeader the most bytes the answer's
	// headers may hold (UpstreamMaxHeader).
	headerWait time.Duration
	maxHeader  int
	// After waitAfter (LongWaitAfter) a request waits on for its
	// upstream's headers only while its site holds fewer than
	// longWaitsPerSite such waits (DefaultMaxLongWaitsPerSite; 0: no limit).
	waitAfter        time.Duration
	longWaitsPerSite int
	longWaits        siteCount

	mu     sync.RWMutex
	cfg    *api.GateConfig
	cfgAt  time.Time         // when cfg arrived, by this host's clock
	routes map[string]*route // by host
	jtis   map[string]time.Time
	limits *limits
	bufs   bufPool // the proxies' copy buffers
	gzip   gzipBudget

	upgrades upgrades // open upgraded connections (WebSockets)

	// refreshMu serializes Refresh, the fetch included. installMu guards
	// what installing a configuration touches besides the fields under mu:
	// unserved remembers which refused routes were already reported (by
	// route and reason), so a route that stays broken is one log line, not
	// one per refresh; lease ends the upgraded connections with the
	// configuration's lease.
	refreshMu sync.Mutex
	installMu sync.Mutex
	unserved  map[string]bool
	lease     *time.Timer
	onConfig  func()
}

type route struct {
	api.GateRoute
	up       *upstream // the transport to the target; kept across refreshes
	proxy    *httputil.ReverseProxy
	rate     rateSpec
	jail     jailSpec
	inflight int // requests one client may have in flight
	// broken is why the route is not served ("" when it is). A rule that
	// doesn't parse closes the route: falling back to a default would turn
	// an operator's typo into a weaker rule than the one they asked for.
	broken string
}

// New returns a gate that refuses everything until the first config.
func New(source ConfigSource, log *slog.Logger) *Gate {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	sec := make([]byte, 32)
	rand.Read(sec)
	return &Gate{source: source, log: log, errLog: slog.NewLogLogger(log.Handler(), slog.LevelInfo), now: time.Now, secret: sec, port: "443",
		routes: map[string]*route{}, jtis: map[string]time.Time{},
		readIdle: ReadIdle, writeIdle: WriteIdle, minRate: MinRate, progressGrace: ProgressGrace,
		upgradesPerSite: DefaultMaxUpgradesPerSite, headerWait: UpstreamHeaderTimeout, maxHeader: UpstreamMaxHeader,
		waitAfter: LongWaitAfter, longWaitsPerSite: DefaultMaxLongWaitsPerSite, limits: newLimits(), unserved: map[string]bool{},
		gzip: gzipBudget{max: int64(CompressMemory(defaultMemory))}}
}

// OnConfig registers f to be called after every configuration the gate
// takes on (for certificate management). Call it before Run.
func (g *Gate) OnConfig(f func()) { g.onConfig = f }

// SetPort sets the public listener's port (default 443). Call it before
// serving. A Host header may carry this port; any other port is refused.
func (g *Gate) SetPort(port string) { g.port = port }

// SetMaxUpgradesPerSite sets how many WebSockets one site (an IPv4 /24 or
// an IPv6 /48) may have open at once (default DefaultMaxUpgradesPerSite;
// below 1, no limit). Call it before serving.
func (g *Gate) SetMaxUpgradesPerSite(n int) { g.upgradesPerSite = max(n, 0) }

// SetMaxLongWaitsPerSite sets how many requests of one site (an IPv4 /24
// or an IPv6 /48) may wait longer than LongWaitAfter for their upstream to
// start an answer (default DefaultMaxLongWaitsPerSite; below 1, no limit:
// every request may wait the whole upstream header timeout). Call it
// before serving.
func (g *Gate) SetMaxLongWaitsPerSite(n int) { g.longWaitsPerSite = max(n, 0) }

// SetUpstreamHeaderTimeout sets how long an upstream may take to start its
// answer, the longest a long poll may hold back its headers (default
// UpstreamHeaderTimeout; below 1 s, the default). Call it before the first
// Refresh.
func (g *Gate) SetUpstreamHeaderTimeout(d time.Duration) {
	if d < time.Second {
		d = UpstreamHeaderTimeout
	}
	g.headerWait = d
}

// SetMaxUpstreamHeader sets how many bytes the headers of an upstream's
// answer may hold (default UpstreamMaxHeader; below 1, the default). Call
// it before the first Refresh.
func (g *Gate) SetMaxUpstreamHeader(n int) {
	if n < 1 {
		n = UpstreamMaxHeader
	}
	g.maxHeader = n
}

// Refresh asks the source for the configuration once. A source that waits
// for changes (ErrUnchanged) can make this take as long as it waits;
// requests are served from the current configuration meanwhile.
func (g *Gate) Refresh(ctx context.Context) error {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	known := g.knownVersion()
	cfg, err := g.source(ctx, known)
	switch {
	case errors.Is(err, ErrUnchanged) && known != 0:
		return nil
	case errors.Is(err, ErrUnchanged):
		return errors.New("gate: the source answered \"unchanged\" to a request for the whole configuration")
	case err != nil:
		return err
	case cfg == nil:
		return errors.New("gate: the source returned no configuration")
	}
	g.install(cfg)
	if g.onConfig != nil {
		g.onConfig()
	}
	return nil
}

// holdRoom is how much of a lease must be left when the gate stops naming
// its version. A call that names it may have started just before and be
// held; it has to come back (a source holds one for a minute or two at
// most) and be followed by the fetch that renews the lease, with time for
// that fetch to fail and be tried again.
const holdRoom = 3 * time.Minute

// knownVersion is the version the gate tells the source it holds: its
// configuration's, for the first half of the lease that configuration came
// with. After that it asks for the whole configuration, changed or not, so
// that the lease is renewed well before it ends even if the source would
// rather keep answering "unchanged". A lease whose second half is shorter
// than holdRoom is never waited in: the gate asks for the whole
// configuration every time, as it did before v0.5.8. (The lease is measured
// from when it arrived by this host's clock, so a gate whose clock is far
// ahead of the coordinator's sees a short one, and falls back the same way.)
func (g *Gate) knownVersion() uint64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.cfg == nil {
		return 0
	}
	half := g.cfg.LeaseExpires.Sub(g.cfgAt) / 2
	if half < holdRoom || !g.now().Before(g.cfgAt.Add(half)) {
		return 0
	}
	return g.cfg.Version
}

// install makes cfg the configuration requests are served from.
func (g *Gate) install(cfg *api.GateConfig) {
	g.installMu.Lock()
	defer g.installMu.Unlock()
	pool := x509.NewCertPool()
	if root, err := x509.ParseCertificate(cfg.MeshRoot); err == nil {
		pool.AddCert(root)
	}
	revoked := api.NewRevokedSet(cfg.RevokedSerials)
	// Written out once for the whole table, not once per route.
	rootKey, revKey := string(cfg.MeshRoot), revokedKey(cfg.RevokedSerials)
	g.mu.RLock()
	old := g.routes
	g.mu.RUnlock()
	routes := map[string]*route{}
	reported := map[string]bool{}
	report := func(r api.GateRoute, why string) {
		k := r.ID + "\x00" + r.Host + "\x00" + why
		if reported[k] = true; !g.unserved[k] {
			g.log.Error("route not served", "route", r.Host, "id", r.ID, "why", why)
		}
	}
	for _, r := range cfg.Routes {
		// A name outside the gate domain is not a route of this gate: it
		// gets no certificate and no listener entry (finding #91).
		if err := routeHost(r.Host, cfg.GateDomain); err != nil {
			report(r, err.Error())
			continue
		}
		rt := &route{GateRoute: r}
		var err error
		if rt.rate, err = parseRate(r.Rate); err != nil {
			rt.broken = err.Error()
		} else if rt.jail, err = parseJail(r.Jail); err != nil {
			rt.broken = err.Error()
		} else if err = targetAddr(r.TargetIP); err != nil {
			rt.broken = err.Error()
		}
		if rt.broken != "" {
			report(r, rt.broken)
		}
		rt.inflight = rt.rate.inFlight()
		// The route keeps its transport, and the connections it holds, for
		// as long as nothing they depend on changes: the same target and
		// root, and no certificate they were opened with newly revoked.
		key := upstreamKeyOf(r, rootKey)
		if was := old[r.Host]; was != nil && was.up.key == key && was.up.admit(revoked, revKey) {
			rt.up = was.up
		} else {
			rt.up = newUpstream(key, pool, revoked, revKey, g.headerWait, g.maxHeader)
		}
		rt.proxy = g.newProxy(rt)
		routes[r.Host] = rt
	}
	g.unserved = reported
	g.mu.Lock()
	g.cfg, g.cfgAt, g.routes = cfg, g.now(), routes
	g.mu.Unlock()
	// A transport no route uses any more gives its idle connections back
	// now; the ones still carrying a request close when it ends.
	for host, was := range old {
		if now := routes[host]; now == nil || now.up != was.up {
			was.up.closeIdle()
		}
	}
	g.endRoutes(old, routes)
	g.watchLease(cfg)
}

// targetAddr is the rule for the address a route is proxied to (a variable
// for tests, whose upstreams listen on loopback). A route's target is a
// node, and a mesh's addresses are private unicast ones (RFC 1918 or
// unique local, validate.MeshCIDR). So an address that is this host
// itself, link-local, public or no address at all is not a node, whatever
// the configuration says, and the gate opens no connection to it.
var targetAddr = func(ip netip.Addr) error {
	if ip = ip.Unmap(); !ip.IsValid() || !ip.IsPrivate() {
		return fmt.Errorf("target address %v is not a mesh address", ip)
	}
	return nil
}

// Unserved reports why a gate whose gate domain is gateDomain does not
// serve route r, or "" if it does: its name is not directly under the gate
// domain, its rate or jail can't be read, or its target is not a mesh
// address (the same checks, in the same
// order, as install). `midway routes` prints it, so that a rule which
// closes a route is seen, and put right on the coordinator, before a gate
// is started on it.
func Unserved(r api.GateRoute, gateDomain string) string {
	if err := routeHost(r.Host, gateDomain); err != nil {
		return err.Error()
	}
	if _, err := parseRate(r.Rate); err != nil {
		return err.Error()
	}
	if _, err := parseJail(r.Jail); err != nil {
		return err.Error()
	}
	if err := targetAddr(r.TargetIP); err != nil {
		return err.Error()
	}
	return ""
}

// routeHost checks that host is a route name of this gate: one DNS label
// directly under the gate domain, in the lowercase form the listener
// compares Host and SNI against.
func routeHost(host, gateDomain string) error {
	if err := validate.Domain(gateDomain); err != nil {
		return fmt.Errorf("gate domain: %w", err)
	}
	label, ok := strings.CutSuffix(host, "."+gateDomain)
	if !ok || !dnsLabel(label) {
		return fmt.Errorf("host %q is not a name directly under the gate domain %s", host, gateDomain)
	}
	return nil
}

// dnsLabel reports whether s is one hostname label: 1-63 lowercase letters,
// digits and inner hyphens.
func dnsLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0 && i < len(s)-1) {
			return false
		}
	}
	return true
}

// Run keeps the configuration current until ctx is done: it calls Refresh
// once per interval on average. With a source that answers at once that is
// a fetch every interval, as before. With one that holds the call until
// something changes, the next call follows the answer directly, so a change
// arrives when it is made and nothing is fetched while nothing changes
// (finding G4).
func (g *Gate) Run(ctx context.Context, every time.Duration) {
	p := pacer{every: every, tokens: pacerBurst, last: time.Now()}
	for {
		if wait := p.next(time.Now()); wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			continue
		}
		if err := g.Refresh(ctx); err != nil && ctx.Err() == nil {
			g.log.Warn("config refresh failed; serving from cache until the lease ends", "err", err)
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// pacerBurst is how many fetches may follow each other directly: the one
// that returns a change, and the one that then waits for the next.
const pacerBurst = 2

// pacer spaces fetches: one per interval, saved up to pacerBurst. A call
// that was held for an interval or longer has earned its successor, so
// waiting for changes costs no pause; answers that come back at once use
// the savings up and are then paced, whatever the source is or does.
type pacer struct {
	every  time.Duration
	tokens float64
	last   time.Time
}

// next reports how long to wait before the next fetch may start; at zero
// the fetch is accounted for and should start now.
func (p *pacer) next(now time.Time) time.Duration {
	if el := now.Sub(p.last); el > 0 && p.every > 0 {
		p.tokens = min(pacerBurst, p.tokens+float64(el)/float64(p.every))
	}
	p.last = now
	if p.tokens >= 1-1e-9 || p.every <= 0 {
		p.tokens = max(p.tokens-1, 0)
		return 0
	}
	return max(time.Duration((1-p.tokens)*float64(p.every)), time.Millisecond)
}

// Domain returns the gate domain, whose own name answers with the landing
// page, or "" while there is no configuration or its gate domain is not a
// domain name.
func (g *Gate) Domain() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.cfg == nil || validate.Domain(g.cfg.GateDomain) != nil {
		return ""
	}
	return g.cfg.GateDomain
}

// Hosts returns the route hosts (for certificate management): the names
// directly under the gate domain that the configuration has a route for.
func (g *Gate) Hosts() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []string
	for h := range g.routes {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// Config returns the current configuration (nil before the first).
func (g *Gate) Config() *api.GateConfig {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cfg
}

// ---- request handling ----

// origin is the web origin of a route (or of the gate domain).
func (g *Gate) origin(host string) string {
	if g.port == "443" {
		return "https://" + host
	}
	return "https://" + host + ":" + g.port
}

// hostName validates a Host header and returns the lowercased name. The
// only port accepted is the gate's own; anything else that isn't a plain DNS
// name is refused.
func (g *Gate) hostName(h string) (string, bool) {
	h = strings.ToLower(h)
	if name, port, err := net.SplitHostPort(h); err == nil {
		if port != g.port {
			return "", false
		}
		h = name
	}
	if h == "" || len(h) > 253 {
		return "", false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return "", false
		}
	}
	return h, true
}

// canonicalPath reports whether the request path is the one form every
// upstream reads the same way: absolute, already clean (a trailing slash is
// allowed), sent without unnecessary escapes (no RawPath, so no %2f), valid
// UTF-8 once decoded (so no overlong encoding of '/' or '.'), and free of
// the characters in pathRuneRefused.
func canonicalPath(u *url.URL) bool {
	p := u.Path
	if u.RawPath != "" || u.Opaque != "" || !strings.HasPrefix(p, "/") || !utf8.ValidString(p) || strings.ContainsFunc(p, pathRuneRefused) {
		return false
	}
	c := path.Clean(p)
	return p == c || p == c+"/"
}

// pathRuneRefused reports whether a decoded path may not contain r:
//
//   - ';' (path parameters), '\' and '%' (double encoding);
//   - control characters, including the C1 range and the Unicode line and
//     paragraph separators;
//   - characters that an upstream which normalizes Unicode (NFKC), or maps
//     it to a legacy code page, turns into '.', '/', '\', '%' or ';': a path
//     the allowlist read as one segment would be several there, or climb
//     out with "..". The horizontal ellipsis is not among them: it becomes
//     "...", which is no path element, and it is common in real titles.
//
// Other non-ASCII text (a Korean file name) is fine.
func pathRuneRefused(r rune) bool {
	switch {
	case r < 0x20, r >= 0x7f && r <= 0x9f, r == 0x2028, r == 0x2029:
		return true
	case r == ';', r == '\\', r == '%':
		return true
	}
	switch r {
	case 0x2024, 0x2025, 0xFE30, 0xFE52, 0xFF0E, // one and two dot leaders, small and fullwidth full stop
		0x2044, 0x2215, 0x29F8, 0xFF0F, // fraction, division, big and fullwidth solidus
		0x2216, 0x29F5, 0x29F9, 0xFE68, 0xFF3C, // set minus, reverse solidus operator, big, small and fullwidth reverse solidus
		0xFE6A, 0xFF05, 0xFE54, 0xFF1B: // small and fullwidth percent sign and semicolon
		return true
	}
	return false
}

// ServeHTTP is the public handler.
func (g *Gate) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	x := g.newExchange(rw, r)
	defer x.finish()
	defer func() {
		if !x.taken {
			connOf(r).noteRefused(r)
		}
	}()
	var w http.ResponseWriter = x
	host, ok := g.hostName(r.Host)
	if !ok {
		http.Error(w, "bad host", http.StatusBadRequest)
		return
	}
	// The request is for the name the connection was opened for: one route's
	// certificate doesn't carry requests for another (domain fronting past
	// whatever filters or logs by server name). A browser that reused a
	// connection across names (a wildcard certificate) retries on a new one
	// when told so. (A connection without a server name gets no route's
	// certificate where they come from ACME; with a static certificate it
	// is served by Host alone, as before.)
	if r.TLS != nil && r.TLS.ServerName != "" && !strings.EqualFold(strings.TrimSuffix(r.TLS.ServerName, "."), strings.TrimSuffix(host, ".")) {
		http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
		return
	}
	g.mu.RLock()
	cfg := g.cfg
	rt := g.routes[host]
	g.mu.RUnlock()
	if cfg == nil || g.now().After(cfg.LeaseExpires) {
		http.Error(w, "gate configuration unavailable", http.StatusServiceUnavailable) // fail closed
		return
	}
	if rt == nil {
		if host == cfg.GateDomain {
			io.WriteString(w, "midway\n")
			return
		}
		http.NotFound(w, r)
		return
	}
	if rt.broken != "" {
		http.Error(w, "route misconfigured", http.StatusServiceUnavailable) // fail closed
		return
	}
	x.rt, x.keys = rt, rt.limitKeys(x.ip)
	// A page on another site can make a visitor's browser send any number
	// of requests here (thirty <img> tags are enough). The browser marks
	// those, and they are refused like any other but never count as
	// strikes: otherwise any web page could get its visitors jailed
	// (finding #114). Routes are same-site with each other, so "same-site"
	// is another route's page and gets the same treatment. A client that
	// isn't a browser can send the header too; it then only dodges the
	// jail, not the refusals.
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		x.noStrike = true
	}
	switch g.limits.admit(rt, x.keys, g.now()) {
	case refusedJail:
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	case refusedRate, refusedBusy:
		x.strike(true)
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	defer g.limits.release(x.keys)
	x.taken = true
	connOf(r).noteInTime()
	// Geo and anonymizer lists aren't loaded yet; spec §3e: missing data makes
	// the rule fail closed for every route that uses it.
	if rt.Geo != "" || rt.DenyAnonymizer {
		http.Error(w, "route rule data unavailable", http.StatusForbidden)
		return
	}
	if !canonicalPath(r.URL) {
		x.strike(false)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if r.URL.Path == callbackPath && rt.Access == "user" {
		x.guardBody(r, 16<<10)
		g.callback(x, r)
		return
	}
	if !pathAllowed(rt.Paths, r.URL.Path) || !methodAllowed(rt.Methods, r.Method) {
		// Not a strike for a look under /.well-known/: clients that are
		// behaving ask there before their first request (an MCP client
		// for OAuth metadata, four paths per connect), and the address
		// they come from is often shared, so a few connects jailed it for
		// everyone behind it (round 10). The answer is the same 404.
		if !discoveryProbe(r) {
			x.strike(false)
		}
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// Where a visitor's session counts, another origin's page may read
	// (which the browser's same-origin policy governs) but not write or
	// open a WebSocket, unless the route says it is an API for other
	// origins. Not a strike: the visitor didn't choose to send it.
	if rt.Access != "public" && !rt.CrossOrigin && fromAnotherOrigin(r, g.origin(rt.Host)) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	switch rt.Access {
	case "public":
	case "user":
		s, ok := g.session(r, rt.Host)
		if !ok {
			g.startSignIn(w, r, rt, cfg)
			return
		}
		x.user, x.until = s.Name, s.Exp
	default: // "mesh" and anything unknown: fail closed
		http.Error(w, "this route's access mode is not available", http.StatusForbidden)
		return
	}
	// A body that says it is too large is refused before the upstream hears
	// of the request. One that doesn't say (chunked) is cut at the limit
	// while it is forwarded; the error handler answers that (finding #75).
	if rt.BodyLimit > 0 && r.ContentLength > rt.BodyLimit {
		x.strike(false)
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	x.guardBody(r, rt.BodyLimit)
	sanitize(r)
	// A WebSocket holds its connection for as long as both ends like,
	// moving nothing if they like, so no rate applies to it: one site may
	// have only so many open (round-6 #180). Not a strike: a page with
	// many tabs open is not misbehaving.
	if wantsWebSocket(r) && g.upgradesPerSite > 0 {
		site := siteOf(x.ip)
		if !g.upgrades.reserve(site, g.upgradesPerSite) {
			http.Error(w, "too many open WebSockets", http.StatusTooManyRequests)
			return
		}
		defer g.upgrades.unreserve(site)
	}
	x.proxy(r)
}

// RedirectHandler answers plain HTTP: a redirect to HTTPS for the gate
// domain and route names, 400 or 404 for anything else (so the port-80
// listener is not an open redirect for arbitrary Host values).
func (g *Gate) RedirectHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer connOf(r).noteRefused(r) // no route's rate counts a request here
		host, ok := g.hostName(r.Host)
		if !ok || !canonicalPath(r.URL) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		g.mu.RLock()
		cfg, rt := g.cfg, g.routes[host]
		g.mu.RUnlock()
		// Without a configuration in force nothing is said of any name,
		// as on the HTTPS side: the table it would be said from is one
		// the gate no longer serves.
		if cfg == nil || g.now().After(cfg.LeaseExpires) {
			http.Error(w, "gate configuration unavailable", http.StatusServiceUnavailable)
			return
		}
		if rt == nil && host != cfg.GateDomain {
			http.NotFound(w, r)
			return
		}
		// The address and no page: Redirect writes one, with the address in
		// it again, unless the type is set.
		w.Header()["Content-Type"] = nil
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
}

// discoveryProbe reports whether r reads a well-known location (RFC 8615).
func discoveryProbe(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.HasPrefix(r.URL.Path, "/.well-known/")
}

// pathAllowed checks a canonical path (see canonicalPath) against the
// route's prefixes.
func pathAllowed(prefixes []string, p string) bool {
	for _, pre := range prefixes {
		if p == pre || strings.HasPrefix(p, strings.TrimSuffix(pre, "/")+"/") || pre == "/" {
			return true
		}
	}
	return false
}

func methodAllowed(methods []string, m string) bool {
	if len(methods) == 0 {
		return m == http.MethodGet || m == http.MethodHead
	}
	return slices.ContainsFunc(methods, func(x string) bool { return strings.EqualFold(x, m) })
}
