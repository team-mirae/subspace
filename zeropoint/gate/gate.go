// SPDX-License-Identifier: BSD-2-Clause

// Package gate is zeropoint, subspace's inbound gate (docs/spec.md §3e): it
// terminates TLS for published routes, applies each route's rules, checks
// access, and proxies to the mesh target over ordinary sockets (the local
// subspace daemon's tunnel).
//
// Rules per route: canonical paths only, path-prefix allowlist (no paths =
// nothing served), method allowlist (default GET, HEAD), body limit,
// per-client rate, a jail for repeat offenders (a client is an IPv4 address
// or an IPv6 /64), and header hygiene: Host must name the route; client-sent
// forwarding headers, zeropoint headers and cookies, and any header whose
// name contains "_" are stripped; Forwarded, X-Forwarded-* and
// Zeropoint-Client-IP are set from the accepted TCP connection and the
// route; upstream cookies are made host-only. Access modes: public, and user
// (a coordinator-signed assertion turned into a short session). The mesh
// mode (device presence) fails closed until its design decision is made
// (spec §3e open question).
package gate

import (
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/validate"
)

// ConfigSource returns the current gate configuration.
type ConfigSource func(ctx context.Context) (*api.GateConfig, error)

// Gate serves routes. It is safe for concurrent use.
type Gate struct {
	source ConfigSource
	log    *slog.Logger
	now    func() time.Time
	secret []byte // session HMAC key (sessions don't survive restarts)
	port   string // the public listener's port, the only one accepted in Host

	mu      sync.RWMutex
	cfg     *api.GateConfig
	rev     api.RevokedSet    // revoked certificate serials, from cfg
	routes  map[string]*route // by host
	jtis    map[string]time.Time
	limiter limiter
	jail    jail

	// refreshMu serializes Refresh. unserved, which only Refresh uses,
	// remembers which refused routes were already reported (by route and
	// reason), so a route that stays broken is one log line, not one per
	// refresh.
	refreshMu sync.Mutex
	unserved  map[string]bool
}

type route struct {
	api.GateRoute
	proxy *httputil.ReverseProxy
	rate  rateSpec
	jail  jailSpec
	// broken is why the route is not served ("" when it is). A rule that
	// doesn't parse closes the route: falling back to a default would turn
	// an operator's typo into a weaker rule than the one they asked for.
	broken string
}

// maxTracked bounds each client table (rate buckets, strikes, jail); the
// least recently used entry is evicted beyond it.
const maxTracked = 100000

// New returns a gate that refuses everything until the first config.
func New(source ConfigSource, log *slog.Logger) *Gate {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	sec := make([]byte, 32)
	rand.Read(sec)
	return &Gate{source: source, log: log, now: time.Now, secret: sec, port: "443", routes: map[string]*route{}, jtis: map[string]time.Time{},
		limiter:  limiter{buckets: newLRU[*bucket](maxTracked)},
		jail:     jail{strikes: newLRU[[]time.Time](maxTracked), until: newLRU[time.Time](maxTracked)},
		unserved: map[string]bool{}}
}

// SetPort sets the public listener's port (default 443). Call it before
// serving. A Host header may carry this port; any other port is refused.
func (g *Gate) SetPort(port string) { g.port = port }

// Refresh fetches the configuration once.
func (g *Gate) Refresh(ctx context.Context) error {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	cfg, err := g.source(ctx)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if root, err := x509.ParseCertificate(cfg.MeshRoot); err == nil {
		pool.AddCert(root)
	}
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
		}
		if rt.broken != "" {
			report(r, rt.broken)
		}
		rt.proxy = g.newProxy(rt, pool)
		routes[r.Host] = rt
	}
	g.unserved = reported
	g.mu.Lock()
	g.cfg, g.routes, g.rev = cfg, routes, api.NewRevokedSet(cfg.RevokedSerials)
	g.mu.Unlock()
	return nil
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

// revoked returns the current revoked-certificate set.
func (g *Gate) revoked() api.RevokedSet {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.rev
}

// Run refreshes every interval until ctx is done.
func (g *Gate) Run(ctx context.Context, every time.Duration) {
	for {
		if err := g.Refresh(ctx); err != nil {
			g.log.Warn("config refresh failed; serving from cache until the lease ends", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// Hosts returns the route hosts (for certificate management).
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

// upstream TLS: the target presents a mesh service certificate for
// <service>.<target fqdn> (or the node name itself), chained to the mesh root.
func (g *Gate) newProxy(rt *route, roots *x509.CertPool) *httputil.ReverseProxy {
	target := &url.URL{Scheme: rt.UpstreamScheme, Host: net.JoinHostPort(rt.TargetIP.String(), strconv.Itoa(int(rt.TargetPort)))}
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   16,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // verified below against the mesh root and target name
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				var certs []*x509.Certificate
				for _, d := range raw {
					c, err := x509.ParseCertificate(d)
					if err != nil {
						return err
					}
					certs = append(certs, c)
				}
				if len(certs) == 0 {
					return errors.New("no upstream certificate")
				}
				inter := x509.NewCertPool()
				for _, c := range certs[1:] {
					inter.AddCert(c)
				}
				if _, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter}); err != nil {
					return err
				}
				if g.revoked().Has(certs[0]) {
					return errors.New("upstream certificate is revoked")
				}
				for _, n := range certs[0].DNSNames {
					if n == rt.TargetFQDN || strings.HasSuffix(n, "."+rt.TargetFQDN) {
						return nil
					}
				}
				return fmt.Errorf("upstream certificate is not for %s", rt.TargetFQDN)
			},
		},
	}
	return &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = rt.Host // the public name (apps derive origin from Host), never the client's spelling
			// ReverseProxy has already removed Forwarded, X-Forwarded-* and
			// any header the client named in Connection, so the trusted
			// headers are set here, where the client can't strip them.
			fi, _ := pr.In.Context().Value(fwdKey{}).(fwdInfo)
			setTrusted(pr.Out.Header, rt.Host, fi)
		},
		ModifyResponse: func(resp *http.Response) error {
			hostOnlyCookies(resp.Header)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			g.log.Info("upstream error", "route", rt.Host, "err", err)
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
		},
	}
}

// ---- request handling ----

const (
	sessionCookie = "__Host-zp_session"
	stateCookie   = "__Host-zp_state"
	cookiePrefix  = "__Host-zp_"
	callbackPath  = "/_zp/callback"
)

func clientIP(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ap.Addr().Unmap().String()
}

// clientKey is what rate limits and the jail count against: the address for
// IPv4, the /64 for IPv6 (one subscriber usually holds a whole /64).
func clientKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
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
// allowed), sent without unnecessary escapes (no RawPath, so no %2f), and
// free of ';', '\', '%' (double encoding) and control bytes once decoded.
func canonicalPath(u *url.URL) bool {
	p := u.Path
	if u.RawPath != "" || u.Opaque != "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, ";\\%") || hasCtl(p) {
		return false
	}
	c := path.Clean(p)
	return p == c || p == c+"/"
}

func hasCtl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// ServeHTTP is the public handler.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Strict-Transport-Security", "max-age=63072000")
	host, ok := g.hostName(r.Host)
	if !ok {
		http.Error(w, "bad host", http.StatusBadRequest)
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
			io.WriteString(w, "zeropoint\n")
			return
		}
		http.NotFound(w, r)
		return
	}
	if rt.broken != "" {
		http.Error(w, "route misconfigured", http.StatusServiceUnavailable) // fail closed
		return
	}
	ip := clientIP(r)
	key := clientKey(ip)
	if g.jail.jailed(key, g.now()) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !g.limiter.allow(rt.ID+"|"+key, rt.rate, g.now()) {
		g.strike(rt, key)
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	// Geo and anonymizer lists aren't loaded yet; spec §3e: missing data makes
	// the rule fail closed for every route that uses it.
	if rt.Geo != "" || rt.DenyAnonymizer {
		http.Error(w, "route rule data unavailable", http.StatusForbidden)
		return
	}
	if !canonicalPath(r.URL) {
		g.strike(rt, key)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if r.URL.Path == callbackPath && rt.Access == "user" {
		g.callback(w, r, rt)
		return
	}
	if !pathAllowed(rt.Paths, r.URL.Path) || !methodAllowed(rt.Methods, r.Method) {
		g.strike(rt, key)
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	user := ""
	switch rt.Access {
	case "public":
	case "user":
		s, ok := g.session(r, rt.Host)
		if !ok {
			g.startSignIn(w, r, rt, cfg)
			return
		}
		user = s.Name
	default: // "mesh" and anything unknown: fail closed
		http.Error(w, "this route's access mode is not available", http.StatusForbidden)
		return
	}
	if rt.BodyLimit > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, rt.BodyLimit)
	}
	sanitize(r)
	r = r.WithContext(context.WithValue(r.Context(), fwdKey{}, fwdInfo{ip: ip, user: user}))
	rt.proxy.ServeHTTP(w, r)
}

// RedirectHandler answers plain HTTP: a redirect to HTTPS for the gate
// domain and route names, 400 or 404 for anything else (so the port-80
// listener is not an open redirect for arbitrary Host values).
func (g *Gate) RedirectHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, ok := g.hostName(r.Host)
		if !ok || !canonicalPath(r.URL) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		g.mu.RLock()
		cfg, rt := g.cfg, g.routes[host]
		g.mu.RUnlock()
		if rt == nil && (cfg == nil || host != cfg.GateDomain) {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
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

type fwdKey struct{}

// fwdInfo is what the trusted headers are built from: the accepted TCP
// peer and the signed-in user, never anything the client sent.
type fwdInfo struct{ ip, user string }

// sanitize removes client-controlled forwarding and zeropoint headers and
// cookies, and every header whose name contains "_" (CGI, WSGI and PHP fold
// "_" and "-" together, so Zeropoint_User would read as Zeropoint-User).
func sanitize(r *http.Request) {
	for k := range r.Header {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "_") || lk == "forwarded" || lk == "x-real-ip" || strings.HasPrefix(lk, "x-forwarded-") || strings.HasPrefix(lk, "zeropoint-") {
			r.Header.Del(k)
		}
	}
	if cs := r.Cookies(); len(cs) > 0 {
		r.Header.Del("Cookie")
		for _, c := range cs {
			if !strings.HasPrefix(c.Name, cookiePrefix) {
				r.AddCookie(c)
			}
		}
	}
	plainUnlessWebSocket(r)
}

// plainUnlessWebSocket lets only a WebSocket upgrade through. The proxy
// forwards whatever protocol switch the client asks for and, once the
// upstream answers 101, copies bytes without looking: with "Upgrade: h2c"
// an upstream that accepts it would take any request, to any path, with
// forged Zeropoint-* headers, past everything checked here. Any other
// upgrade is forwarded as the plain request it also is.
func plainUnlessWebSocket(r *http.Request) {
	up := r.Header.Values("Upgrade")
	if len(up) == 0 || len(up) == 1 && strings.EqualFold(strings.TrimSpace(up[0]), "websocket") {
		return
	}
	r.Header.Del("Upgrade")
	r.Header.Del("HTTP2-Settings")
	var keep []string
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := strings.TrimSpace(tok); t != "" && !strings.EqualFold(t, "upgrade") && !strings.EqualFold(t, "http2-settings") {
				keep = append(keep, t)
			}
		}
	}
	r.Header.Del("Connection")
	if len(keep) > 0 {
		r.Header.Set("Connection", strings.Join(keep, ", "))
	}
}

// setTrusted sets what the upstream may trust (only from zeropoint's mesh
// address, which the destination filter guarantees).
func setTrusted(h http.Header, host string, fi fwdInfo) {
	fwdFor := fi.ip
	if strings.Contains(fi.ip, ":") {
		fwdFor = `"[` + fi.ip + `]"`
	}
	h.Set("Forwarded", "for="+fwdFor+";proto=https;host="+host)
	h.Set("X-Forwarded-For", fi.ip)
	h.Set("X-Forwarded-Host", host)
	h.Set("X-Forwarded-Proto", "https")
	h.Set("Zeropoint-Client-IP", fi.ip)
	h.Del("Zeropoint-User")
	if fi.user != "" {
		h.Set("Zeropoint-User", fi.user)
	}
}

// hostOnlyCookies drops the Domain attribute from upstream cookies, so a
// route can set cookies only for its own host and never for the gate domain
// (which every other route shares), and drops cookies in zeropoint's own
// namespace.
func hostOnlyCookies(h http.Header) {
	in := h.Values("Set-Cookie")
	if len(in) == 0 {
		return
	}
	var out []string
	for _, sc := range in {
		parts := strings.Split(sc, ";")
		name, _, _ := strings.Cut(parts[0], "=")
		if strings.HasPrefix(strings.TrimSpace(name), cookiePrefix) {
			continue
		}
		kept := parts[:1]
		for _, a := range parts[1:] {
			an, _, _ := strings.Cut(a, "=")
			if strings.EqualFold(strings.TrimSpace(an), "domain") {
				continue
			}
			kept = append(kept, a)
		}
		out = append(out, strings.Join(kept, ";"))
	}
	h.Del("Set-Cookie")
	for _, v := range out {
		h.Add("Set-Cookie", v)
	}
}

// ---- user access ----

type session struct {
	Sub  string    `json:"sub"`
	Name string    `json:"name"`
	Aud  string    `json:"aud"`
	Exp  time.Time `json:"exp"`
}

func (g *Gate) signSession(s session) string {
	b, _ := json.Marshal(s)
	m := hmac.New(sha256.New, g.secret)
	m.Write(b)
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (g *Gate) session(r *http.Request, host string) (session, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return session{}, false
	}
	p, sig, ok := strings.Cut(c.Value, ".")
	b, err1 := base64.RawURLEncoding.DecodeString(p)
	want, err2 := base64.RawURLEncoding.DecodeString(sig)
	if !ok || err1 != nil || err2 != nil {
		return session{}, false
	}
	m := hmac.New(sha256.New, g.secret)
	m.Write(b)
	if !hmac.Equal(m.Sum(nil), want) {
		return session{}, false
	}
	var s session
	if json.Unmarshal(b, &s) != nil || s.Aud != host || !g.now().Before(s.Exp) {
		return session{}, false
	}
	return s, true
}

func randToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// startSignIn sends top-level navigations to the coordinator's sign-in; other
// requests get 401 (spec §3e).
func (g *Gate) startSignIn(w http.ResponseWriter, r *http.Request, rt *route, cfg *api.GateConfig) {
	nav := r.Method == http.MethodGet && (r.Header.Get("Sec-Fetch-Mode") == "navigate" || strings.Contains(r.Header.Get("Accept"), "text/html"))
	if !nav {
		http.Error(w, "sign-in required", http.StatusUnauthorized)
		return
	}
	state := randToken()
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: state, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode, MaxAge: 600})
	ret := r.URL.RequestURI()
	u := cfg.SignInURL + "?" + url.Values{"host": {rt.Host}, "state": {state}, "return": {ret}}.Encode()
	http.Redirect(w, r, u, http.StatusFound)
}

// safeReturn reports whether ret is a same-origin path to redirect to after
// sign-in: it starts with a single "/", has no control bytes or backslashes
// (browsers drop tabs and newlines and read "\" as "/", so "/\t/evil.com"
// and "/\evil.com" become "//evil.com"), not even percent-encoded ones, and
// parses as a path with no scheme or host.
func safeReturn(ret string) bool {
	if !strings.HasPrefix(ret, "/") || strings.HasPrefix(ret, "//") || strings.ContainsRune(ret, '\\') || hasCtl(ret) {
		return false
	}
	dec, err := url.PathUnescape(ret)
	if err != nil || strings.ContainsRune(dec, '\\') || hasCtl(dec) || strings.HasPrefix(dec, "//") {
		return false
	}
	u, err := url.Parse(ret)
	return err == nil && u.Scheme == "" && u.Host == "" && u.User == nil && u.Opaque == "" && strings.HasPrefix(u.Path, "/")
}

func (g *Gate) callback(w http.ResponseWriter, r *http.Request, rt *route) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	c, err := r.Cookie(stateCookie)
	if err != nil || r.PostForm.Get("state") == "" || !hmac.Equal([]byte(c.Value), []byte(r.PostForm.Get("state"))) {
		http.Error(w, "sign-in state mismatch; start again", http.StatusForbidden)
		return
	}
	g.mu.RLock()
	key := g.cfg.AssertionKey
	g.mu.RUnlock()
	a, err := api.VerifyAssertion(key, r.PostForm.Get("assertion"), rt.Host, g.now())
	if err != nil || a.Nonce != c.Value {
		g.log.Info("assertion rejected", "route", rt.Host, "err", err)
		http.Error(w, "sign-in failed", http.StatusForbidden)
		return
	}
	g.mu.Lock()
	for j, exp := range g.jtis {
		if g.now().After(exp) {
			delete(g.jtis, j)
		}
	}
	_, replay := g.jtis[a.JTI]
	g.jtis[a.JTI] = a.EXP.Add(time.Minute)
	g.mu.Unlock()
	if replay {
		http.Error(w, "sign-in failed (replayed)", http.StatusForbidden)
		return
	}
	exp := a.SessionMax
	if exp.IsZero() || exp.After(g.now().Add(15*time.Minute)) {
		exp = g.now().Add(15 * time.Minute)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: g.signSession(session{Sub: a.Sub, Name: a.Name, Aud: rt.Host, Exp: exp}),
		Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: exp})
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
	ret := r.PostForm.Get("return")
	if !safeReturn(ret) {
		ret = "/"
	}
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

// ---- rate limiting and jail ----

// lru is a bounded map that evicts the least recently used entry. Not safe
// for concurrent use.
type lru[V any] struct {
	max int
	ll  *list.List // front = most recent; values are *lruEntry[V]
	m   map[string]*list.Element
}

type lruEntry[V any] struct {
	key string
	val V
}

func newLRU[V any](max int) *lru[V] {
	return &lru[V]{max: max, ll: list.New(), m: map[string]*list.Element{}}
}

func (c *lru[V]) get(k string) (V, bool) {
	if e, ok := c.m[k]; ok {
		c.ll.MoveToFront(e)
		return e.Value.(*lruEntry[V]).val, true
	}
	var zero V
	return zero, false
}

func (c *lru[V]) put(k string, v V) {
	if e, ok := c.m[k]; ok {
		e.Value.(*lruEntry[V]).val = v
		c.ll.MoveToFront(e)
		return
	}
	c.m[k] = c.ll.PushFront(&lruEntry[V]{k, v})
	for c.ll.Len() > c.max {
		old := c.ll.Back()
		c.ll.Remove(old)
		delete(c.m, old.Value.(*lruEntry[V]).key)
	}
}

func (c *lru[V]) del(k string) {
	if e, ok := c.m[k]; ok {
		c.ll.Remove(e)
		delete(c.m, k)
	}
}

func (c *lru[V]) len() int { return c.ll.Len() }

type rateSpec struct {
	per   float64 // tokens per second
	burst float64
}

// parseRate reads "N/s", "N/m" or "N/h" (empty = 20/s). N is a positive,
// finite number; anything else is an error, never a default (finding #74:
// "5/min" used to mean 20/s, and "NaN/s" no limit at all).
func parseRate(s string) (rateSpec, error) {
	if s == "" {
		return rateSpec{per: 20, burst: 40}, nil
	}
	n, unit, ok := strings.Cut(s, "/")
	v, err := strconv.ParseFloat(n, 64)
	if !ok || err != nil || !(v > 0) || math.IsInf(v, 0) {
		return rateSpec{}, fmt.Errorf("bad rate %q (want N/s, N/m or N/h)", s)
	}
	d := map[string]float64{"s": 1, "m": 60, "h": 3600}[unit]
	if d == 0 {
		return rateSpec{}, fmt.Errorf("bad rate %q (want N/s, N/m or N/h)", s)
	}
	return rateSpec{per: v / d, burst: max(v, 1)}, nil
}

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu      sync.Mutex
	buckets *lru[*bucket]
}

func (l *limiter) allow(key string, r rateSpec, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets.get(key)
	if !ok {
		b = &bucket{tokens: r.burst, last: now}
		l.buckets.put(key, b)
	}
	b.tokens = min(r.burst, b.tokens+now.Sub(b.last).Seconds()*r.per)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type jailSpec struct {
	strikes int
	window  time.Duration
}

// parseJail reads "N/duration" (N strikes within duration jail the client
// for that duration; empty = 30/10m). N and the duration must be positive;
// anything else is an error, never a default ("5/1d" used to mean 30/10m,
// and "5/0s" no jail at all).
func parseJail(s string) (jailSpec, error) {
	if s == "" {
		return jailSpec{30, 10 * time.Minute}, nil
	}
	n, d, ok := strings.Cut(s, "/")
	v, err1 := strconv.Atoi(n)
	dur, err2 := time.ParseDuration(d)
	if !ok || err1 != nil || err2 != nil || v <= 0 || dur <= 0 {
		return jailSpec{}, fmt.Errorf("bad jail %q (want N/duration, like 30/10m)", s)
	}
	return jailSpec{v, dur}, nil
}

type jail struct {
	mu      sync.Mutex
	strikes *lru[[]time.Time]
	until   *lru[time.Time]
}

// strike counts a violation against a client key (see clientKey).
func (g *Gate) strike(rt *route, key string) {
	now := g.now()
	j := &g.jail
	j.mu.Lock()
	defer j.mu.Unlock()
	l, _ := j.strikes.get(key)
	l = append(l, now)
	for len(l) > 0 && now.Sub(l[0]) > rt.jail.window {
		l = l[1:]
	}
	if len(l) > rt.jail.strikes {
		l = l[len(l)-rt.jail.strikes:]
	}
	if len(l) >= rt.jail.strikes {
		j.until.put(key, now.Add(rt.jail.window))
		j.strikes.del(key)
		g.log.Warn("client jailed", "client", key, "route", rt.Host, "for", rt.jail.window)
		return
	}
	j.strikes.put(key, l)
}

func (j *jail) jailed(key string, now time.Time) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	u, ok := j.until.get(key)
	if ok && now.After(u) {
		j.until.del(key)
		return false
	}
	return ok
}

// Jailed lists jailed clients (addresses or IPv6 /64s) and until when.
func (g *Gate) Jailed() map[string]time.Time {
	g.jail.mu.Lock()
	defer g.jail.mu.Unlock()
	out := map[string]time.Time{}
	for e := g.jail.until.ll.Front(); e != nil; e = e.Next() {
		ent := e.Value.(*lruEntry[time.Time])
		out[ent.key] = ent.val
	}
	return out
}
