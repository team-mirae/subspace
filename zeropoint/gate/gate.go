// SPDX-License-Identifier: BSD-2-Clause

// Package gate is zeropoint, subspace's inbound gate (docs/spec.md §3e): it
// terminates TLS for published routes, applies each route's rules, checks
// access, and proxies to the mesh target over ordinary sockets (the local
// subspace daemon's tunnel).
//
// Rules per route: path-prefix allowlist (no paths = nothing served),
// method allowlist (default GET, HEAD), body limit, per-client rate, a jail
// for repeat offenders, and header hygiene (client-sent forwarding headers
// and zeropoint headers/cookies are stripped; Forwarded and
// Zeropoint-Client-IP are set from the accepted TCP connection). Access
// modes: public, and user (a coordinator-signed assertion turned into a
// short session). The mesh mode (device presence) fails closed until its
// design decision is made (spec §3e open question).
package gate

import (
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
)

// ConfigSource returns the current gate configuration.
type ConfigSource func(ctx context.Context) (*api.GateConfig, error)

// Gate serves routes. It is safe for concurrent use.
type Gate struct {
	source ConfigSource
	log    *slog.Logger
	now    func() time.Time
	secret []byte // session HMAC key (sessions don't survive restarts)

	mu      sync.RWMutex
	cfg     *api.GateConfig
	routes  map[string]*route // by host
	jtis    map[string]time.Time
	limiter limiter
	jail    jail
}

type route struct {
	api.GateRoute
	proxy *httputil.ReverseProxy
	rate  rateSpec
	jail  jailSpec
}

// New returns a gate that refuses everything until the first config.
func New(source ConfigSource, log *slog.Logger) *Gate {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	sec := make([]byte, 32)
	rand.Read(sec)
	return &Gate{source: source, log: log, now: time.Now, secret: sec, routes: map[string]*route{}, jtis: map[string]time.Time{},
		limiter: limiter{buckets: map[string]*bucket{}}, jail: jail{strikes: map[string][]time.Time{}, until: map[string]time.Time{}}}
}

// Refresh fetches the configuration once.
func (g *Gate) Refresh(ctx context.Context) error {
	cfg, err := g.source(ctx)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if root, err := x509.ParseCertificate(cfg.MeshRoot); err == nil {
		pool.AddCert(root)
	}
	routes := map[string]*route{}
	for _, r := range cfg.Routes {
		rt := &route{GateRoute: r}
		rt.rate, _ = parseRate(r.Rate)
		rt.jail, _ = parseJail(r.Jail)
		rt.proxy = g.newProxy(rt, pool)
		routes[strings.ToLower(r.Host)] = rt
	}
	g.mu.Lock()
	g.cfg, g.routes = cfg, routes
	g.mu.Unlock()
	return nil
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
			pr.Out.Host = pr.In.Host // keep the public name (apps derive origin from Host)
			// ReverseProxy strips Forwarded/X-Forwarded-* before Rewrite;
			// set ours (built by sanitize from the TCP peer) again.
			pr.Out.Header.Set("Forwarded", pr.In.Header.Get("Forwarded"))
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
	callbackPath  = "/_zp/callback"
)

func clientIP(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ap.Addr().Unmap().String()
}

// ServeHTTP is the public handler.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	g.mu.RLock()
	cfg := g.cfg
	rt := g.routes[host]
	g.mu.RUnlock()
	w.Header().Set("Strict-Transport-Security", "max-age=63072000")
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
	ip := clientIP(r)
	if g.jail.jailed(ip, g.now()) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !g.limiter.allow(rt.ID+"|"+ip, rt.rate, g.now()) {
		g.strike(rt, ip)
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	// Geo and anonymizer lists aren't loaded yet; spec §3e: missing data makes
	// the rule fail closed for every route that uses it.
	if rt.Geo != "" || rt.DenyAnonymizer {
		http.Error(w, "route rule data unavailable", http.StatusForbidden)
		return
	}
	if r.URL.Path == callbackPath && rt.Access == "user" {
		g.callback(w, r, rt)
		return
	}
	if !pathAllowed(rt.Paths, r.URL.Path) || !methodAllowed(rt.Methods, r.Method) {
		g.strike(rt, ip)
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
	sanitize(r, ip, user)
	rt.proxy.ServeHTTP(w, r)
}

func pathAllowed(prefixes []string, p string) bool {
	clean := path.Clean("/" + p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
	for _, pre := range prefixes {
		if clean == pre || strings.HasPrefix(clean, strings.TrimSuffix(pre, "/")+"/") || pre == "/" {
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

// sanitize removes client-controlled forwarding and zeropoint headers and
// cookies, then sets what the upstream may trust (only from zeropoint's
// mesh address, which the destination filter guarantees).
func sanitize(r *http.Request, ip, user string) {
	for k := range r.Header {
		lk := strings.ToLower(k)
		if lk == "forwarded" || lk == "x-real-ip" || strings.HasPrefix(lk, "x-forwarded-") || strings.HasPrefix(lk, "zeropoint-") {
			r.Header.Del(k)
		}
	}
	if cs := r.Cookies(); len(cs) > 0 {
		r.Header.Del("Cookie")
		for _, c := range cs {
			if !strings.HasPrefix(c.Name, "__Host-zp_") {
				r.AddCookie(c)
			}
		}
	}
	fwdFor := ip
	if strings.Contains(ip, ":") {
		fwdFor = `"[` + ip + `]"`
	}
	r.Header.Set("Forwarded", "for="+fwdFor+";proto=https;host="+r.Host)
	r.Header.Set("Zeropoint-Client-IP", ip)
	if user != "" {
		r.Header.Set("Zeropoint-User", user)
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
	if !strings.HasPrefix(ret, "/") || strings.HasPrefix(ret, "//") || strings.ContainsAny(ret, "\\\r\n") {
		ret = "/"
	}
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

// ---- rate limiting and jail ----

type rateSpec struct {
	per   float64 // tokens per second
	burst float64
}

// parseRate reads "N/s", "N/m" or "N/h" (empty = 20/s).
func parseRate(s string) (rateSpec, error) {
	if s == "" {
		return rateSpec{per: 20, burst: 40}, nil
	}
	n, unit, ok := strings.Cut(s, "/")
	v, err := strconv.ParseFloat(n, 64)
	if !ok || err != nil || v <= 0 {
		return rateSpec{per: 20, burst: 40}, fmt.Errorf("bad rate %q", s)
	}
	d := map[string]float64{"s": 1, "m": 60, "h": 3600}[unit]
	if d == 0 {
		return rateSpec{per: 20, burst: 40}, fmt.Errorf("bad rate unit %q", s)
	}
	return rateSpec{per: v / d, burst: max(v, 1)}, nil
}

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

func (l *limiter) allow(key string, r rateSpec, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) > 100000 {
		l.buckets = map[string]*bucket{}
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: r.burst, last: now}
		l.buckets[key] = b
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
// for that duration; empty = 30/10m).
func parseJail(s string) (jailSpec, error) {
	if s == "" {
		return jailSpec{30, 10 * time.Minute}, nil
	}
	n, d, ok := strings.Cut(s, "/")
	v, err1 := strconv.Atoi(n)
	dur, err2 := time.ParseDuration(d)
	if !ok || err1 != nil || err2 != nil || v <= 0 {
		return jailSpec{30, 10 * time.Minute}, fmt.Errorf("bad jail %q", s)
	}
	return jailSpec{v, dur}, nil
}

type jail struct {
	mu      sync.Mutex
	strikes map[string][]time.Time
	until   map[string]time.Time
}

func (g *Gate) strike(rt *route, ip string) {
	now := g.now()
	j := &g.jail
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.strikes) > 100000 {
		j.strikes = map[string][]time.Time{}
	}
	l := append(j.strikes[ip], now)
	for len(l) > 0 && now.Sub(l[0]) > rt.jail.window {
		l = l[1:]
	}
	j.strikes[ip] = l
	if len(l) >= rt.jail.strikes {
		j.until[ip] = now.Add(rt.jail.window)
		delete(j.strikes, ip)
		g.log.Warn("client jailed", "ip", ip, "route", rt.Host, "for", rt.jail.window)
	}
}

func (j *jail) jailed(ip string, now time.Time) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	u, ok := j.until[ip]
	if ok && now.After(u) {
		delete(j.until, ip)
		return false
	}
	return ok
}

// Jailed lists jailed clients and until when.
func (g *Gate) Jailed() map[string]time.Time {
	g.jail.mu.Lock()
	defer g.jail.mu.Unlock()
	out := map[string]time.Time{}
	for k, v := range g.jail.until {
		out[k] = v
	}
	return out
}
