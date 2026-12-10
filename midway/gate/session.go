// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// User access (spec §3e): a coordinator-signed assertion, posted to the
// route's callback after sign-in, becomes a short session cookie.

const (
	sessionCookie = "__Host-mw_session"
	stateCookie   = "__Host-mw_state"
	cookiePrefix  = "__Host-mw_"
	callbackPath  = "/_midway/callback"
)

// ownCookiePrefixes are the cookie namespaces no client and no upstream
// may use through the gate: midway's own, and the one the gate used under
// its earlier name. Nothing is set or read under the earlier one; it is
// only kept out of what an upstream sees and sets, so an application that
// still looks for the earlier gate's cookies finds none.
var ownCookiePrefixes = []string{cookiePrefix, "__Host-zp_"}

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

// session returns the request's valid session for the route at host. Every
// cookie with the session's name is tried, not only the first: script on
// another route can plant a cookie that the browser sends under this name
// ahead of the real one (a nameless cookie whose value starts with it, set
// for the whole gate domain), and reading only the first would let it sign
// the visitor out of this route for as long as it likes.
func (g *Gate) session(r *http.Request, host string) (session, bool) {
	for _, c := range r.CookiesNamed(sessionCookie) {
		p, sig, ok := strings.Cut(c.Value, ".")
		b, err1 := base64.RawURLEncoding.DecodeString(p)
		want, err2 := base64.RawURLEncoding.DecodeString(sig)
		if !ok || err1 != nil || err2 != nil {
			continue
		}
		m := hmac.New(sha256.New, g.secret)
		m.Write(b)
		if !hmac.Equal(m.Sum(nil), want) {
			continue
		}
		var s session
		if json.Unmarshal(b, &s) == nil && s.Aud == host && g.now().Before(s.Exp) {
			return s, true
		}
	}
	return session{}, false
}

func randToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// startSignIn sends top-level navigations to the coordinator's sign-in; other
// requests get 401 (spec §3e). A navigation that another site's or another
// route's page started (Sec-Fetch-Site cross-site or same-site) gets a page
// with a link to sign in instead: the coordinator's sign-in page signs and
// posts an assertion without a click while its session lasts, so a page on
// one route could otherwise open a session on another route for its
// visitor. Browsers that don't send Sec-Fetch-Site are sent on as before.
func (g *Gate) startSignIn(w http.ResponseWriter, r *http.Request, rt *route, cfg *api.GateConfig) {
	nav := r.Method == http.MethodGet && (r.Header.Get("Sec-Fetch-Mode") == "navigate" || strings.Contains(r.Header.Get("Accept"), "text/html"))
	if !nav {
		http.Error(w, "sign-in required", http.StatusUnauthorized)
		return
	}
	if s := r.Header.Get("Sec-Fetch-Site"); s == "cross-site" || s == "same-site" {
		target := r.URL.RequestURI()
		if !safeReturn(target) {
			target = "/"
		}
		signInPage(w, rt.Host, target)
		return
	}
	state := randToken()
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: g.stateCookieValue(rt.Host, state), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode, MaxAge: 600})
	ret := r.URL.RequestURI()
	u := cfg.SignInURL + "?" + url.Values{"host": {rt.Host}, "state": {state}, "return": {ret}}.Encode()
	// The coordinator posts the assertion without a click only for a
	// browser that comes from the route's own origin (its Referer, which
	// is the origin alone, no path).
	w.Header().Set("Referrer-Policy", "origin")
	http.Redirect(w, r, u, http.StatusFound)
}

// signInPage asks the visitor to sign in to host with a click: following
// its link is a navigation of the route's own origin, which startSignIn
// sends on to the coordinator, with the route's origin (and nothing more)
// as the Referer. It can't be framed.
func signInPage(w http.ResponseWriter, host, target string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
	h.Set("Referrer-Policy", "origin")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusUnauthorized)
	io.WriteString(w, `<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Sign in</title>
<style>body{font:16px system-ui,sans-serif;margin:4em auto;max-width:32em;padding:0 1em}a{font-weight:600}</style></head>
<body><p><b>`+html.EscapeString(host)+`</b> needs you to sign in.</p>
<p><a href="`+html.EscapeString(target)+`">Sign in to `+html.EscapeString(host)+`</a></p></body></html>
`)
}

// stateCookieValue is what the state cookie holds: the state and a MAC
// binding it to this gate and route, so that only a state this gate issued
// for this route counts at its callback. A cookie planted from elsewhere
// in the registrable domain (a nameless one, which older browsers send
// back under this name) carries no MAC that verifies.
func (g *Gate) stateCookieValue(host, state string) string {
	return state + "." + g.stateMAC(host, state)
}

func (g *Gate) stateMAC(host, state string) string {
	m := hmac.New(sha256.New, g.secret)
	m.Write([]byte("midway-state\x00" + host + "\x00" + state))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// callbackFromCoordinator reports whether a sign-in callback was posted by
// the coordinator's sign-in page. A coordinator that names its origin
// (CallbackOrigin) has its page send it, and nothing else is accepted.
// One that doesn't has its page send "Origin: null" (its Referrer-Policy
// is no-referrer): then null, no Origin (not a browser) or the origin of
// SignInURL pass, and a page of any other origin, a route's among them,
// doesn't.
func callbackFromCoordinator(r *http.Request, cfg *api.GateConfig) bool {
	o := r.Header.Get("Origin")
	if cfg.CallbackOrigin != "" {
		return strings.EqualFold(o, strings.TrimSuffix(cfg.CallbackOrigin, "/"))
	}
	if o == "" || o == "null" {
		return true
	}
	u, err := url.Parse(cfg.SignInURL)
	return err == nil && u.Host != "" && strings.EqualFold(o, u.Scheme+"://"+u.Host)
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

func hasCtl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// callback turns the coordinator's assertion into a session. The caller has
// limited the body.
func (g *Gate) callback(x *exchange, r *http.Request) {
	var w http.ResponseWriter = x
	rt := x.rt
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	g.mu.RLock()
	cfg := g.cfg
	g.mu.RUnlock()
	if !callbackFromCoordinator(r, cfg) {
		http.Error(w, "sign-in must come from the coordinator's page", http.StatusForbidden)
		return
	}
	// The state the form carries must be one this browser was given, by
	// this gate for this route. As with the session, a planted cookie of
	// the same name must not hide the real one.
	state, known := r.PostForm.Get("state"), false
	if state != "" {
		want := g.stateCookieValue(rt.Host, state)
		for _, c := range r.CookiesNamed(stateCookie) {
			if hmac.Equal([]byte(c.Value), []byte(want)) {
				known = true
			}
		}
	}
	if !known {
		http.Error(w, "sign-in state mismatch; start again", http.StatusForbidden)
		return
	}
	key := cfg.AssertionKey
	a, err := api.VerifyAssertion(key, r.PostForm.Get("assertion"), rt.Host, g.now())
	if err != nil || a.Nonce != state {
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
	// The access record of a user route: who got a session on what, from
	// where and until when. No assertion, cookie or state value.
	g.log.Info("session created", "user", a.Name, "user_id", a.Sub, "route", rt.Host, "client", x.ip, "auth", a.Auth, "until", exp.UTC().Format(time.RFC3339))
	ret := r.PostForm.Get("return")
	if !safeReturn(ret) {
		ret = "/"
	}
	http.Redirect(w, r, ret, http.StatusSeeOther)
}
