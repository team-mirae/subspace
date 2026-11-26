// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// User access (spec §3e): a coordinator-signed assertion, posted to the
// route's callback after sign-in, becomes a short session cookie.

const (
	sessionCookie = "__Host-zp_session"
	stateCookie   = "__Host-zp_state"
	cookiePrefix  = "__Host-zp_"
	callbackPath  = "/_zp/callback"
)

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
	// The state the form carries must be one this browser was given. As
	// with the session, a planted cookie of the same name must not hide
	// the real one.
	state, known := r.PostForm.Get("state"), false
	for _, c := range r.CookiesNamed(stateCookie) {
		if state != "" && hmac.Equal([]byte(c.Value), []byte(state)) {
			known = true
		}
	}
	if !known {
		http.Error(w, "sign-in state mismatch; start again", http.StatusForbidden)
		return
	}
	g.mu.RLock()
	key := g.cfg.AssertionKey
	g.mu.RUnlock()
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
