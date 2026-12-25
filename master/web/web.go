// SPDX-License-Identifier: BSD-2-Clause

// Package web serves the master sign-in pages and their JSON API on
// control_host (docs/spec.md §3a).
package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/ratelimit"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/routes"
	"github.com/team-mirae/subspace/master/store"
)

//go:embed templates/*.html static/*
var assets embed.FS

// SessionCookie is the session cookie name. The __Host- prefix makes the
// browser insist on Secure, Path=/ and no Domain attribute.
const SessionCookie = "__Host-hs_session"

// routeSignInCookie marks a browser that a route sent to sign in: see
// midwayAuthorize.
const routeSignInCookie = "__Host-hs_route_signin"

// An API request body is at most maxBody bytes and has bodyWithin to
// arrive (a variable only so tests can shorten it): a little more than the
// 16 s one of maxBody takes at the pace the listener reads a connection at
// when many are open and others have used up its address's (2 KiB every
// half second: ratelimit.Limits.ReadEvery).
const maxBody = 64 << 10

var bodyWithin = 20 * time.Second

// Server is the HTTP handler.
type Server struct {
	Auth   *auth.Service
	Coord  *coord.Coordinator // optional: enrollment approval and node API
	Origin string             // exact expected Origin header, e.g. https://master.example.com
	Log    *slog.Logger

	tmpl   *template.Template
	routes *routes.Table
	static map[string]*staticFile // by plain and by content-hashed name
	// begins limits ceremony starts by callers without a session, per
	// client address and per network around it (findings #21, #42).
	begins *ratelimit.Tiered
	// changes and asks limit what a session may do, per user: changes are
	// the calls that commit (each is an fsync and an audit row), asks the
	// ones that don't (a ceremony start, a code lookup).
	changes, asks *ratelimit.Limiter
	// failures limits the log lines about refused API calls, per client
	// address; unlogged counts those left out since the last one.
	failures *ratelimit.Tiered
	unlogged atomic.Int64
	health   healthLog
	routeKey []byte // HMAC key of routeSignInCookie
}

// Without a session, per client address: beginStart ceremony starts at
// once for an address not seen lately, one more per beginEvery, up to
// beginBurst saved up. A network (/24, /48) gets four times that in all.
// New addresses start low: a full burst each would be a full burst per
// address for anyone who has many (finding #42).
const (
	beginBurst = 30
	beginStart = 6
	beginEvery = 2 * time.Second
)

// With a session, per user. Until v0.5.7 nothing bounded these: one member
// renaming a key in a loop committed as fast as the disk allowed, which
// flushed the audit journal in minutes and froze the store (findings #43,
// #92). A person never comes near either limit.
const (
	changeBurst = 30
	changeEvery = 30 * time.Second
	askBurst    = 60
	askEvery    = time.Second
)

// Log lines about refused API calls, per client address and the network
// around it, like ceremony starts: many calls must not bury what else the
// log says.
const (
	failureBurst = 30
	failureEvery = 10 * time.Second
)

var errTooMany = &apiError{http.StatusTooManyRequests, "too many requests; wait a moment and try again"}

var errBudget = &apiError{http.StatusTooManyRequests, "this account has made too many changes today; try again later"}

// limitBegin refuses a ceremony start from an address (or a network) that
// is starting too many.
func (s *Server) limitBegin(r *http.Request) error {
	if ok, _ := s.begins.Allow(r.RemoteAddr, time.Now()); !ok {
		return errTooMany
	}
	return nil
}

// limitUser takes a token from one of the per-user limits.
func limitUser(l *ratelimit.Limiter, u model.User) error {
	if ok, _ := l.Allow(u.ID, time.Now()); !ok {
		return errTooMany
	}
	return nil
}

// changing is requireSession for a call that commits: the session's user
// may make only so many.
func (s *Server) changing(r *http.Request) (model.Session, model.User, error) {
	sess, u, err := s.requireSession(r)
	if err == nil {
		err = limitUser(s.changes, u)
	}
	return sess, u, err
}

// asking is requireSession for a call that commits nothing.
func (s *Server) asking(r *http.Request) (model.Session, model.User, error) {
	sess, u, err := s.requireSession(r)
	if err == nil {
		err = limitUser(s.asks, u)
	}
	return sess, u, err
}

// New builds the handler.
func New(a *auth.Service, origin string, log *slog.Logger, opts ...Option) (*Server, error) {
	funcs := template.FuncMap{
		"date": func(t time.Time) string {
			if t.IsZero() {
				return "never"
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		// unnamed is how a key without a nickname is labelled.
		"unnamed": func(id string) string { return model.CredentialLabel(id, "") },
		"algName": func(alg int) string {
			switch alg {
			case -7:
				return "ES256"
			case -8:
				return "Ed25519"
			}
			return "alg " + strconv.Itoa(alg)
		},
	}
	static, err := loadStatic()
	if err != nil {
		return nil, err
	}
	// static is the address a page loads an asset from: a name that
	// changes whenever the file does (static.go).
	funcs["static"] = func(name string) (string, error) {
		f, ok := static[name]
		if !ok {
			return "", errors.New("no static file " + name)
		}
		return "/static/" + f.hashed, nil
	}
	t, err := template.New("").Funcs(funcs).ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	s := &Server{Auth: a, Origin: origin, Log: log, tmpl: t, routes: routes.New(),
		begins:  ratelimit.NewTiered(beginEvery, beginBurst, beginStart, 50000),
		changes: ratelimit.New(changeEvery, changeBurst, 100000), asks: ratelimit.New(askEvery, askBurst, 100000),
		failures: ratelimit.NewTiered(failureEvery, failureBurst, failureBurst, 50000),
		routeKey: make([]byte, 32)}
	rand.Read(s.routeKey)
	for _, o := range opts {
		o(s)
	}
	s.static = static
	s.routes.Check(routes.User, s.signedIn)
	s.routes.Handle("GET /static/{file}", routes.Anyone, s.staticFile)
	s.routes.Handle("GET /{$}", routes.Anyone, s.signInPage)
	s.routes.Handle("GET /register/{token}", routes.Anyone, s.registerPage)
	s.routes.Handle("GET /home", routes.User, s.homePage)
	s.routes.Handle("GET /healthz", routes.Anyone, s.healthz)
	s.routes.Handle("POST /api/register/begin", routes.Anyone, s.api(s.registerBegin))
	s.routes.Handle("POST /api/register/finish", routes.Anyone, s.api(s.registerFinish))
	s.routes.Handle("POST /api/login/begin", routes.Anyone, s.api(s.loginBegin))
	s.routes.Handle("POST /api/login/finish", routes.Anyone, s.api(s.loginFinish))
	s.routes.Handle("POST /api/keys/begin", routes.User, s.api(s.addKeyBegin))
	s.routes.Handle("POST /api/keys/finish", routes.User, s.api(s.addKeyFinish))
	s.routes.Handle("POST /api/keys/rename", routes.User, s.api(s.renameKey))
	s.routes.Handle("POST /api/keys/reorder", routes.User, s.api(s.reorderKeys))
	s.routes.Handle("POST /api/keys/remove/begin", routes.User, s.api(s.removeKeyBegin))
	s.routes.Handle("POST /api/keys/remove", routes.User, s.api(s.removeKey))
	s.routes.Handle("POST /api/logout", routes.Anyone, s.api(s.logout))
	if s.Coord != nil {
		s.routes.Handle("GET /device", routes.User, s.devicePage)
		s.routes.Handle("POST /api/device/lookup", routes.User, s.api(s.deviceLookup))
		s.routes.Handle("POST /api/device/approve/begin", routes.User, s.api(s.deviceApproveBegin))
		s.routes.Handle("POST /api/device/approve", routes.User, s.api(s.deviceApprove))
		s.routes.Handle("POST /api/device/deny", routes.User, s.api(s.deviceDeny))
		s.routes.Handle("GET /ssh-approve", routes.User, s.sshPage)
		s.routes.Handle("GET /midway/authorize", routes.User, s.midwayAuthorize)
		s.routes.Handle("POST /api/ssh/approve/begin", routes.User, s.api(s.sshApproveBegin))
		s.routes.Handle("POST /api/ssh/approve", routes.User, s.api(s.sshApprove))
		s.routes.Handle("POST /api/nodes/rename/begin", routes.User, s.api(s.renameNodeBegin))
		s.routes.Handle("POST /api/nodes/rename", routes.User, s.api(s.renameNode))
		s.Coord.Register(s.routes)
	}
	return s, nil
}

// Option configures a Server.
type Option func(*Server)

// WithCoordinator enables enrollment approval and the node API.
func WithCoordinator(c *coord.Coordinator) Option { return func(s *Server) { s.Coord = c } }

// nextPaths are the pages sign-in may return to (with any query).
var nextPaths = []string{"/home", "/device", "/ssh-approve", "/midway/authorize"}

// safeNext returns next if it is one of this site's pages as an absolute
// path (with an optional query), else "". Control bytes are refused
// outright: browsers drop tabs and newlines from URLs, so "/\t/evil.com"
// would become "//evil.com" (finding #16).
func safeNext(next string) string {
	if !plainPath(next) {
		return ""
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawPath != "" {
		return ""
	}
	if !slices.Contains(nextPaths, u.Path) {
		return ""
	}
	return next
}

// plainPath reports whether p is an absolute path on this origin: it starts
// with one "/" and holds no control bytes, DEL or backslashes (which
// browsers drop or read as "/").
func plainPath(p string) bool {
	for i := 0; i < len(p); i++ {
		if c := p[i]; c < 0x20 || c == 0x7f || c == '\\' {
			return false
		}
	}
	return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//")
}

// ServeHTTP adds security headers to every response.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer") // registration tokens are in URLs
	h.Set("Cache-Control", "no-store")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Permissions-Policy", "publickey-credentials-get=(self), publickey-credentials-create=(self)")
	if strings.HasPrefix(s.Origin, "https://") {
		h.Set("Strict-Transport-Security", "max-age=63072000")
	}
	s.routes.ServeHTTP(w, r)
}

// Routes lists every route the server has, the node API's among them, with
// who may call it.
func (s *Server) Routes() []routes.Route { return s.routes.Routes() }

// signedIn is the check of the routes for users: it lets a signed-in user
// through to h. Anybody else gets the sign-in page instead of a page, and a
// 401 from the API, after the checks that api makes of every call. (Whose
// session it is, h looks up itself: a request's body may take a while, and
// the session may end before it is there.)
func (s *Server) signedIn(h http.HandlerFunc) http.HandlerFunc {
	refuse := s.api(func(http.ResponseWriter, *http.Request, *apiBody) (any, error) { return nil, auth.ErrNoSession })
	return func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := s.session(r); ok {
			h(w, r)
		} else if r.Method == http.MethodPost {
			refuse(w, r)
		} else {
			s.toSignIn(w, r)
		}
	}
}

// toSignIn sends a browser without a session to the sign-in page, which
// brings it back to the page it asked for (safeNext). The account page is
// where signing in leads anyway.
func (s *Server) toSignIn(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Path
	switch next {
	case "/home":
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	case "/ssh-approve":
		next += "?id=" + r.URL.Query().Get("id")
	case "/midway/authorize":
		s.markRouteSignIn(w, r)
		next = r.URL.RequestURI()
	}
	http.Redirect(w, r, "/?next="+url.QueryEscape(next), http.StatusSeeOther)
}

// healthWithin is how long /healthz gives the store to answer (a variable
// only so tests can shorten it).
var healthWithin = 2 * time.Second

// healthz answers "ok" only if the store still does: it reads through a
// View and takes the writer lock, each within healthWithin, and answers 503
// otherwise. A coordinator whose store is stuck (finding #92) or refuses
// commits after an I/O failure stays alive and keeps accepting
// connections, so "the process runs" says nothing; whatever watches this
// endpoint can restart it.
func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	if err := s.Auth.Store.Check(healthWithin); err != nil {
		s.noteHealth("store: " + err.Error())
		http.Error(w, "unhealthy", http.StatusServiceUnavailable)
		return
	}
	// What the coordinator itself reports (an SSH certificate whose record
	// could not be committed, finding #107): the same answer, so one probe
	// covers both.
	if s.Coord != nil {
		if problems := s.Coord.Health(); len(problems) > 0 {
			s.noteHealth("problems: " + strings.Join(problems, "; "))
			http.Error(w, "unhealthy", http.StatusServiceUnavailable)
			return
		}
	}
	s.noteHealth("")
	io.WriteString(w, "ok\n")
}

// healthLogEvery is how often /healthz logs an unhealthy state that has not
// changed (a variable only so tests can shorten it).
var healthLogEvery = time.Minute

// healthLog is what /healthz last logged. Anyone may ask /healthz, as
// often as they like: each answer is logged only when the state changes,
// and an unchanged unhealthy state once every healthLogEvery.
type healthLog struct {
	mu   sync.Mutex
	last string // "" while healthy
	at   time.Time
}

// noteHealth logs what /healthz found, problem ("" for healthy), if the log
// doesn't say so already.
func (s *Server) noteHealth(problem string) {
	h := &s.health
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	switch {
	case problem == "" && h.last != "":
		s.Log.Info("healthz: healthy again")
	case problem != "" && (problem != h.last || now.Sub(h.at) >= healthLogEvery):
		s.Log.Error("healthz: unhealthy", "problem", problem)
	default:
		return
	}
	h.last, h.at = problem, now
}

// ---- pages ----

type pageData struct {
	Fingerprint string // coordinator fingerprint (device approval page)
	Title       string
	User        *model.User
	Keys        []model.Credential
	SignIns     []signIn
	Devices     []device
	Sunset      auth.SunsetStatus
	WarnPQ      int // 90/30/7/1 or 0
	Token       string
	Username    string
	Error       string
	Fresh       bool
	Next        string
	SSH         *coord.SSHApprovalInfo
	PostURL     string
	PostTok     string
	PostState   string
	PostReturn  string
	PostHost    string
	PostConfirm bool // the post waits for a click (midwayAuthorize)

	// NeedHardwareKey: a superadmin or admin none of whose keys is a
	// hardware key (they are signed in, so the rule is not enforced yet),
	// on a server that would recognise one.
	NeedHardwareKey bool
}

// signIn is one sign-in on the account page: when, and with which key.
type signIn struct {
	Time time.Time
	Key  string
}

// device is one of the user's nodes on the account page, with the key that
// approved its enrollment and the key that approved it most recently.
type device struct {
	ID, Name, Tranche, EnrollKey, LastKey string
	LastKeyAt                             time.Time
	// Renamable: its owner may rename it here (coord.BeginRenameNode
	// says why not, for the others).
	Renamable bool
}

func (s *Server) render(w http.ResponseWriter, name string, d pageData, code int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := s.tmpl.ExecuteTemplate(w, name, d); err != nil {
		s.Log.Error("render", "template", name, "err", err)
	}
}

func (s *Server) session(r *http.Request) (model.Session, model.User, bool) {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return model.Session{}, model.User{}, false
	}
	sess, u, err := s.Auth.Session(c.Value)
	return sess, u, err == nil
}

func (s *Server) signInPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.session(r); ok {
		dest := safeNext(r.URL.Query().Get("next"))
		if dest == "" {
			dest = "/home"
		}
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	// The countdown only (the clock decides it): nothing a visitor without
	// a session loads may cost a walk over the users (finding #106).
	s.render(w, "signin.html", pageData{Title: "Sign in", Sunset: s.Auth.Countdown(), Next: safeNext(r.URL.Query().Get("next"))}, http.StatusOK)
}

func (s *Server) registerPage(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	var name string
	err := s.Auth.Store.View(func(v *store.View) error {
		u, err := s.Auth.LinkUser(v, tok)
		name = u.Username
		return err
	})
	if err != nil {
		s.render(w, "error.html", pageData{Title: "Registration", Error: err.Error()}, http.StatusNotFound)
		return
	}
	s.render(w, "register.html", pageData{Title: "Register a security key", Token: tok, Username: name, Sunset: s.Auth.Countdown()}, http.StatusOK)
}

func (s *Server) homePage(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := s.session(r)
	if !ok {
		s.toSignIn(w, r)
		return
	}
	d := pageData{Title: "Account", User: &u, Sunset: s.Auth.Countdown(), Fresh: s.Auth.Fresh(sess)}
	// The user's latest sign-ins are kept in memory. The page used to find
	// them among the newest 2,000 audit entries on every load, inside the
	// View below (findings #92, P7); it reads no journal now. Keys are
	// named in the View.
	recent := s.Auth.RecentSignIns(u.ID)
	s.Auth.Store.View(func(v *store.View) error {
		d.Keys = s.Auth.Keys(v, u.ID)
		label := func(id string) string { return s.Auth.KeyLabel(v, u.ID, id) }
		for _, in := range recent {
			d.SignIns = append(d.SignIns, signIn{Time: in.Time, Key: label(in.CredentialID)})
		}
		for _, n := range store.Filter(v, db.Nodes, func(n *model.Node) bool { return n.OwnerUserID == u.ID }) {
			t, _ := store.Get(v, db.Tranches, n.TrancheID)
			d.Devices = append(d.Devices, device{ID: n.ID, Name: n.Name, Tranche: t.Name, EnrollKey: label(n.EnrollCredentialID),
				LastKey: label(n.LastCredentialID), LastKeyAt: n.LastCredentialAt,
				Renamable: s.Coord != nil && !t.Relay && !t.Gate && policy.NodeActive(&n, &u, time.Now())})
		}
		if !s.Auth.HasPQ(v, u.ID) {
			d.WarnPQ = auth.WarnLevel(d.Sunset.DaysLeft)
		}
		// Only where adding one now would count (the server can tell a
		// hardware key): otherwise there is nothing for them to do yet.
		d.NeedHardwareKey = s.Auth.CanAttest() && s.Auth.LacksHardwareKey(v, u)
		return nil
	})
	sort.Slice(d.Devices, func(i, j int) bool { return d.Devices[i].Name < d.Devices[j].Name })
	s.render(w, "home.html", d, http.StatusOK)
}

// ---- JSON API ----

type apiError struct {
	code int
	msg  string
}

func (e *apiError) Error() string { return e.msg }

func bad(msg string) error { return &apiError{http.StatusBadRequest, msg} }

// isStoreError reports whether err comes from the store (a constraint, a
// row that vanished, the store refusing commits) rather than being a
// message the coordinator wrote for the user.
func isStoreError(err error) bool {
	for _, e := range []error{store.ErrConstraint, store.ErrNotFound, store.ErrStuck, store.ErrTooLarge, store.ErrClosed, store.ErrCorrupt} {
		if errors.Is(err, e) {
			return true
		}
	}
	return strings.HasPrefix(err.Error(), "store:")
}

// api wraps a JSON endpoint: same-origin check (CSRF), JSON body limits,
// JSON responses, and error mapping.
func (s *Server) api(fn func(w http.ResponseWriter, r *http.Request, body *apiBody) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != s.Origin || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin or non-JSON request refused"})
			return
		}
		out, err := fn(w, r, &apiBody{w, r})
		if errors.Is(err, store.ErrBudget) {
			// Not a fault of the store: this user's commits have filled
			// their share of the audit log for the day.
			err = errBudget
		}
		if err != nil {
			code := http.StatusBadRequest
			var ae *apiError
			switch {
			case errors.As(err, &ae):
				code = ae.code
			case errors.Is(err, auth.ErrNoSession), errors.Is(err, auth.ErrNotFresh):
				code = http.StatusUnauthorized
			case errors.Is(err, auth.ErrNoKey):
				code = http.StatusNotFound
			case errors.Is(err, auth.ErrLastKey), errors.Is(err, auth.ErrKeysChanged), errors.Is(err, auth.ErrTooManyKeys):
				code = http.StatusConflict
			case errors.Is(err, auth.ErrSignInFailed), errors.Is(err, auth.ErrFlagged), errors.Is(err, auth.ErrClassicalSunset),
				errors.Is(err, auth.ErrHardwareKeyNeeded), errors.Is(err, auth.ErrNoHardwareModels):
				code = http.StatusForbidden
			case errors.Is(err, auth.ErrBusy), errors.Is(err, auth.ErrTooMany), errors.Is(err, auth.ErrKeysToday):
				code = http.StatusTooManyRequests
			}
			s.noteFailure(r, code, err)
			writeJSON(w, code, map[string]string{"error": userMessage(err)})
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// noteFailure logs a refused API call, up to the limit of its address.
func (s *Server) noteFailure(r *http.Request, code int, err error) {
	if ok, _ := s.failures.Allow(r.RemoteAddr, time.Now()); !ok {
		s.unlogged.Add(1)
		return
	}
	args := []any{"path", r.URL.Path, "status", code, "err", err}
	if n := s.unlogged.Swap(0); n > 0 {
		args = append(args, "unlogged", n) // calls refused since the last line, of any address
	}
	s.Log.Info("api", args...)
}

// userMessage keeps internal detail (constraint text, verification
// internals) out of responses.
func userMessage(err error) string {
	var ae *apiError
	if errors.Is(err, coord.ErrUnknownCode) {
		return "this enrollment code is unknown or has expired"
	}
	for _, e := range []error{auth.ErrLinkInvalid, auth.ErrSignInFailed, auth.ErrClassicalSunset, auth.ErrFlagged, auth.ErrNotFresh, auth.ErrNoSession, auth.ErrBadRequest,
		auth.ErrNoKey, auth.ErrBadNickname, auth.ErrLastKey, auth.ErrKeysChanged, auth.ErrTooManyKeys, auth.ErrKeysToday, auth.ErrBusy, auth.ErrTooMany, auth.ErrBoundMismatch,
		auth.ErrApprovalNeeded, auth.ErrHardwareKeyNeeded, auth.ErrNoHardwareModels} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	if errors.As(err, &ae) {
		return ae.msg
	}
	if strings.Contains(err.Error(), "expired; please try again") {
		return "the request expired; please try again"
	}
	if strings.HasPrefix(err.Error(), "webauthn: user verification") {
		return "your security key must verify you (PIN or fingerprint)"
	}
	if strings.Contains(err.Error(), "rp_id+credential_id") {
		return "this security key is already registered"
	}
	return "the security key response could not be verified"
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// apiBody is the body of an API request. The handler reads it, after it has
// seen who asks and counted the request against their limit: one that is
// refused costs no wait for its body and no memory for it.
type apiBody struct {
	w http.ResponseWriter
	r *http.Request
}

// read reads the body. Some handlers do so for callers they can't tell yet,
// so it is small and has to arrive soon (finding #41: without a deadline a
// client could send its headers and hold the handler for good).
func (b *apiBody) read() ([]byte, error) {
	data, err := ratelimit.ReadBody(b.w, b.r, maxBody, bodyWithin)
	switch {
	case errors.Is(err, ratelimit.ErrBodyTooLarge):
		return nil, &apiError{http.StatusRequestEntityTooLarge, "request too large"}
	case err != nil:
		return nil, &apiError{http.StatusRequestTimeout, "the request did not arrive in time"}
	}
	return data, nil
}

// decode reads the body into v.
func decode(b *apiBody, v any) error {
	data, err := b.read()
	if err != nil {
		return err
	}
	if json.Unmarshal(data, v) != nil {
		return bad("malformed JSON")
	}
	return nil
}

func (s *Server) registerBegin(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	if err := s.limitBegin(r); err != nil {
		return nil, err
	}
	var in struct {
		Token string `json:"token"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	id, opts, err := s.Auth.BeginRegistrationFrom(auth.ClientAt(r.RemoteAddr), in.Token)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ceremony": id, "publicKey": opts}, nil
}

func (s *Server) registerFinish(_ http.ResponseWriter, _ *http.Request, body *apiBody) (any, error) {
	var in struct {
		Token      string                    `json:"token"`
		Ceremony   string                    `json:"ceremony"`
		Credential auth.RegistrationResponse `json:"credential"`
		Nickname   string                    `json:"nickname"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	c, err := s.Auth.FinishRegistration(in.Token, in.Ceremony, in.Credential, in.Nickname)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "credential": c.ID}, nil
}

func (s *Server) loginBegin(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	// A signed-in user stepping up is counted as that user; everyone else
	// by where they come from. So a flood of begins from outside (or from
	// a neighbour behind the same address) fills its own share of the
	// pending ceremonies and not a signed-in user's (finding #42).
	by := auth.ClientAt(r.RemoteAddr)
	if _, u, ok := s.session(r); ok {
		by = auth.Client{UserID: u.ID}
		if err := limitUser(s.asks, u); err != nil {
			return nil, err
		}
	} else if err := s.limitBegin(r); err != nil {
		return nil, err
	}
	var in struct {
		Username string `json:"username"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	id, opts, err := s.Auth.BeginLoginFrom(by, strings.TrimSpace(in.Username))
	if err != nil {
		return nil, err
	}
	return map[string]any{"ceremony": id, "publicKey": opts}, nil
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	var in struct {
		Ceremony   string                 `json:"ceremony"`
		Credential auth.AssertionResponse `json:"credential"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	// A browser that is signed in already is stepping up: the session its
	// cookie names gives way to the new one (finding #67).
	var old string
	if c, err := r.Cookie(SessionCookie); err == nil {
		old = c.Value
	}
	tok, sess, u, err := s.Auth.FinishLoginReplacing(in.Ceremony, in.Credential, old)
	if err != nil {
		return nil, err
	}
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: tok, Path: "/", Expires: sess.ExpiresAt,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	return map[string]any{"ok": true, "username": u.Username, "expires": sess.ExpiresAt}, nil
}

func (s *Server) requireSession(r *http.Request) (model.Session, model.User, error) {
	sess, u, ok := s.session(r)
	if !ok {
		return sess, u, auth.ErrNoSession
	}
	return sess, u, nil
}

func (s *Server) addKeyBegin(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, u, err := s.asking(r)
	if err != nil {
		return nil, err
	}
	if _, err := body.read(); err != nil { // says nothing
		return nil, err
	}
	id, opts, approval, approvalOpts, err := s.Auth.BeginAddKey(sess, u)
	if err != nil {
		return nil, err
	}
	// Two touches: one of the user's keys approves adding this one
	// (finding #210), then the new key registers.
	return map[string]any{"ceremony": id, "publicKey": opts,
		"approval": map[string]any{"ceremony": approval, "publicKey": approvalOpts}}, nil
}

func (s *Server) addKeyFinish(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, _, err := s.changing(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Ceremony   string                    `json:"ceremony"`
		Credential auth.RegistrationResponse `json:"credential"`
		Nickname   string                    `json:"nickname"`
		Approval   auth.Approval             `json:"approval"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	c, err := s.Auth.FinishAddKey(sess, in.Ceremony, in.Credential, in.Nickname, in.Approval)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "credential": c.ID}, nil
}

func (s *Server) renameKey(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, _, err := s.changing(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		ID       string `json:"id"`
		Nickname string `json:"nickname"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	c, err := s.Auth.RenameKey(sess, in.ID, in.Nickname)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "label": c.Label()}, nil
}

func (s *Server) reorderKeys(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, _, err := s.changing(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		IDs []string `json:"ids"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	if err := s.Auth.ReorderKeys(sess, in.IDs); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

// removeKeyBegin starts the key ceremony that approves removing one key:
// its challenge commits to that key (finding #210).
func (s *Server) removeKeyBegin(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, u, err := s.asking(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		ID string `json:"id"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	id, opts, err := s.Auth.BeginRemoveKey(sess, u, in.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ceremony": id, "publicKey": opts}, nil
}

// removeKey removes a key on the assertion made for removing it
// (removeKeyBegin); a session alone, however fresh, removes nothing. When
// the key being removed is the one this session signed in with, the
// session ends and so does the cookie.
func (s *Server) removeKey(w http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, _, err := s.changing(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		ID string `json:"id"`
		auth.Approval
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	signedOut, err := s.Auth.RemoveKey(sess, in.ID, in.Approval)
	if err != nil {
		return nil, err
	}
	if signedOut {
		clearSessionCookie(w)
	}
	return map[string]any{"ok": true, "signedOut": signedOut}, nil
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// logout is the one session call without a limit: ending a session must
// always work, and there is only one to end per sign-in.
func (s *Server) logout(w http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	if _, err := body.read(); err != nil { // says nothing
		return nil, err
	}
	if c, err := r.Cookie(SessionCookie); err == nil {
		s.Auth.Logout(c.Value)
	}
	clearSessionCookie(w)
	return map[string]any{"ok": true}, nil
}

// ---- renaming one's own nodes ----

// renameNodeBegin starts the key ceremony that approves renaming one of
// the user's nodes: its challenge commits to the node and the new name. A
// rename that would be refused is refused here, before the touch.
func (s *Server) renameNodeBegin(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, u, err := s.asking(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	id, opts, err := s.Coord.BeginRenameNode(sess, u, in.ID, in.Name)
	if err != nil {
		return nil, s.renameError(u, err)
	}
	return map[string]any{"ceremony": id, "publicKey": opts}, nil
}

// renameNode renames one of the user's nodes on the assertion made for
// that rename (renameNodeBegin); a session alone, however fresh, renames
// nothing. The node renews its certificate by itself.
func (s *Server) renameNode(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, u, err := s.changing(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		auth.Approval
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	old, err := s.Coord.RenameOwnNode(sess, u, in.ID, in.Name, in.Approval)
	if err != nil {
		return nil, s.renameError(u, err)
	}
	return map[string]any{"ok": true, "old": old, "name": in.Name}, nil
}

// renameError maps the coordinator's refusals of a rename to statuses and
// shows them as they are. The sign-in service's own errors go through as
// they are (api maps them); what the store says is for the log only.
func (s *Server) renameError(u model.User, err error) error {
	switch {
	case isApprovalError(err), errors.Is(err, store.ErrBudget):
		return err
	case errors.Is(err, coord.ErrNoSuchNode):
		return &apiError{http.StatusNotFound, "you have no such node"}
	case errors.Is(err, coord.ErrNameInvalid):
		return bad(err.Error())
	case errors.Is(err, coord.ErrNameTaken):
		return &apiError{http.StatusConflict, err.Error()}
	case errors.Is(err, coord.ErrRenameRefused):
		return &apiError{http.StatusForbidden, err.Error()}
	case errors.Is(err, coord.ErrRenameTooOften), errors.Is(err, coord.ErrNameTries):
		return &apiError{http.StatusTooManyRequests, err.Error()}
	case isStoreError(err):
		s.Log.Warn("node rename failed", "user", u.Username, "err", err)
		return bad("this node could not be renamed; try again later")
	}
	return err // an assertion that did not verify: api words it
}

// ---- enrollment approval (spec §3a "Enrolling a node") ----

// devicePage asks the user to type the code shown on the device. A code
// in the link (older clients print /device?code=...) is ignored on
// purpose: anyone can send a genuine approval link for their own request,
// so the code must come from the screen of the device being set up
// (finding #20).
func (s *Server) devicePage(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.session(r)
	if !ok {
		s.toSignIn(w, r)
		return
	}
	s.render(w, "device.html", pageData{Title: "Enroll a device", User: &u, Sunset: s.Auth.Countdown(), Fingerprint: s.Coord.Fingerprint()}, http.StatusOK)
}

// deviceLookup shows what a typed code would enroll, and whether the
// request came from the browser's network. Lookup, approve and deny all
// say whether a code exists, so each is limited per user: no guessing
// codes (finding #86: approve and deny were not limited at all).
func (s *Server) deviceLookup(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	if _, _, err := s.asking(r); err != nil {
		return nil, err
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	info, ok := s.Coord.LookupEnrollment(in.Code)
	if !ok {
		return nil, &apiError{http.StatusNotFound, userMessage(coord.ErrUnknownCode)}
	}
	browser, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		browser = r.RemoteAddr
	}
	return map[string]any{
		"code": info.UserCode, "name": info.Name, "tranche": info.Tranche, "system": info.OS + "/" + info.Arch,
		"remote": info.Remote, "created": info.Created, "browser": browser,
		// Same address, or the same /64 for IPv6.
		"sameNetwork": ratelimit.ClientKey(info.Remote) == ratelimit.ClientKey(r.RemoteAddr),
	}, nil
}

// deviceApproveBegin starts the key ceremony that approves one enrollment
// request: its challenge commits to the request's code and device key
// (finding #210).
func (s *Server) deviceApproveBegin(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, u, err := s.asking(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	id, opts, err := s.Coord.BeginEnrollApproval(sess, u, in.Code)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ceremony": id, "publicKey": opts}, nil
}

// deviceApprove approves an enrollment on the assertion made for it
// (deviceApproveBegin); a session alone, however fresh, approves nothing.
func (s *Server) deviceApprove(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, u, err := s.changing(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Code string `json:"code"`
		auth.Approval
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	n, err := s.Coord.ApproveEnrollment(sess, u, in.Code, in.Approval)
	if err != nil {
		if errors.Is(err, auth.ErrNotFresh) || errors.Is(err, coord.ErrUnknownCode) || isApprovalError(err) {
			return nil, err
		}
		if isStoreError(err) {
			// What the store says names rows and the values that clashed
			// (another node's key and id, say): for the log only.
			s.Log.Warn("device approval failed", "user", u.Username, "err", err)
			return nil, bad("this enrollment could not be approved; start it again on the device (subspace up), or ask an admin")
		}
		return nil, bad(err.Error())
	}
	ip := "" // relays have no mesh address
	if n.MeshIP4.IsValid() {
		ip = n.MeshIP4.String()
	}
	return map[string]any{"ok": true, "node": n.Name, "ip": ip}, nil
}

func (s *Server) deviceDeny(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	if _, _, err := s.asking(r); err != nil {
		return nil, err
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	s.Coord.DenyEnrollment(in.Code)
	return map[string]any{"ok": true}, nil
}

// ---- SSH touch approval (spec §7 require_touch) ----

func (s *Server) sshPage(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	_, u, ok := s.session(r)
	if !ok {
		s.toSignIn(w, r)
		return
	}
	info, found := s.Coord.LookupSSHApproval(id, u)
	if !found {
		s.render(w, "error.html", pageData{Title: "Approve SSH login", Error: "This SSH approval is unknown, expired, or not yours."}, http.StatusNotFound)
		return
	}
	s.render(w, "ssh.html", pageData{Title: "Approve SSH login", User: &u, SSH: &info, Sunset: s.Auth.Countdown()}, http.StatusOK)
}

// sshApproveBegin starts the key ceremony for one touch request: the
// challenge it returns commits to that request (finding #51).
func (s *Server) sshApproveBegin(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, u, err := s.asking(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		ID string `json:"id"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	id, opts, err := s.Coord.BeginSSHApproval(sess, u, in.ID)
	if err != nil {
		return nil, sshApprovalError(err)
	}
	return map[string]any{"ceremony": id, "publicKey": opts}, nil
}

// sshApprove approves a touch request with the assertion made for it. A
// session alone approves nothing, however fresh. (The commit it makes is
// counted where the assertion verifies: auth's limit on key uses.)
func (s *Server) sshApprove(_ http.ResponseWriter, r *http.Request, body *apiBody) (any, error) {
	sess, u, err := s.asking(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		ID         string                 `json:"id"`
		Ceremony   string                 `json:"ceremony"`
		Credential auth.AssertionResponse `json:"credential"`
	}
	if err := decode(body, &in); err != nil {
		return nil, err
	}
	if in.Ceremony == "" {
		// A page from before the update, still open in a tab.
		return nil, bad("this page is out of date; reload it and approve again")
	}
	if err := s.Coord.ApproveSSH(sess, u, in.ID, in.Ceremony, in.Credential); err != nil {
		return nil, sshApprovalError(err)
	}
	return map[string]any{"ok": true}, nil
}

// isApprovalError reports whether err is the sign-in service's answer to
// a key assertion made for an act (auth.Approve): shown as it is.
func isApprovalError(err error) bool {
	for _, e := range []error{auth.ErrSignInFailed, auth.ErrFlagged, auth.ErrClassicalSunset, auth.ErrBoundMismatch, auth.ErrApprovalNeeded,
		auth.ErrBusy, auth.ErrTooMany, auth.ErrBadRequest, auth.ErrNoSession, auth.ErrHardwareKeyNeeded} {
		if errors.Is(err, e) {
			return true
		}
	}
	return strings.Contains(err.Error(), "expired; please try again")
}

// sshApprovalError lets the sign-in service's own errors through (they map
// to statuses and messages in api) and shows the coordinator's as they are.
func sshApprovalError(err error) error {
	if isApprovalError(err) {
		return err
	}
	return bad(err.Error())
}

// midwayAuthorize is where midway sends browsers for user-access routes
// (spec §3e): after sign-in, it returns a signed assertion to the route by
// a form POST (never in a URL). The form submits itself only when the
// browser came from that route's own origin (midwayFromRoute); a navigation
// from anywhere else (another route, another site) gets the form with a
// button, so nobody signs a user in to a route they never asked for without
// a click on this page (round-8 #39, as the gate does for its own sign-in).
//
// A browser without a session goes to the sign-in page first, which sends
// it back here from this site: that says nothing of where it came from
// before, and any page can start the same trip with a link (to here or to
// the sign-in page with this page as next). So only the request that sends
// it to sign in is judged, and when it came from the route a short-lived
// cookie bound to the route and its state says so to the return trip.
func (s *Server) midwayAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	host, state, ret := q.Get("host"), q.Get("state"), q.Get("return")
	sess, u, ok := s.session(r)
	if !ok {
		s.toSignIn(w, r)
		return
	}
	auto := midwayFromRoute(r, host)
	if c, err := r.Cookie(routeSignInCookie); err == nil { // used once
		auto = auto || hmac.Equal([]byte(c.Value), []byte(s.routeSignInMark(host, state)))
		http.SetCookie(w, &http.Cookie{Name: routeSignInCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	if !plainPath(ret) {
		ret = "/"
	}
	if err := limitUser(s.asks, u); err != nil { // each one is a signature
		s.render(w, "error.html", pageData{Title: "Slow down", Error: err.Error()}, http.StatusTooManyRequests)
		return
	}
	cb, tok, err := s.Coord.RouteAuthorization(sess, u, host, state)
	if err != nil {
		s.render(w, "error.html", pageData{Title: "Access denied", Error: err.Error()}, http.StatusForbidden)
		return
	}
	// The form posts to the route's own origin; allow exactly that target.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; form-action https://"+host+"; frame-ancestors 'none'; base-uri 'none'")
	// The POST carries this origin in Origin (with no-referrer browsers
	// send "null"), which the gate checks against GateConfig.CallbackOrigin.
	// The Referer is the origin alone: no path or query.
	w.Header().Set("Referrer-Policy", "origin")
	w.Header().Set("Cache-Control", "no-store")
	d := pageData{Title: "Signing you in", PostURL: cb, PostTok: tok, PostState: state, PostReturn: ret, PostHost: host, User: &u}
	if !auto {
		d.Title, d.PostConfirm = "Sign in to "+host, true
	}
	s.render(w, "midway_post.html", d, http.StatusOK)
}

// markRouteSignIn remembers, on the way to the sign-in page, that the browser
// was sent to midwayAuthorize by the route itself.
func (s *Server) markRouteSignIn(w http.ResponseWriter, r *http.Request) {
	host, state := r.URL.Query().Get("host"), r.URL.Query().Get("state")
	if midwayFromRoute(r, host) {
		http.SetCookie(w, &http.Cookie{Name: routeSignInCookie, Value: s.routeSignInMark(host, state), Path: "/",
			MaxAge: 600, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
}

// routeSignInMark is the value of routeSignInCookie for a sign-in that
// route host started with state.
func (s *Server) routeSignInMark(host, state string) string {
	m := hmac.New(sha256.New, s.routeKey)
	m.Write([]byte(host))
	m.Write([]byte{0})
	m.Write([]byte(state))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// midwayFromRoute reports whether a request for /midway/authorize is a
// navigation from route host's own origin: the Referer is the route's
// origin (which no other page can make a browser send), or the user typed
// the address. A browser that sends no Sec-Fetch-Site is taken at its
// word, as the gate does. A navigation from this site is not: sign-in
// returns here from this site whoever sent the browser to it.
func midwayFromRoute(r *http.Request, host string) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "none":
		return true
	}
	ref, err := url.Parse(r.Referer())
	return err == nil && ref.Scheme == "https" && ref.User == nil && strings.EqualFold(ref.Host, host)
}
