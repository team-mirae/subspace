// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/web"
)

// publicRoutes are the only routes that answer a caller who is nobody yet,
// each with the reason. Every other route the master registers must refuse
// one: a route that is new and in neither state fails the test below. Add
// one here only if anyone on the internet may call it.
var publicRoutes = map[string]string{
	"GET /static/{file}":        "style sheets, scripts and icons",
	"GET /{$}":                  "the sign-in page",
	"GET /register/{token}":     "the registration link is the credential",
	"GET /healthz":              "says ok or unhealthy, nothing else",
	"POST /api/register/begin":  "the registration link is the credential",
	"POST /api/register/finish": "the ceremony of register/begin",
	"POST /api/login/begin":     "starts a sign-in",
	"POST /api/login/finish":    "the security key's answer is the credential",
	"POST /api/logout":          "ends the caller's session, if there is one",
	"POST /api/v1/enroll/start": "a new device has no certificate; a user approves it",
	"POST /api/v1/enroll/poll":  "the device code is the credential",
	"GET /api/v1/root.pem":      "the root certificate is public",
}

func TestEveryRouteRefusesStrangers(t *testing.T) {
	h, _ := newCoordHarness(t)
	routes := registeredRoutes(t)
	for p := range publicRoutes {
		if !routes[p] {
			t.Errorf("publicRoutes has %q, which is not registered", p)
		}
	}

	h.signUp(webauthntest.New("127.0.0.1", h.origin, false), "")
	req, _ := http.NewRequest("GET", h.origin+"/", nil)
	var session string
	for _, c := range h.client.Jar.Cookies(req.URL) {
		if c.Name == web.SessionCookie {
			session = c.Value
		}
	}
	client := &http.Client{Transport: h.srv.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	call := func(route, cookie, origin string) (int, string) {
		t.Helper()
		method, path, _ := strings.Cut(route, " ")
		req, err := http.NewRequest(method, h.origin+wildcard.ReplaceAllString(path, "x"), strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: web.SessionCookie, Value: cookie})
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Location")
	}
	// refused: 401 from an API, the sign-in page instead of any other page.
	refused := func(who, route, cookie string) {
		t.Helper()
		code, to := call(route, cookie, h.origin)
		if strings.Contains(route, " /api/") {
			if code != http.StatusUnauthorized {
				t.Errorf("%s with %s: %d, want 401", route, who, code)
			}
		} else if code != http.StatusSeeOther || to != "/" && !strings.HasPrefix(to, "/?next=") {
			t.Errorf("%s with %s: %d to %q, want 303 to the sign-in page", route, who, code, to)
		}
	}
	// The session is good, or the rest would show nothing.
	if code, _ := call("GET /home", session, h.origin); code != http.StatusOK {
		t.Fatalf("GET /home with a session: %d", code)
	}
	nodeAPI := func(route string) bool { return strings.Contains(route, " /api/v1/") }
	for route := range routes {
		if publicRoutes[route] == "" {
			refused("no session", route, "")
			refused("a made-up session", route, strings.Repeat("A", len(session)))
			if nodeAPI(route) {
				refused("a user's session and no node certificate", route, session)
			}
		}
		if strings.HasPrefix(route, "POST ") && !nodeAPI(route) {
			if code, _ := call(route, session, "https://evil.example"); code != http.StatusForbidden {
				t.Errorf("%s with a session, from another site's page: %d, want 403", route, code)
			}
		}
	}
	// None of that ended the session; signing out does, for whoever kept it.
	if code, _ := call("GET /home", session, h.origin); code != http.StatusOK {
		t.Fatalf("GET /home with the session afterwards: %d", code)
	}
	if code, _ := call("POST /api/logout", session, h.origin); code != http.StatusOK {
		t.Fatalf("sign out: %d", code)
	}
	for route := range routes {
		if publicRoutes[route] == "" {
			refused("a session that was signed out", route, session)
		}
	}
}

// registeredRoutes reads the patterns given to Handle and HandleFunc in the
// sources of the sign-in pages and the node API: http.ServeMux can't list
// what it has.
func registeredRoutes(t *testing.T) map[string]bool {
	t.Helper()
	parse := func(dir string, visit func(ast.Node) bool) {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		if len(files) == 0 {
			t.Fatalf("no sources in %s", dir)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, visit)
		}
	}
	paths := map[string]string{} // the string constants of core/api
	parse("../../core/api", func(n ast.Node) bool {
		if v, ok := n.(*ast.ValueSpec); ok {
			for i, name := range v.Names {
				if i < len(v.Values) {
					if l, ok := v.Values[i].(*ast.BasicLit); ok && l.Kind == token.STRING {
						paths[name.Name], _ = strconv.Unquote(l.Value)
					}
				}
			}
		}
		return true
	})
	var text func(e ast.Expr) string
	text = func(e ast.Expr) string {
		switch e := e.(type) {
		case *ast.BasicLit:
			s, _ := strconv.Unquote(e.Value)
			return s
		case *ast.BinaryExpr:
			return text(e.X) + text(e.Y)
		case *ast.SelectorExpr:
			if s := paths[e.Sel.Name]; s != "" {
				return s
			}
		}
		t.Fatalf("a route's pattern is neither a string nor a constant of core/api (%T): teach this test to read it", e)
		return ""
	}
	routes := map[string]bool{}
	for _, dir := range []string{".", "../coord"} {
		before := len(routes)
		parse(dir, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok && len(c.Args) == 2 {
				if s, ok := c.Fun.(*ast.SelectorExpr); ok && (s.Sel.Name == "HandleFunc" || s.Sel.Name == "Handle") {
					p := text(c.Args[0])
					if !strings.HasPrefix(p, "GET /") && !strings.HasPrefix(p, "POST /") {
						t.Errorf("route %q: want GET or POST and a path, so that no other method gets in", p)
					}
					routes[p] = true
				}
			}
			return true
		})
		if len(routes) == before {
			t.Fatalf("no routes found in %s", dir)
		}
	}
	return routes
}
