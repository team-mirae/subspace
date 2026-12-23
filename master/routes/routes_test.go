// SPDX-License-Identifier: BSD-2-Clause

package routes

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A route answers whom its check lets through, and nobody when nothing
// checks its caller.
func TestTableRefusesWithoutACheck(t *testing.T) {
	tab := New()
	tab.Check(User, func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Cookie") == "" {
				http.Error(w, "sign in", http.StatusUnauthorized)
				return
			}
			h(w, r)
		}
	})
	tab.Check(Nobody, func(h http.HandlerFunc) http.HandlerFunc { return h })
	calls := 0
	h := func(w http.ResponseWriter, r *http.Request) { calls++; w.Write([]byte(r.PathValue("x"))) }
	tab.Handle("GET /open/{x}", Anyone, h)
	tab.Handle("GET /user/{x}", User, h)
	tab.Handle("GET /node/{x}", Node, h) // no check was set for nodes
	tab.Handle("GET /nobody/{x}", Nobody, h)
	tab.Handle("GET /unknown/{x}", Caller(99), h)

	for _, c := range []struct {
		path, cookie string
		code         int
	}{
		{"/open/a", "", 200}, {"/user/a", "", 401}, {"/user/a", "s=1", 200},
		{"/node/a", "s=1", 403}, {"/nobody/a", "s=1", 403}, {"/unknown/a", "s=1", 403},
		{"/else", "s=1", 404},
	} {
		r, w := httptest.NewRequest("GET", c.path, nil), httptest.NewRecorder()
		if c.cookie != "" {
			r.Header.Set("Cookie", c.cookie)
		}
		before := calls
		tab.ServeHTTP(w, r)
		if w.Code != c.code || (calls > before) != (c.code == 200) {
			t.Errorf("%s with cookie %q: %d, handler called: %v; want %d", c.path, c.cookie, w.Code, calls > before, c.code)
		}
		if c.code == 200 && w.Body.String() != "a" {
			t.Errorf("%s: the handler saw the path value %q", c.path, w.Body.String())
		}
	}
	want := []Route{{"GET /open/{x}", Anyone}, {"GET /user/{x}", User}, {"GET /node/{x}", Node}, {"GET /nobody/{x}", Nobody}, {"GET /unknown/{x}", Caller(99)}}
	if got := tab.Routes(); !slices.Equal(got, want) {
		t.Errorf("Routes: %v, want %v", got, want)
	}
}

// byPath are the functions of master/ outside this package that look at a
// request's path, each with what for. Whoever answers by path beside the
// table has made a route that its list, and the test that calls every route
// as a stranger, know nothing of. Add one here only if it opens nothing.
var byPath = map[string]string{
	"cmd/master/listen.go plainRoutes": "the same address, with https",
	"coord/meshtls.go RequireMeshSNI":  "refuses the node API under the public name, before the table",
	"web/web.go api":                   "names the route in the log",
	"web/web.go toSignIn":              "where to go after signing in",
}

// Nothing in master/ serves HTTP past the table: no other mux, not
// net/http's own, no package that registers itself there, and nothing that
// answers by path.
func TestNothingServesPastTheTable(t *testing.T) {
	used := map[string]bool{}
	files := 0
	err := filepath.WalkDir("..", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name = filepath.ToSlash(name)
		if d.IsDir() && (name == "../routes" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		files++
		src, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			return err
		}
		for _, p := range pastTheTable(src) {
			if p.fn != "" {
				at := strings.TrimPrefix(name, "../") + " " + p.fn
				if byPath[at] != "" {
					used[at] = true
					continue
				}
				p.what += " in " + p.fn
			}
			t.Errorf("%s: %s: register the route in a routes.Table", name, p.what)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 20 {
		t.Fatalf("only %d sources found", files)
	}
	for at := range byPath {
		if !used[at] {
			t.Errorf("byPath has %q, which looks at no path", at)
		}
	}
}

// past is something in a source that serves, or could serve, HTTP past the
// table: fn is the function around it when it is a look at a request's path.
type past struct{ what, fn string }

func pastTheTable(src *ast.File) (found []past) {
	// What net/http is called here, if it is imported.
	nethttp := ""
	for _, i := range src.Imports {
		switch path, _ := strconv.Unquote(i.Path.Value); path {
		case "net/http":
			nethttp = "http"
			if i.Name != nil {
				nethttp = i.Name.Name
			}
			if nethttp == "." {
				found = append(found, past{what: "imports net/http without a name"})
			}
		case "net/http/pprof", "expvar", "net/rpc":
			found = append(found, past{what: path + " serves on net/http's own mux"})
		}
	}
	for _, d := range src.Decls {
		fn := "a variable"
		if f, ok := d.(*ast.FuncDecl); ok {
			fn = f.Name.Name
		}
		ast.Inspect(d, func(n ast.Node) bool {
			s, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := s.X.(*ast.Ident); ok && x.Name == nethttp {
				switch s.Sel.Name {
				case "ServeMux", "NewServeMux", "DefaultServeMux", "Handle", "HandleFunc", "Serve", "ServeTLS", "ListenAndServe", "ListenAndServeTLS":
					found = append(found, past{what: "http." + s.Sel.Name})
				}
			}
			x, ofURL := s.X.(*ast.SelectorExpr)
			ofURL = ofURL && x.Sel.Name == "URL"
			switch s.Sel.Name {
			case "RequestURI":
				found = append(found, past{"a look at the request's path", fn})
			case "Path", "RawPath", "EscapedPath", "String":
				if ofURL {
					found = append(found, past{"a look at the request's path", fn})
				}
			}
			return true
		})
	}
	return found
}

// The look for routes past the table sees each way there is to make one.
func TestPastTheTableSeesThem(t *testing.T) {
	const imp = "import \"net/http\"\n"
	for _, c := range []struct{ src, want string }{
		{imp + "var mux = http.NewServeMux()", "http.NewServeMux"},
		{imp + "type s struct{ m *http.ServeMux }", "http.ServeMux"},
		{imp + "func f() { http.HandleFunc(\"/x\", nil) }", "http.HandleFunc"},
		{imp + "func f() { open := http.HandleFunc; open(\"/x\", nil) }", "http.HandleFunc"},
		{"import web \"net/http\"\nfunc f() { web.DefaultServeMux.Handle(\"/x\", nil) }", "http.DefaultServeMux"},
		{"import . \"net/http\"\nvar mux = NewServeMux()", "imports net/http without a name"},
		{"import _ \"net/http/pprof\"", "net/http/pprof serves on net/http's own mux"},
		{imp + "func ServeHTTP(w http.ResponseWriter, r *http.Request) { if r.URL.Path == \"/x\" { w.WriteHeader(200) } }", "a look at the request's path"},
		{imp + "func ServeHTTP(w http.ResponseWriter, r *http.Request) { switch r.RequestURI {} }", "a look at the request's path"},
		{imp + "func f(t interface{ Handle(string) }) { t.Handle(\"/x\") }", ""},
	} {
		src, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\n"+c.src, 0)
		if err != nil {
			t.Fatal(err)
		}
		found := pastTheTable(src)
		if c.want == "" && len(found) != 0 || c.want != "" && (len(found) == 0 || found[0].what != c.want) {
			t.Errorf("%s\nfound %v, want %q", c.src, found, c.want)
		}
	}
}
