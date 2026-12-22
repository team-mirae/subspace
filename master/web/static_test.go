// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"net/http"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
)

var assetLink = regexp.MustCompile(`(?:href|src)="(/static/[^"]+)"`)

// G6: the script and style sheet were "no-store" like the pages, so every
// page view sent them again. Pages link to them under names that carry a
// hash of the content, and those are served as cacheable for good.
func TestStaticAssetsAreCachedPagesAreNot(t *testing.T) {
	h := newHarness(t)
	resp, body := h.get("/")
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("sign-in page Cache-Control %q, want no-store", cc)
	}
	links := assetLink.FindAllStringSubmatch(body, -1)
	if len(links) != 4 {
		t.Fatalf("the sign-in page links %d static files, want its icon, style sheet, logo and script:\n%s", len(links), body)
	}
	for _, m := range links {
		link := m[1]
		if !regexp.MustCompile(`^/static/[a-z-]+\.[0-9a-f]{12}\.(js|css|svg)$`).MatchString(link) {
			t.Fatalf("asset link %q carries no content hash", link)
		}
		resp, content := h.get(link)
		if resp.StatusCode != 200 || len(content) < 300 {
			t.Fatalf("GET %s: %d, %d bytes", link, resp.StatusCode, len(content))
		}
		if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "max-age=31536000") || !strings.Contains(cc, "immutable") {
			t.Errorf("%s Cache-Control %q, want a year and immutable", link, cc)
		}
		wantType := map[string]string{".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}[path.Ext(link)]
		if ct := resp.Header.Get("Content-Type"); ct != wantType || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s Content-Type %q (nosniff %q), want %q", link, ct, resp.Header.Get("X-Content-Type-Options"), wantType)
		}
		// Asked again with what it has, a browser is told it is current.
		etag := resp.Header.Get("ETag")
		req, _ := http.NewRequest("GET", h.srv.URL+link, nil)
		req.Header.Set("If-None-Match", etag)
		again, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		again.Body.Close()
		if etag == "" || again.StatusCode != http.StatusNotModified {
			t.Errorf("%s with If-None-Match %q: %d, want 304", link, etag, again.StatusCode)
		}
		// The plain name still answers, with the same bytes, and is not
		// to be kept: its content changes with a release.
		name := link[:strings.Index(link, ".")]
		plain := name + path.Ext(link)
		resp, same := h.get(plain)
		if resp.StatusCode != 200 || same != content || resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s: %d, same bytes %v, Cache-Control %q", plain, resp.StatusCode, same == content, resp.Header.Get("Cache-Control"))
		}
		// Another hash is another file: there is none.
		stale := name + ".000000000000" + path.Ext(link)
		if resp, _ := h.get(stale); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s (a hash of no file): %d, want 404", stale, resp.StatusCode)
		}
	}
	for _, p := range []string{"/static/", "/static/nope.js", "/static/../web.go", "/static/app.js/x"} {
		if resp, _ := h.get(p); resp.StatusCode == http.StatusOK {
			t.Errorf("GET %s: 200", p)
		}
	}
	// API answers and signed-in pages stay uncached.
	if resp, _ := h.post("/api/login/begin", map[string]string{"username": "admin"}, nil); resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("API Cache-Control %q", resp.Header.Get("Cache-Control"))
	}
	h.signUp(webauthntest.New("127.0.0.1", h.origin, false), "")
	resp, body = h.get("/home")
	if resp.Header.Get("Cache-Control") != "no-store" || len(assetLink.FindAllString(body, -1)) != 4 {
		t.Errorf("account page: Cache-Control %q, %d asset links", resp.Header.Get("Cache-Control"), len(assetLink.FindAllString(body, -1)))
	}
	if resp, _ := h.get("/healthz"); resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("healthz Cache-Control %q", resp.Header.Get("Cache-Control"))
	}
}
