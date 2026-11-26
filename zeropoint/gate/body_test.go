// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
)

// Finding #75: a body over the route's limit is answered with 413 and
// counts as a strike. When the request says how large its body is, the
// upstream never hears of it; when it doesn't (chunked), the body is cut at
// the limit and the answer is still 413, not 502.
func TestBodyLimit(t *testing.T) {
	const host = "up.zeropoint.test"
	route := api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Methods: []string{"POST"}, BodyLimit: 100, Jail: "3/1m"}
	w := newWorld(t, route)
	if e := decodeEcho(t, w.do("POST", host, "/", nil, strings.Repeat("x", 100))); e.Path != "/" {
		t.Fatalf("a body at the limit: %+v", e)
	}
	before := w.hits.Load()
	if rec := w.do("POST", host, "/", nil, strings.Repeat("x", 101)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("declared oversize body: %d %s", rec.Code, rec.Body)
	}
	if w.hits.Load() != before {
		t.Fatal("the upstream received a request whose declared body was over the limit")
	}

	// The same body without a declared length.
	chunked := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://"+host+"/", io.NopCloser(strings.NewReader(strings.Repeat("x", 500))))
		r.ContentLength = -1
		r.RemoteAddr = "203.0.113.7:51000"
		rec := httptest.NewRecorder()
		w.g.ServeHTTP(rec, r)
		return rec
	}
	if rec := chunked(); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversize body: %d %s", rec.Code, rec.Body)
	}
	// Both were strikes; a third jails the client.
	if rec := w.do("POST", host, "/", nil, "ok"); rec.Code != 200 {
		t.Fatalf("two strikes of three: %d", rec.Code)
	}
	chunked()
	if rec := w.do("POST", host, "/", nil, "ok"); rec.Code != http.StatusForbidden {
		t.Fatalf("oversize bodies don't strike: %d", rec.Code)
	}

	// Over a real connection the chunked case answers 413 too.
	w = newWorld(t, route)
	srv, client := w.serve(t, false)
	resp, err := client.Do(w.request(t, srv, "POST", host, "/", struct{ io.Reader }{strings.NewReader(strings.Repeat("x", 5000))}))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversize body over the wire: %d", resp.StatusCode)
	}
	// A route without a limit takes any size.
	w = newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Methods: []string{"POST"}})
	if rec := w.do("POST", host, "/", nil, strings.Repeat("x", 1<<20)); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"body":1048576`) {
		t.Fatalf("no limit: %d", rec.Code)
	}
}
