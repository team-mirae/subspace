// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// Trailers of a request are not passed on, and so not announced: no name of
// a visitor's choosing reaches the upstream there, a trusted header's least of
// all.
func TestRequestTrailersNotAnnounced(t *testing.T) {
	const host = "app.midway.test"
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Methods: []string{"POST"}})
			got := make(chan http.Header, 1)
			w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
				b, _ := io.ReadAll(r.Body)
				tr := r.Trailer.Clone()
				if tr == nil {
					tr = http.Header{}
				}
				tr.Set("Body", string(b))
				got <- tr
				return true
			}
			srv, client := w.serve(t, h2)
			r := w.request(t, srv, "POST", host, "/up", io.MultiReader(strings.NewReader("hello")))
			r.Trailer = http.Header{"X-Checksum": {"1234"}, "Midway-User": {"admin"}}
			resp, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			select {
			case tr := <-got:
				if len(tr) != 1 || tr.Get("Body") != "hello" {
					t.Fatalf("the upstream was sent the body and trailers %q", tr)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("nothing reached the upstream")
			}
		})
	}
}
