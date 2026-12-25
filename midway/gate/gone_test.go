// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
)

// A visitor who goes away before the upstream has answered leaves no line in
// the log: it is no fault of the upstream's, and there would be one for every
// page left early. An upstream that can't be reached still leaves one.
func TestVisitorGoneIsNotLogged(t *testing.T) {
	const host = "app.midway.test"
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
			srv, client := w.serve(t, h2)
			for range 5 {
				held := w.held.Load()
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() {
					defer close(done)
					if resp, err := client.Do(w.request(t, srv, "GET", host, "/hold", nil).WithContext(ctx)); err == nil {
						resp.Body.Close()
					}
				}()
				eventually(t, "the request to reach the upstream", func() bool { return w.held.Load() > held })
				cancel()
				<-done
			}
			eventually(t, "the requests to end", func() bool {
				w.g.upgrades.mu.Lock()
				defer w.g.upgrades.mu.Unlock()
				return len(w.g.upgrades.open) == 0
			})
			if s := w.log.String(); strings.Contains(s, "upstream error") {
				t.Fatalf("logged for visitors that went away:\n%s", s)
			}

			w.letGo()
			w.upstream.Close()
			resp, err := client.Do(w.request(t, srv, "GET", host, "/", nil))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway || !strings.Contains(w.log.String(), "upstream error") {
				t.Fatalf("an upstream that is down: status %d, log:\n%s", resp.StatusCode, w.log)
			}
		})
	}
}
