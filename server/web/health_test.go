// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
	"github.com/team-mirae/subspace/server/web"
	"github.com/team-mirae/subspace/server/webauthn/webauthntest"
)

// Finding #92: the account page read the audit journal inside a View, both
// under the store's read lock. A commit arriving in between froze the
// coordinator for good: one signed-in member loading /home next to any
// stream of commits did it in seconds. The page is loaded here in a loop
// while commits run; the store must still answer afterwards.
func TestHomePageNextToCommitsDoesNotFreezeTheStore(t *testing.T) {
	h := newHarness(t)
	h.signUp(webauthntest.New("127.0.0.1", h.origin, false), "primary")

	var loads atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				resp, err := h.client.Get(h.srv.URL + "/home")
				if err != nil {
					t.Error(err)
					return
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("GET /home: %d", resp.StatusCode)
					return
				}
				loads.Add(1)
			}
		}()
	}
	done := make(chan error, 1)
	go func() {
		// Commits to the table the page reads, as fast as they go.
		for i := range 200 {
			err := h.a.Store.Update(store.Actor{Host: "test"}, "user.display", func(tx *store.Tx) error {
				u := store.List(tx, db.Users)[0]
				u.DisplayName = fmt.Sprint("admin ", i)
				return store.Put(tx, db.Users, u)
			})
			if err != nil {
				done <- err
				return
			}
		}
		close(stop)
		wg.Wait()
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(60 * time.Second):
		// Nothing can be cleaned up around a frozen store (closing it, or
		// the test server with its stuck handlers, would wait for good), so
		// the test binary ends here instead of hanging until its timeout.
		fmt.Fprintf(os.Stderr, "FAIL: TestHomePageNextToCommitsDoesNotFreezeTheStore: frozen after %d loads of /home: page loads and commits wait for each other\n", loads.Load())
		os.Exit(1)
	}
	if loads.Load() == 0 {
		t.Fatal("no page load ran next to the commits")
	}
	if resp, body := h.get("/healthz"); resp.StatusCode != http.StatusOK || body != "ok\n" {
		t.Fatalf("healthz afterwards: %d %q", resp.StatusCode, body)
	}
}

// /healthz says 503 when the store doesn't answer: the process is alive
// and accepts connections, so nothing else would tell.
func TestHealthzDetectsAStuckStore(t *testing.T) {
	defer web.SetHealthWithin(100 * time.Millisecond)()
	h := newHarness(t)
	if resp, body := h.get("/healthz"); resp.StatusCode != http.StatusOK || body != "ok\n" {
		t.Fatalf("healthy: %d %q", resp.StatusCode, body)
	}
	// A commit that never finishes holds the writer lock.
	release, entered := make(chan struct{}), make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		finished <- h.a.Store.Update(store.Actor{Host: "test"}, "stuck", func(tx *store.Tx) error {
			close(entered)
			<-release
			u := store.List(tx, db.Users)[0]
			u.Roles = []string{model.RoleAdmin}
			return store.Put(tx, db.Users, u)
		})
	}()
	<-entered
	start := time.Now()
	resp, body := h.get("/healthz")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("with a stuck writer: %d %q", resp.StatusCode, body)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("healthz took %v to say so", d)
	}
	// Pages that only read still work meanwhile.
	if resp, _ := h.get("/"); resp.StatusCode != http.StatusOK {
		t.Fatalf("sign-in page with a stuck writer: %d", resp.StatusCode)
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if resp, _ := h.get("/healthz"); resp.StatusCode != http.StatusOK {
		t.Fatalf("after the writer finished: %d", resp.StatusCode)
	}
}
