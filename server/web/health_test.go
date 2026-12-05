// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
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
	defer web.SetHealthWithin(300 * time.Millisecond)()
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
	// Healthy again (the deadline here is a fraction of a second: give a
	// loaded machine a few tries).
	for try := 0; ; try++ {
		if resp, _ := h.get("/healthz"); resp.StatusCode == http.StatusOK {
			break
		} else if try == 30 {
			t.Fatalf("after the writer finished: %d", resp.StatusCode)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Finding #41: the API read its request body with no deadline, before any
// authentication or limit. A client that sent the headers of a sign-in
// begin and then nothing held a handler for as long as it liked, and one
// HTTP/2 connection carries many such requests.
func TestStalledRequestBodyIsCutOff(t *testing.T) {
	defer web.SetBodyWithin(150 * time.Millisecond)()
	h := newHarness(t)
	pr, pw := io.Pipe()
	defer pw.Close()
	req, _ := http.NewRequest("POST", h.srv.URL+"/api/login/begin", pr)
	req.ContentLength = 40
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", h.origin)
	go pw.Write([]byte(`{"username":`)) // and never the rest
	type answer struct {
		status int
		err    error
	}
	done := make(chan answer, 1)
	start := time.Now()
	go func() {
		resp, err := h.client.Do(req)
		if err != nil {
			done <- answer{err: err}
			return
		}
		resp.Body.Close()
		done <- answer{status: resp.StatusCode}
	}()
	select {
	case a := <-done:
		if a.err != nil || a.status != http.StatusRequestTimeout {
			t.Fatalf("a stalled body: %d %v, want 408", a.status, a.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server is still waiting for a request body that stopped arriving")
	}
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Fatalf("answered after %v: before the deadline", d)
	}
	// Requests that arrive whole are not affected.
	if resp, out := h.post("/api/login/begin", map[string]string{"username": "admin"}, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("an ordinary request afterwards: %d %v", resp.StatusCode, out)
	}
}

// Anyone may ask /healthz as often as they like. While the coordinator is
// unhealthy, that writes one error line, not one per request; recovery is
// logged once.
func TestHealthzLogsChangesNotRequests(t *testing.T) {
	defer web.SetHealthWithin(50 * time.Millisecond)()
	h := newHarness(t)
	release, entered := make(chan struct{}), make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		finished <- h.a.Store.Update(store.Actor{Host: "test"}, "stuck", func(tx *store.Tx) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	for range 10 {
		if resp, _ := h.get("/healthz"); resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("with a stuck writer: %d", resp.StatusCode)
		}
	}
	if n := strings.Count(h.logs.String(), "healthz: unhealthy"); n != 1 {
		t.Fatalf("10 requests while unhealthy wrote %d error lines; want 1:\n%s", n, h.logs.String())
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	for try := 0; ; try++ {
		if resp, _ := h.get("/healthz"); resp.StatusCode == http.StatusOK {
			break
		} else if try == 30 {
			t.Fatalf("after the writer finished: %d", resp.StatusCode)
		}
		time.Sleep(100 * time.Millisecond)
	}
	h.get("/healthz")
	if n := strings.Count(h.logs.String(), "healthz: healthy again"); n != 1 {
		t.Fatalf("recovery logged %d times; want 1", n)
	}
}
