// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// Finding G4: the gate tells the source which version it holds, so a source
// that can wait answers only when there is something new. An "unchanged"
// answer keeps the configuration and doesn't extend its lease; from half
// the lease on the gate asks for the whole configuration again.
func TestKnownVersionAndUnchanged(t *testing.T) {
	const host = "app.zeropoint.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	var asked []uint64
	unchanged := false
	w.fetch = func(_ context.Context, known uint64) (*api.GateConfig, error) {
		asked = append(asked, known)
		if unchanged {
			return nil, ErrUnchanged
		}
		return w.snapshot(), nil
	}
	w.cfg.Version, w.cfg.LeaseExpires = 41, w.now.Add(10*time.Minute)
	w.refresh(t) // the gate holds version 1 from newWorld: asks with that
	w.refresh(t)
	if len(asked) != 2 || asked[0] != 1 || asked[1] != 41 {
		t.Fatalf("known versions sent: %v, want [1 41]", asked)
	}

	// Unchanged: same configuration, same lease.
	unchanged = true
	before := w.g.Config()
	w.now = w.now.Add(4 * time.Minute)
	w.refresh(t)
	if w.g.Config() != before || asked[2] != 41 {
		t.Fatalf("after an unchanged answer: config replaced or asked with %d", asked[2])
	}
	if rec := w.do("GET", host, "/", nil, ""); rec.Code != 200 {
		t.Fatalf("serving from the kept configuration: %d", rec.Code)
	}
	// Half the lease is over: the gate asks for the whole configuration,
	// and a source that still says "unchanged" is in error.
	w.now = w.now.Add(time.Minute + time.Second)
	if err := w.g.Refresh(context.Background()); err == nil || asked[3] != 0 {
		t.Fatalf("past half the lease: asked with %d, err %v", asked[3], err)
	}
	// However often "unchanged" comes back, the lease runs out when it said.
	w.now = w.now.Add(5 * time.Minute)
	w.g.Refresh(context.Background())
	if rec := w.do("GET", host, "/", nil, ""); rec.Code != 503 {
		t.Fatalf("an unchanged answer extended the lease: %d", rec.Code)
	}
	// A full answer renews it.
	unchanged = false
	w.cfg.LeaseExpires = w.now.Add(10 * time.Minute)
	w.refresh(t)
	if rec := w.do("GET", host, "/", nil, ""); rec.Code != 200 {
		t.Fatalf("after a new configuration: %d", rec.Code)
	}

	// A lease too short to wait in: a call held just before its half would
	// leave no room to come back and renew it. The gate never names its
	// version then, and is answered at once, as before v0.5.8.
	asked = nil
	w.cfg.Version, w.cfg.LeaseExpires = 43, w.now.Add(2*holdRoom-time.Second)
	w.refresh(t) // takes the short lease on
	w.refresh(t)
	if len(asked) != 2 || asked[0] != 41 || asked[1] != 0 {
		t.Fatalf("with a lease just too short the gate asked with %v, want [41 0]", asked)
	}
	w.cfg.LeaseExpires = w.now.Add(2 * holdRoom)
	w.refresh(t) // takes the longer one on
	w.refresh(t)
	if len(asked) != 4 || asked[2] != 0 || asked[3] != 43 {
		t.Fatalf("with a lease just long enough the gate asked with %v, want [41 0 0 43]", asked)
	}

	// A gate without a configuration asks for all of it.
	asked = nil
	g := New(w.fetch, nil)
	g.Refresh(context.Background())
	if len(asked) != 1 || asked[0] != 0 {
		t.Fatalf("first fetch asked with %v", asked)
	}
	// A source that answers with nothing at all is an error, not a panic.
	g = New(func(context.Context, uint64) (*api.GateConfig, error) { return nil, nil }, nil)
	if err := g.Refresh(context.Background()); err == nil {
		t.Fatal("no configuration and no error accepted")
	}
}

// A fetch that the source holds doesn't hold requests up: they are served
// from the configuration the gate has.
func TestHeldFetchDoesNotBlockServing(t *testing.T) {
	const host = "app.zeropoint.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	holding, release := make(chan struct{}), make(chan struct{})
	w.fetch = func(ctx context.Context, known uint64) (*api.GateConfig, error) {
		close(holding)
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return nil, ErrUnchanged
	}
	done := make(chan error)
	go func() { done <- w.g.Refresh(context.Background()) }()
	<-holding
	for range 5 {
		if rec := w.do("GET", host, "/", nil, ""); rec.Code != 200 {
			t.Fatalf("request while a fetch is held: %d", rec.Code)
		}
	}
	if len(w.g.Hosts()) != 1 || w.g.Config() == nil {
		t.Fatal("the route table isn't readable while a fetch is held")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Run asks a source that answers at once once per interval (after the two
// fetches it has saved up), and a source that holds its calls again as soon
// as each returns.
func TestRunPacing(t *testing.T) {
	const every = 60 * time.Millisecond
	run := func(hold time.Duration, changed bool) int32 {
		var calls atomic.Int32
		cfg := &api.GateConfig{Version: 1, LeaseExpires: time.Now().Add(time.Hour), GateDomain: "zeropoint.test"}
		g := New(func(ctx context.Context, known uint64) (*api.GateConfig, error) {
			calls.Add(1)
			select {
			case <-time.After(hold):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if known != 0 && !changed {
				return nil, ErrUnchanged
			}
			return cfg, nil
		}, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 10*every)
		defer cancel()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); g.Run(ctx, every) }()
		wg.Wait()
		return calls.Load()
	}
	// At once, in 10 intervals: the 2 saved up and about 10 more, never a
	// busy loop.
	if n := run(0, true); n < 8 || n > 14 {
		t.Errorf("a source that answers at once was asked %d times in 10 intervals", n)
	}
	// Held for two intervals: asked again directly, about 5 times.
	if n := run(2*every, false); n < 4 || n > 6 {
		t.Errorf("a source that holds for 2 intervals was asked %d times in 10", n)
	}
	// Held for a fifth of an interval and always changed: paced like the
	// first, not asked 50 times.
	if n := run(every/5, true); n < 8 || n > 14 {
		t.Errorf("a source that answers quickly was asked %d times in 10 intervals", n)
	}
}

func TestPacer(t *testing.T) {
	const every = 30 * time.Second
	t0 := time.Unix(1_000_000, 0)
	p := pacer{every: every, tokens: pacerBurst, last: t0}
	at := func(d time.Duration) time.Duration { return p.next(t0.Add(d)) }
	if at(0) != 0 || at(0) != 0 {
		t.Fatal("the first two fetches should start at once")
	}
	if w := at(0); w != every {
		t.Fatalf("third fetch in a row waits %s, want a whole interval", w)
	}
	if w := at(10 * time.Second); w != 20*time.Second {
		t.Fatalf("10 s later it waits %s more", w)
	}
	if at(30*time.Second) != 0 {
		t.Fatal("an interval later the fetch may start")
	}
	if w := at(30 * time.Second); w != every {
		t.Fatalf("and the next waits %s", w)
	}
	// A call held for 55 s has earned its successor, and most of another.
	if at(85*time.Second) != 0 {
		t.Fatal("after a held call the next fetch should start at once")
	}
	if w := at(85 * time.Second); w != 5*time.Second {
		t.Fatalf("the one after that waits %s, want 5 s", w)
	}
	if at(90*time.Second) != 0 {
		t.Fatal("and then starts")
	}
	// Savings don't grow beyond the burst.
	if at(time.Hour) != 0 || at(time.Hour) != 0 || at(time.Hour) == 0 {
		t.Fatal("an hour of quiet saved up more than two fetches")
	}
}

// A failing source is logged and asked again; the gate serves from what it
// has until the lease ends.
func TestRunSurvivesErrors(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.zeropoint.test", Access: "public", Paths: []string{"/"}})
	var calls atomic.Int32
	w.fetch = func(context.Context, uint64) (*api.GateConfig, error) {
		calls.Add(1)
		return nil, errors.New("daemon is away")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	w.g.Run(ctx, 40*time.Millisecond)
	if n := calls.Load(); n < 3 || n > 9 {
		t.Errorf("a failing source was asked %d times in 5 intervals", n)
	}
	if !strings.Contains(w.log.String(), "daemon is away") {
		t.Errorf("failures not logged:\n%s", w.log)
	}
	if rec := w.do("GET", "app.zeropoint.test", "/", nil, ""); rec.Code != 200 {
		t.Fatalf("serving from the cached configuration: %d", rec.Code)
	}
}
