// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// A node learns the coordinator's time as soon as it is connected, also when
// it holds the current map and its first sync is a long-poll; and asks for
// it once, not with every sync.
func TestTheCoordinatorsTimeIsLearned(t *testing.T) {
	tc := newTestCoord(t)
	const off = -53 * time.Second
	var asked atomic.Int64
	inner := tc.srv.Config.Handler
	tc.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			asked.Add(1)
			w.Header().Set("Date", time.Now().Add(off).UTC().Format(http.TimeFormat))
			return
		}
		w.Header()["Date"] = nil // (as slow as a long-poll's: of no use)
		inner.ServeHTTP(w, r)
	})
	tc.setMap(testMap(1))
	d, ts, _ := coordSession(t, tc, time.Now().Add(30*24*time.Hour))
	ts.syncTimes.ask = 10 * time.Millisecond
	if !d.clock.Vague() || time.Since(d.clock.Now()).Abs() > time.Second {
		t.Fatal("before any answer the time is not the system's")
	}
	ts.startSync(t)
	eventually(t, 5*time.Second, "the coordinator's time", func() bool { return !d.clock.Vague() })
	if got := time.Until(d.clock.Now()); (got - off).Abs() > 2*time.Second {
		t.Fatalf("%v off this node's clock, want %v", got, off)
	}
	for v := uint64(2); v < 6; v++ { // more syncs
		n := tc.syncCount()
		tc.setMap(testMap(v))
		eventually(t, 5*time.Second, "another sync", func() bool { return tc.syncCount() > n })
	}
	if n := asked.Load(); n != 1 {
		t.Fatalf("asked for the time %d times", n)
	}
	// It is what the messages between nodes are dated by.
	for what, date := range map[string]func() time.Time{
		"WireGuard handshakes": newLinks().deviceOptions(d, nil, nil).Date,
		"the key exchange":     ts.pq.Date,
		"hole punching":        ts.sock.Date,
	} {
		if got := time.Until(date()); (got - off).Abs() > 2*time.Second {
			t.Errorf("the clock of %s is %v off this node's, want %v", what, got, off)
		}
	}
}

// When a session starts it asks at once: what it sends its peers in the first
// moments is dated too. Later it waits for the sync's answer first.
func TestTheTimeIsAskedForAtOnce(t *testing.T) {
	tc := newTestCoord(t)
	const off = 40 * time.Second
	var asked atomic.Int64
	var date atomic.Bool
	inner := tc.srv.Config.Handler
	tc.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Date"] = nil
		if r.URL.Path != "/healthz" {
			inner.ServeHTTP(w, r)
			return
		}
		if date.Load() {
			w.Header().Set("Date", time.Now().Add(off).UTC().Format(http.TimeFormat))
		}
		asked.Add(1)
	})
	tc.setMap(testMap(1))
	d, ts, _ := coordSession(t, tc, time.Now().Add(30*24*time.Hour))
	ts.syncTimes.ask = time.Hour
	date.Store(true)
	ts.startSync(t)
	eventually(t, 5*time.Second, "the coordinator's time", func() bool { return !d.clock.Vague() })
	if got := time.Until(d.clock.Now()); (got - off).Abs() > 2*time.Second {
		t.Fatalf("%v off this node's clock, want %v", got, off)
	}

	// An answer without a date leaves the time to ask for; not at once again.
	date.Store(false)
	asked.Store(0)
	d, ts, _ = coordSession(t, tc, time.Now().Add(30*24*time.Hour))
	ts.syncTimes.ask = time.Hour
	ts.startSync(t)
	eventually(t, 5*time.Second, "the question", func() bool { return asked.Load() > 0 })
	for v := uint64(2); v < 6; v++ {
		n := tc.syncCount()
		tc.setMap(testMap(v))
		eventually(t, 5*time.Second, "another sync", func() bool { return tc.syncCount() > n })
	}
	if n := asked.Load(); n != 1 || !d.clock.Vague() {
		t.Fatalf("asked for the time %d times in a few syncs", n)
	}
}

// A daemon that starts again with a clock that is behind goes on from the
// time the one before ended with, also before the coordinator answers.
func TestTheCoordinatorsTimeIsKeptOverARestart(t *testing.T) {
	const ahead = 10 * time.Minute
	dir := shortDir(t)
	start := func() *Daemon {
		d, err := New(Config{StateDir: dir, Socket: filepath.Join(dir, "s"), Log: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := start()
	now := time.Now()
	d.clock.Answered(now, now, now.Add(ahead))
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- d.Run(ctx) }()
	eventually(t, 5*time.Second, "the socket", func() bool { _, err := os.Stat(d.cfg.Socket); return err == nil })
	stop()
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if got := time.Until(start().clock.Now()); (got - ahead).Abs() > 2*time.Second {
		t.Fatalf("the next daemon starts %v off this node's clock, want %v", got, ahead)
	}
}
