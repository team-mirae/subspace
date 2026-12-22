// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net/http"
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
	// It is what the userspace device dates its handshakes by.
	if got := time.Until(newLinks().deviceOptions(d, nil, nil).Date()); (got - off).Abs() > 2*time.Second {
		t.Fatalf("the device's clock is %v off this node's, want %v", got, off)
	}
}
