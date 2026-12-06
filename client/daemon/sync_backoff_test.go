// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuffer is a log destination the test reads while the loop writes.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), s)
}

// A sync answered 409 whose renewal is rate limited (429) is followed by
// the wait the coordinator asked for, although the renewal asked for a
// sync: the loop used to skip the wait for that, and asked many times a
// second for the whole Retry-After (round-7 #203). Without a Retry-After
// the backoff holds it, and the same error is logged once.
func TestSyncHonoursRateLimitedRenewal(t *testing.T) {
	for _, tt := range []struct {
		name       string
		retryAfter string
		most       int // syncs (and renewals) in two seconds
	}{
		{"retry-after", "2619", 1},
		{"backoff only", "", 40}, // waits of at least 50 ms
	} {
		t.Run(tt.name, func(t *testing.T) {
			tc := newTestCoord(t)
			d, ts, serial := coordSession(t, tc, time.Now().Add(week))
			var logged lockedBuffer
			d.log = slog.New(slog.NewTextHandler(&logged, nil))
			// No gap between syncs and short waits: only what this fix adds
			// keeps the loop from spinning.
			ts.syncTimes = syncTimes{retryMin: 50 * time.Millisecond, retryMax: 200 * time.Millisecond, rejectMin: 50 * time.Millisecond,
				rejectMax: 200 * time.Millisecond, quick: time.Millisecond, gap: time.Millisecond}
			tc.setCert(serial, certRenewOnly)
			tc.onRenew = func(int, string) *answer {
				a := apiError(http.StatusTooManyRequests, "too many requests")
				a.retryAfter = tt.retryAfter
				return a
			}
			go ts.syncLoop(ts.ctx)
			time.Sleep(2 * time.Second)
			syncs, renews := tc.calls()
			if len(syncs) < 1 || len(syncs) > tt.most || len(renews) > tt.most {
				t.Fatalf("%d syncs and %d renewals in 2 s, want 1 to %d", len(syncs), len(renews), tt.most)
			}
			if n := logged.count("the renewal failed"); n != 1 {
				t.Fatalf("the same error logged %d times, want once:\n%s", n, logged.b.String())
			}
			ts.mu.Lock()
			err := ts.err
			ts.mu.Unlock()
			if !strings.Contains(err, "too many requests") {
				t.Fatalf("session error %q", err)
			}
		})
	}
}

// The waits after failures are random within their bounds (round-7 #205):
// nodes that failed at once don't all come back at once.
func TestJitteredBackoff(t *testing.T) {
	lo, hi := time.Second, time.Minute
	first := map[time.Duration]bool{}
	for range 200 {
		w := jittered(0, lo, hi)
		if w < lo || w > 3*lo {
			t.Fatalf("first wait %v, want from %v to %v", w, lo, 3*lo)
		}
		first[w.Truncate(100*time.Millisecond)] = true
	}
	if len(first) < 10 {
		t.Fatalf("200 first waits fell in %d buckets of 100 ms: not spread", len(first))
	}
	var sum time.Duration
	const n = 2000
	w := time.Duration(0)
	for range n {
		w = jittered(w, lo, hi)
		if w < lo || w > hi {
			t.Fatalf("wait %v outside [%v, %v]", w, lo, hi)
		}
		sum += w
	}
	if mean := sum / n; mean < 10*time.Second || mean > 50*time.Second {
		t.Fatalf("mean wait %v once backed off, want well between the bounds", mean)
	}
	if got := jittered(time.Hour, lo, lo); got != lo {
		t.Fatalf("lo == hi: %v", got)
	}
}
