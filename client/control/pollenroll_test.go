// SPDX-License-Identifier: BSD-2-Clause

package control

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// pollServer answers enrollment polls with answer(n) for the nth poll
// (from 1); a zero status drops the connection without an answer.
func pollServer(t *testing.T, answer func(n int) (status int, retryAfter string)) (*Client, *atomic.Int32) {
	t.Helper()
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != api.PathEnrollPoll {
			http.NotFound(w, r)
			return
		}
		status, ra := answer(int(polls.Add(1)))
		switch status {
		case 0:
			conn, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		case http.StatusOK:
			json.NewEncoder(w).Encode(api.EnrollResult{NodeID: "n1", FQDN: "n1.core.mesh.test"})
			return
		}
		if ra != "" {
			w.Header().Set("Retry-After", ra)
		}
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(api.Error{Error: http.StatusText(status)})
	}))
	t.Cleanup(srv.Close)
	return newClient(srv.URL, &tls.Config{}, nil), &polls
}

// A poll that gets no answer, or a 5xx or 429, doesn't end the wait for
// approval (round-7 #207): the approval that follows is still taken.
func TestPollEnrollRetriesTransportErrors(t *testing.T) {
	c, polls := pollServer(t, func(n int) (int, string) {
		switch n {
		case 1:
			return http.StatusAccepted, ""
		case 2, 3:
			return 0, "" // connection reset
		case 4:
			return http.StatusServiceUnavailable, "0"
		case 5:
			return http.StatusTooManyRequests, ""
		case 6:
			return http.StatusAccepted, ""
		}
		return http.StatusOK, ""
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := c.PollEnroll(ctx, "dev", 10*time.Millisecond)
	if err != nil || res.NodeID != "n1" {
		t.Fatalf("PollEnroll: %+v %v", res, err)
	}
	if n := polls.Load(); n != 7 {
		t.Fatalf("%d polls, want 7", n)
	}
}

// Definitive answers end it at once; with no answer at all it goes on
// until the enrollment's lifetime (ctx) is over, backing off meanwhile.
func TestPollEnrollStopsOnDefinitiveAnswers(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusGone, http.StatusBadRequest} {
		c, polls := pollServer(t, func(int) (int, string) { return status, "" })
		_, err := c.PollEnroll(context.Background(), "dev", 10*time.Millisecond)
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != status || polls.Load() != 1 {
			t.Fatalf("status %d: err %v after %d polls", status, err, polls.Load())
		}
	}
	c, polls := pollServer(t, func(int) (int, string) { return 0, "" })
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	_, err := c.PollEnroll(ctx, "dev", 10*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("no answers: %v", err)
	}
	// 10, 20, 40, 80, 160, 320 ms: about 7 polls in 700 ms, not 70.
	if n := polls.Load(); n < 3 || n > 10 {
		t.Fatalf("%d polls in 700 ms with backoff", n)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"": 0, "x": 0, "-5": 0, "0": 0, "1": time.Second, "2619": 2619 * time.Second, "999999999": maxRetryAfter,
		now.Add(90 * time.Second).Format(http.TimeFormat): 90 * time.Second,
		now.Add(-time.Hour).Format(http.TimeFormat):       0,
	} {
		if got := parseRetryAfter(v, now); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}
