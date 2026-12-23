// SPDX-License-Identifier: BSD-2-Clause

package control

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// Every answer's date is passed on with when its request was sent and when
// it came; an answer without one, or with one that is no date, is not.
func TestAnswersAreDated(t *testing.T) {
	asked := make(chan string, 10)
	date := ""
	_, c, _ := meshServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		asked <- r.Method + " " + r.URL.Path
		if date != "" {
			w.Header()["Date"] = []string{date}
		}
		if r.URL.Path == api.PathSync {
			time.Sleep(50 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	type answer struct{ sent, got, date time.Time }
	var told []answer
	c.Dated = func(sent, got, date time.Time) { told = append(told, answer{sent, got, date}) }

	ctx := context.Background()
	before := time.Now()
	c.Sync(ctx, api.SyncRequest{})
	after := time.Now()
	if len(told) != 1 {
		t.Fatalf("told of %d answers to one sync", len(told))
	}
	if a := told[0]; a.sent.Before(before) || a.got.After(after) || a.got.Sub(a.sent) < 50*time.Millisecond || a.date.Sub(after).Abs() > 2*time.Second {
		t.Fatalf("sent %v, got %v, dated %v; the call took from %v to %v", a.sent, a.got, a.date, before, after)
	}
	<-asked

	// Unhealthy or not, the coordinator says the time.
	date = "Sun, 06 Nov 1994 08:49:37 GMT"
	if err := c.AskTime(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-asked; got != "HEAD /healthz" {
		t.Fatalf("asked with %s", got)
	}
	if len(told) != 2 || !told[1].date.Equal(time.Date(1994, 11, 6, 8, 49, 37, 0, time.UTC)) {
		t.Fatalf("told %v", told)
	}
	for _, date = range []string{"yesterday", "-1", "Sun, 06 Nov 99999999999 08:49:37 GMT"} {
		if err := c.AskTime(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(told) != 2 {
		t.Fatalf("told of an answer with no date: %v", told[2:])
	}
	c.Dated = nil
	if err := c.AskTime(ctx); err != nil {
		t.Fatal(err)
	}
}
