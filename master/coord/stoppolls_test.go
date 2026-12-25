// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// StopPolls answers what waits for a change, of a node, a gate and a relay,
// and what arrives later doesn't wait any more. Not with 204: a relay whose
// poll was answered so early would ask again only after half a minute.
func TestStopPolls(t *testing.T) {
	w := setup(t)
	mw, _ := w.enrollGate("mw1")
	relay := w.enrollRelay("aws")
	mac := w.enroll("mac", "core")
	cfg, code := w.gatePoll(mw, nil)
	if code != http.StatusOK {
		t.Fatalf("gate config: %d", code)
	}
	rc, code := w.relaySync(relay, api.RelaySyncRequest{})
	if code != http.StatusOK {
		t.Fatalf("relay config: %d", code)
	}
	m, code := w.sync(mac, 0)
	if code != http.StatusOK {
		t.Fatalf("map: %d", code)
	}
	w.c.LongPoll = 30 * time.Second
	polls := map[string]func() int{
		"node":  func() int { _, code := w.sync(mac, m.Version); return code },
		"gate":  func() int { _, code := w.gatePoll(mw, cfg); return code },
		"relay": func() int { _, code := w.relaySync(relay, api.RelaySyncRequest{KnownVersion: rc.Version}); return code },
	}
	type answer struct {
		who  string
		code int
	}
	answers := make(chan answer, len(polls))
	ask := func() {
		for who, poll := range polls {
			go func() { answers <- answer{who, poll()} }()
		}
	}
	all := func(when string) {
		t.Helper()
		late := time.After(10 * time.Second)
		for range polls {
			select {
			case a := <-answers:
				if a.code != http.StatusServiceUnavailable {
					t.Errorf("%s: the %s's poll was answered %d, want 503", when, a.who, a.code)
				}
			case <-late:
				t.Fatalf("%s: a poll still waits", when)
			}
		}
	}
	ask()
	select {
	case a := <-answers:
		t.Fatalf("the %s's poll was answered (%d) and didn't wait", a.who, a.code)
	case <-time.After(700 * time.Millisecond):
	}
	w.c.StopPolls()
	all("waiting at the stop")
	ask()
	all("after the stop")
}
