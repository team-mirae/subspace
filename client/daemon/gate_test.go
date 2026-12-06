// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// gateSource is the coordinator's gate configuration for one gate node: a
// request that names the version and lease it holds is held until the
// configuration is another, as hyperspace holds it from v0.5.8 on.
type gateSource struct {
	mu      sync.Mutex
	cfg     api.GateConfig
	changed chan struct{}
	hold    time.Duration // how long a poll is held before its 204
	old     bool          // as before v0.5.8: the configuration at once, every time
	polls   []api.GateConfigRequest
	fetches int
}

func newGateSource(tc *testCoord, version uint64) *gateSource {
	g := &gateSource{changed: make(chan struct{}), hold: 30 * time.Second,
		cfg: api.GateConfig{Version: version, GateDomain: "gate.example", Routes: []api.GateRoute{{ID: "r1", Host: "app.gate.example"}}}}
	tc.mu.Lock()
	tc.gate = g.handle
	tc.mu.Unlock()
	return g
}

// set makes the configuration another one.
func (g *gateSource) set(version uint64) {
	g.mu.Lock()
	g.cfg.Version = version
	close(g.changed)
	g.changed = make(chan struct{})
	g.mu.Unlock()
}

func (g *gateSource) counts() (polls, fetches int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.polls), g.fetches
}

func (g *gateSource) handle(_ int, req api.GateConfigRequest, r *http.Request) *answer {
	g.mu.Lock()
	polling := req.KnownVersion != 0 && !req.LeaseExpires.IsZero() && !g.old
	if polling {
		g.polls = append(g.polls, req)
	} else {
		g.fetches++
	}
	hold := g.hold
	g.mu.Unlock()
	deadline := time.NewTimer(hold)
	defer deadline.Stop()
	for {
		g.mu.Lock()
		cfg, changed := g.cfg, g.changed
		g.mu.Unlock()
		if !polling || cfg.Version != req.KnownVersion {
			now := time.Now().UTC()
			cfg.Issued, cfg.LeaseExpires = now, now.Add(10*time.Minute)
			return &answer{status: http.StatusOK, body: cfg}
		}
		select {
		case <-changed:
		case <-deadline.C:
			return &answer{status: http.StatusNoContent}
		case <-r.Context().Done():
			return nil
		}
	}
}

type gateResult struct {
	cfg       *api.GateConfig
	unchanged bool
	err       error
}

// gateCall asks the daemon for the gate configuration as zeropoint does,
// holding version known.
func gateCall(d *Daemon, known uint64) <-chan gateResult {
	ch := make(chan gateResult, 1)
	go func() {
		cfg, unchanged, err := d.GateConfig(known)
		ch <- gateResult{cfg, unchanged, err}
	}()
	return ch
}

func gateWithin(t *testing.T, ch <-chan gateResult, within time.Duration, what string) gateResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(within):
		t.Fatalf("not within %v: %s", within, what)
		return gateResult{}
	}
}

// Without a version the configuration is fetched and returned at once, as
// it was before v0.5.8; so it is for a version the daemon didn't hand out.
func TestGateConfigAtOnce(t *testing.T) {
	tc := newTestCoord(t)
	d, _, _ := coordSession(t, tc, time.Now().Add(week))
	gs := newGateSource(tc, 7)
	for i := range 3 {
		r := gateWithin(t, gateCall(d, 0), 5*time.Second, "a gate call without a version was answered")
		if r.err != nil || r.unchanged || r.cfg == nil || r.cfg.Version != 7 || len(r.cfg.Routes) != 1 {
			t.Fatalf("gate call %d without a version: %+v", i+1, r)
		}
	}
	r := gateWithin(t, gateCall(d, 99), 5*time.Second, "a gate call naming a version the daemon never handed out was answered")
	if r.err != nil || r.unchanged || r.cfg == nil || r.cfg.Version != 7 {
		t.Fatalf("gate call naming another version: %+v", r)
	}
	if polls, fetches := gs.counts(); polls != 0 || fetches != 4 {
		t.Fatalf("the coordinator saw %d polls and %d fetches, want 0 and 4", polls, fetches)
	}
}

// With the version the daemon handed out last, the call waits for the
// coordinator to have another (findings G4): it returns the new
// configuration when it comes, and "unchanged" when the poll ends without.
func TestGateConfigWaitsForChange(t *testing.T) {
	tc := newTestCoord(t)
	d, _, _ := coordSession(t, tc, time.Now().Add(week))
	gs := newGateSource(tc, 7)
	first := gateWithin(t, gateCall(d, 0), 5*time.Second, "the first gate call was answered")
	if first.err != nil || first.cfg == nil {
		t.Fatalf("first gate call: %+v", first)
	}

	waiting := gateCall(d, 7)
	select {
	case r := <-waiting:
		t.Fatalf("a gate call naming the current version was answered at once: %+v", r)
	case <-time.After(150 * time.Millisecond):
	}
	gs.mu.Lock()
	polls := append([]api.GateConfigRequest(nil), gs.polls...)
	gs.mu.Unlock()
	if len(polls) != 1 || polls[0].KnownVersion != 7 || !polls[0].LeaseExpires.Equal(first.cfg.LeaseExpires) {
		t.Fatalf("the coordinator was polled with %+v, want version 7 and the lease %v that came with it", polls, first.cfg.LeaseExpires)
	}
	gs.set(8)
	r := gateWithin(t, waiting, 5*time.Second, "the waiting gate call got the new configuration")
	if r.err != nil || r.unchanged || r.cfg == nil || r.cfg.Version != 8 {
		t.Fatalf("after the configuration changed: %+v", r)
	}

	// Nothing changes within the coordinator's poll: unchanged.
	gs.mu.Lock()
	gs.hold = 100 * time.Millisecond
	gs.mu.Unlock()
	start := time.Now()
	r = gateWithin(t, gateCall(d, 8), 5*time.Second, "a poll that ended without a change was answered")
	if r.err != nil || !r.unchanged || r.cfg != nil {
		t.Fatalf("after a poll without a change: %+v, want unchanged", r)
	}
	if took := time.Since(start); took < 80*time.Millisecond {
		t.Fatalf("\"unchanged\" came after %v, before the coordinator's poll was over", took)
	}
	// The daemon still holds version 8: the next call waits again.
	r = gateWithin(t, gateCall(d, 8), 5*time.Second, "the next poll was answered")
	if !r.unchanged {
		t.Fatalf("the call after an \"unchanged\": %+v", r)
	}
	if polls, fetches := gs.counts(); polls != 3 || fetches != 1 {
		t.Fatalf("the coordinator saw %d polls and %d fetches, want 3 and 1", polls, fetches)
	}
}

// Callers that wait for the same change share one poll of the coordinator,
// which keeps one per gate node; more callers than may wait are answered at
// once.
func TestGateConfigSharesOnePoll(t *testing.T) {
	tc := newTestCoord(t)
	d, _, _ := coordSession(t, tc, time.Now().Add(week))
	gs := newGateSource(tc, 7)
	gateWithin(t, gateCall(d, 0), 5*time.Second, "the first gate call was answered")
	var waiting []<-chan gateResult
	for range maxGateWaiters {
		waiting = append(waiting, gateCall(d, 7))
	}
	eventually(t, 5*time.Second, "every caller that may wait is waiting", func() bool {
		d.gate.mu.Lock()
		defer d.gate.mu.Unlock()
		return d.gate.waiters == maxGateWaiters
	})
	// One more: not held, the whole configuration at once.
	r := gateWithin(t, gateCall(d, 7), 5*time.Second, "a caller beyond those that may wait was answered at once")
	if r.err != nil || r.unchanged || r.cfg == nil || r.cfg.Version != 7 {
		t.Fatalf("the caller beyond those that may wait: %+v", r)
	}
	if polls, _ := gs.counts(); polls != 1 {
		t.Fatalf("%d polls of the coordinator for %d callers waiting for the same change, want 1", polls, maxGateWaiters)
	}
	gs.set(8)
	for i, ch := range waiting {
		if r := gateWithin(t, ch, 5*time.Second, "a waiting caller got the new configuration"); r.err != nil || r.cfg == nil || r.cfg.Version != 8 {
			t.Fatalf("waiting caller %d: %+v", i+1, r)
		}
	}
}

// A coordinator from before v0.5.8 answers every request at once with the
// configuration: that is what the caller gets, as before.
func TestGateConfigOldCoordinator(t *testing.T) {
	tc := newTestCoord(t)
	d, _, _ := coordSession(t, tc, time.Now().Add(week))
	gs := newGateSource(tc, 7)
	gs.old = true
	gateWithin(t, gateCall(d, 0), 5*time.Second, "the first gate call was answered")
	for i := range 2 {
		r := gateWithin(t, gateCall(d, 7), 5*time.Second, "a gate call to a coordinator that doesn't hold was answered")
		if r.err != nil || r.unchanged || r.cfg == nil || r.cfg.Version != 7 {
			t.Fatalf("gate call %d naming the version, to a coordinator from before v0.5.8: %+v", i+1, r)
		}
	}
}

// On the socket: known_version in the request, "unchanged" in the answer,
// and a call that is held keeps no other caller waiting.
func TestGateSocketLongPoll(t *testing.T) {
	tc := newTestCoord(t)
	d, _, _ := coordSession(t, tc, time.Now().Add(week))
	gs := newGateSource(tc, 7)
	d.peerUID = func(net.Conn) (int, error) { return os.Geteuid() + 12345, nil } // every caller a group member
	// on sends a request on the gate socket, or the CLI socket, and returns
	// the answer as it is on the wire.
	on := func(gateSocket bool, req string) map[string]json.RawMessage {
		t.Helper()
		a, b := net.Pipe()
		done := make(chan struct{})
		go func() { d.serveConn(a, gateSocket); close(done) }()
		go b.Write([]byte(req))
		var out map[string]json.RawMessage
		b.SetReadDeadline(time.Now().Add(10 * time.Second))
		if err := json.NewDecoder(b).Decode(&out); err != nil {
			// (Not t.Fatal: one of the callers is not the test's goroutine.)
			out = map[string]json.RawMessage{"error": json.RawMessage(`"no answer"`), "test": json.RawMessage(`"` + err.Error() + `"`)}
		}
		b.Close()
		<-done
		return out
	}
	raw := func(req string) map[string]json.RawMessage {
		t.Helper()
		return on(true, req)
	}
	// As zeropoint before v0.5.8 asks: the configuration.
	out := raw(`{"cmd":"gate"}`)
	var cfg api.GateConfig
	if err := json.Unmarshal(out["gate"], &cfg); err != nil || cfg.Version != 7 || out["unchanged"] != nil {
		t.Fatalf("answer to a gate request without a version: %s", mapKeys(out))
	}
	// Holding that version, with a coordinator that has nothing new.
	gs.mu.Lock()
	gs.hold = 300 * time.Millisecond
	gs.mu.Unlock()
	held := make(chan map[string]json.RawMessage, 1)
	go func() { held <- raw(`{"cmd":"gate","known_version":7}`) }()
	// Meanwhile the CLI socket answers as ever.
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	if r := on(false, `{"cmd":"status"}`); r["error"] != nil || r["status"] == nil || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("status while a gate call is held: %s after %v", mapKeys(r), time.Since(start))
	}
	select {
	case out = <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("the held gate call was never answered")
	}
	if string(out["unchanged"]) != "true" || out["gate"] != nil || out["error"] != nil {
		t.Fatalf("answer to a gate request whose version is still current: %s", mapKeys(out))
	}
	// Other commands stay refused on the gate socket, version or not.
	if out := raw(`{"cmd":"status","known_version":7}`); !strings.Contains(string(out["error"]), "only answers gate") {
		t.Fatalf("status on the gate socket: %s", mapKeys(out))
	}
}

// mapKeys describes a JSON object by its keys and short values.
func mapKeys(m map[string]json.RawMessage) string {
	var b strings.Builder
	for k, v := range m {
		s := string(v)
		if len(s) > 40 {
			s = s[:40] + "..."
		}
		b.WriteString(k + "=" + s + " ")
	}
	return b.String()
}
