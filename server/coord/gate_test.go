// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// gatePost posts a raw body to the gate configuration endpoint.
func (w *world) gatePost(n *node, body string) (*api.GateConfig, int) {
	w.t.Helper()
	resp, err := n.client.Post(w.srv.URL+api.PathGateConfig, "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode
	}
	var cfg api.GateConfig
	if err := json.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		w.t.Fatal(err)
	}
	return &cfg, resp.StatusCode
}

func (w *world) gatePoll(n *node, known uint64) (*api.GateConfig, int) {
	w.t.Helper()
	b, _ := json.Marshal(api.GateConfigRequest{KnownVersion: known})
	return w.gatePost(n, string(b))
}

func (w *world) addRoute(label string, gate model.Tranche, target *node, f func(*model.Route)) model.Route {
	w.t.Helper()
	var admin model.User
	w.c.Store.View(func(v *store.View) error {
		admin = store.Filter(v, db.Users, func(u *model.User) bool { return u.Username == "admin" })[0]
		return nil
	})
	rt := model.Route{ID: db.NewID(), Host: label, GateTrancheID: gate.ID, TargetNodeID: target.result.NodeID, TargetPort: 8080, UpstreamScheme: "http",
		Access: model.AccessPublic, Paths: []string{"/"}, ReviewAt: w.c.Now().Add(24 * time.Hour), CreatedBy: admin.ID, CreatedAt: w.c.Now(), Status: model.RouteActive}
	if f != nil {
		f(&rt)
	}
	if err := w.c.Store.Update(host, "route.add", func(tx *store.Tx) error { return store.Insert(tx, db.Routes, rt) }); err != nil {
		w.t.Fatal(err)
	}
	return rt
}

// The gate configuration long-poll (finding G4). zeropoint fetched its
// whole configuration every 30 seconds, changed or not. With the version
// it holds, a gate node is now answered at once only when the
// configuration is another or its lease is half over; a request without a
// version, as zeropoint and the daemon before v0.5.8 send, is answered at
// once as it always was.
func TestGateConfigLongPoll(t *testing.T) {
	w := setup(t)
	clk := w.fakeClock()
	zp, gate := w.enrollGate("zp")
	vps, mac := w.enroll("vps", "cloud"), w.enroll("mac", "core")
	w.addRoute("calendar", gate, vps, func(r *model.Route) { r.CrossOrigin, r.Compress, r.Rate = true, true, "10/s" })
	w.c.LongPoll = 10 * time.Second

	// Clients from before v0.5.8: "{}" (or nothing), at once, every time.
	old, code := w.gatePost(zp, "{}")
	if code != http.StatusOK || len(old.Routes) != 1 || old.Version == 0 {
		t.Fatalf("gate config: %d %+v", code, old)
	}
	if r := old.Routes[0]; !r.CrossOrigin || !r.Compress || r.Rate != "10/s" || r.Host != "calendar.zeropoint.teammirae.dev" {
		t.Fatalf("route in the gate config: %+v", r)
	}
	for _, body := range []string{"{}", "", "{\"known_version\":0}"} {
		start := time.Now()
		if again, code := w.gatePost(zp, body); code != http.StatusOK || again.Version != old.Version || time.Since(start) > 3*time.Second {
			t.Fatalf("a request without a version (%q): %d after %v", body, code, time.Since(start))
		}
	}
	if _, code := w.gatePost(zp, "{not json"); code != http.StatusBadRequest {
		t.Fatalf("malformed request: %d", code)
	}
	// Not for other nodes.
	if _, code := w.gatePoll(mac, 0); code != http.StatusForbidden {
		t.Fatalf("a node outside gate: %d", code)
	}

	// Holding the current version: held until the deadline, then 204.
	w.c.LongPoll = 300 * time.Millisecond
	start := time.Now()
	if _, code := w.gatePoll(zp, old.Version); code != http.StatusNoContent || time.Since(start) < 250*time.Millisecond {
		t.Fatalf("an unchanged long-poll: %d after %v", code, time.Since(start))
	}
	// Commits that change nothing for the gate, and nodes reporting in,
	// don't answer it either.
	w.c.LongPoll = 5 * time.Second
	type res struct {
		cfg  *api.GateConfig
		code int
		took time.Duration
	}
	poll := func(known uint64) chan res {
		ch := make(chan res, 1)
		go func() {
			start := time.Now()
			cfg, code := w.gatePoll(zp, known)
			ch <- res{cfg, code, time.Since(start)}
		}()
		time.Sleep(150 * time.Millisecond) // let it start waiting
		return ch
	}
	waiting := poll(old.Version)
	w.touch(1)
	w.sync(vps, 0)
	select {
	case r := <-waiting:
		t.Fatalf("the poll was answered (%d) by changes that aren't the gate's", r.code)
	case <-time.After(300 * time.Millisecond):
	}
	// A route change does, at once, under another version.
	w.addRoute("wiki", gate, vps, nil)
	r := <-waiting
	if r.code != http.StatusOK || r.took > 3*time.Second || len(r.cfg.Routes) != 2 || r.cfg.Version == old.Version {
		t.Fatalf("after a route was added: %d after %v", r.code, r.took)
	}
	cur := r.cfg
	// So does a target that stops being active.
	waiting = poll(cur.Version)
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	if r := <-waiting; r.code != http.StatusOK || len(r.cfg.Routes) != 0 {
		t.Fatalf("after the routes' target was quarantined: %d, %d routes", r.code, len(r.cfg.Routes))
	}
	w.setNodeStatus(vps.result.NodeID, model.NodeActive)
	cur, _ = w.gatePoll(zp, 0)
	if cur.Version != r.cfg.Version {
		t.Fatalf("the same configuration has version %d now and %d before", cur.Version, r.cfg.Version)
	}

	// The lease is 10 minutes: half way through, the node gets the same
	// configuration again with a new lease, without asking differently.
	w.c.LongPoll = 300 * time.Millisecond
	clk.step(4 * time.Minute)
	if _, code := w.gatePoll(zp, cur.Version); code != http.StatusNoContent {
		t.Fatalf("4 minutes into a 10-minute lease: %d, want 204", code)
	}
	clk.step(90 * time.Second)
	fresh, code := w.gatePoll(zp, cur.Version)
	if code != http.StatusOK || fresh.Version != cur.Version || !fresh.LeaseExpires.After(cur.LeaseExpires.Add(5*time.Minute)) {
		t.Fatalf("past half the lease: %d", code)
	}
	if _, code := w.gatePoll(zp, cur.Version); code != http.StatusNoContent {
		t.Fatalf("right after the fresh lease: %d, want 204", code)
	}

	// A restarted coordinator doesn't know which lease the node holds: it
	// sends one. The version of an unchanged configuration is the same.
	w2 := w.restart()
	again, code := w2.gatePoll(zp, cur.Version)
	if code != http.StatusOK || again.Version != cur.Version {
		t.Fatalf("first poll after a coordinator restart: %d", code)
	}
	if _, code := w2.gatePoll(zp, cur.Version); code != http.StatusNoContent {
		t.Fatalf("second poll after a coordinator restart: %d, want 204", code)
	}
}

// A new poll from a gate node ends the one before it.
func TestGateConfigOnePollPerNode(t *testing.T) {
	w := setup(t)
	zp, _ := w.enrollGate("zp")
	cfg, _ := w.gatePoll(zp, 0)
	w.c.LongPoll = 5 * time.Second
	first := make(chan int, 1)
	go func() { _, code := w.gatePoll(zp, cfg.Version); first <- code }()
	time.Sleep(150 * time.Millisecond)
	second := make(chan int, 1)
	go func() { _, code := w.gatePoll(zp, cfg.Version); second <- code }()
	select {
	case code := <-first:
		if code != http.StatusTooManyRequests {
			t.Fatalf("replaced poll: %d, want 429", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the first poll kept waiting after a second one from the same node")
	}
	w.setNodeStatus(zp.result.NodeID, model.NodeQuarantined)
	select {
	case code := <-second:
		if code != http.StatusForbidden {
			t.Fatalf("poll of a gate node that was quarantined: %d, want 403", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the current poll didn't see the change")
	}
}
