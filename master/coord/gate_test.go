// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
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

// gatePoll asks as a gate node that holds held does (nil: nothing).
func (w *world) gatePoll(n *node, held *api.GateConfig) (*api.GateConfig, int) {
	w.t.Helper()
	var req api.GateConfigRequest
	if held != nil {
		req.KnownVersion, req.LeaseExpires = held.Version, held.LeaseExpires
	}
	b, _ := json.Marshal(req)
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

// The gate configuration long-poll (finding G4). midway fetched its
// whole configuration every 30 seconds, changed or not. With the version
// and the lease it holds, a gate node is now answered at once only when the
// configuration is another or that lease is half over; a request without
// them, as midway and the daemon before v0.5.8 send, is answered at
// once as it always was.
func TestGateConfigLongPoll(t *testing.T) {
	w := setup(t)
	clk := w.fakeClock()
	mw, gate := w.enrollGate("mw1")
	vps, mac := w.enroll("vps", "cloud"), w.enroll("mac", "core")
	w.addRoute("calendar", gate, vps, func(r *model.Route) { r.CrossOrigin, r.Compress, r.Rate = true, true, "10/s" })
	w.c.LongPoll = 10 * time.Second

	// Clients from before v0.5.8: "{}" (or nothing), at once, every time.
	old, code := w.gatePost(mw, "{}")
	if code != http.StatusOK || len(old.Routes) != 1 || old.Version == 0 {
		t.Fatalf("gate config: %d %+v", code, old)
	}
	if r := old.Routes[0]; !r.CrossOrigin || !r.Compress || r.Rate != "10/s" || r.Host != "calendar.midway.example.com" {
		t.Fatalf("route in the gate config: %+v", r)
	}
	// (A version alone is no poll either: without the lease the node holds
	// there is no telling when it needs the next one.)
	for _, body := range []string{"{}", "", "{\"known_version\":0}", fmt.Sprintf("{\"known_version\":%d}", old.Version)} {
		start := time.Now()
		if again, code := w.gatePost(mw, body); code != http.StatusOK || again.Version != old.Version || time.Since(start) > 3*time.Second {
			t.Fatalf("a request without a version and a lease (%q): %d after %v", body, code, time.Since(start))
		}
	}
	if _, code := w.gatePost(mw, "{not json"); code != http.StatusBadRequest {
		t.Fatalf("malformed request: %d", code)
	}
	// Not for other nodes.
	if _, code := w.gatePoll(mac, nil); code != http.StatusForbidden {
		t.Fatalf("a node outside gate: %d", code)
	}

	// Holding the current version: held until the deadline, then 204.
	w.c.LongPoll = 300 * time.Millisecond
	start := time.Now()
	if _, code := w.gatePoll(mw, old); code != http.StatusNoContent || time.Since(start) < 250*time.Millisecond {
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
	poll := func(held *api.GateConfig) chan res {
		ch := make(chan res, 1)
		go func() {
			start := time.Now()
			cfg, code := w.gatePoll(mw, held)
			ch <- res{cfg, code, time.Since(start)}
		}()
		time.Sleep(150 * time.Millisecond) // let it start waiting
		return ch
	}
	waiting := poll(old)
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
	waiting = poll(cur)
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	if r := <-waiting; r.code != http.StatusOK || len(r.cfg.Routes) != 0 {
		t.Fatalf("after the routes' target was quarantined: %d, %d routes", r.code, len(r.cfg.Routes))
	}
	w.setNodeStatus(vps.result.NodeID, model.NodeActive)
	cur, _ = w.gatePoll(mw, nil)
	if cur.Version != r.cfg.Version {
		t.Fatalf("the same configuration has version %d now and %d before", cur.Version, r.cfg.Version)
	}

	// The lease is 10 minutes: half way through, the node gets the same
	// configuration again with a new lease, without asking differently.
	w.c.LongPoll = 300 * time.Millisecond
	clk.step(4 * time.Minute)
	if _, code := w.gatePoll(mw, cur); code != http.StatusNoContent {
		t.Fatalf("4 minutes into a 10-minute lease: %d, want 204", code)
	}
	clk.step(90 * time.Second)
	fresh, code := w.gatePoll(mw, cur)
	if code != http.StatusOK || fresh.Version != cur.Version || !fresh.LeaseExpires.After(cur.LeaseExpires.Add(5*time.Minute)) {
		t.Fatalf("past half the lease: %d", code)
	}
	if _, code := w.gatePoll(mw, fresh); code != http.StatusNoContent {
		t.Fatalf("right after the fresh lease: %d, want 204", code)
	}
	// That answer never arrived: the node asks again with the lease it
	// still has. The coordinator went by the lease it had last sent, and
	// kept the node waiting until the one it really held had run out, when
	// midway refuses everything. Now it is answered every time, with as
	// much of its lease left as when it first asked or with seconds left.
	for _, later := range []time.Duration{time.Second, 2 * time.Minute, 2*time.Minute + 20*time.Second} {
		clk.step(later)
		left := cur.LeaseExpires.Sub(clk.Now())
		again, code := w.gatePoll(mw, cur)
		if code != http.StatusOK || !again.LeaseExpires.After(clk.Now().Add(9*time.Minute)) {
			t.Fatalf("a node whose fresh lease was lost, with %v of its lease left: %d, want the configuration again", left, code)
		}
		fresh = again
	}
	// A lease no coordinator gave (the clock was set back since, or the
	// node made it up) holds nothing.
	far := *fresh
	far.LeaseExpires = clk.Now().Add(11 * time.Minute)
	if _, code := w.gatePoll(mw, &far); code != http.StatusOK {
		t.Fatalf("a poll naming a lease later than any given now: %d, want 200", code)
	}

	// A restarted coordinator needs no memory of what it sent: the node
	// says what it holds. The version of an unchanged configuration is the
	// same.
	w2 := w.restart()
	if _, code := w2.gatePoll(mw, fresh); code != http.StatusNoContent {
		t.Fatalf("a poll with a fresh lease after a coordinator restart: %d, want 204", code)
	}
	if again, code := w2.gatePoll(mw, cur); code != http.StatusOK || again.Version != cur.Version {
		t.Fatalf("a poll with a lease that is nearly over, after a coordinator restart: %d", code)
	}
}

// A new poll from a gate node ends the one before it.
func TestGateConfigOnePollPerNode(t *testing.T) {
	w := setup(t)
	mw, _ := w.enrollGate("mw1")
	cfg, _ := w.gatePoll(mw, nil)
	w.c.LongPoll = 5 * time.Second
	first := make(chan int, 1)
	go func() { _, code := w.gatePoll(mw, cfg); first <- code }()
	time.Sleep(150 * time.Millisecond)
	second := make(chan int, 1)
	go func() { _, code := w.gatePoll(mw, cfg); second <- code }()
	select {
	case code := <-first:
		if code != http.StatusTooManyRequests {
			t.Fatalf("replaced poll: %d, want 429", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the first poll kept waiting after a second one from the same node")
	}
	w.setNodeStatus(mw.result.NodeID, model.NodeQuarantined)
	select {
	case code := <-second:
		if code != http.StatusForbidden {
			t.Fatalf("poll of a gate node that was quarantined: %d, want 403", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the current poll didn't see the change")
	}
}

// Round 10: a gate host that may only answer a node is given none of the
// node's addresses, and a punch call told it those of the node's
// interfaces all the same. The map marks such a peer, and the node then
// lists only its mappings for it. A gate host that may open connections to
// the node (a route's target) has the node's addresses from the map and is
// not marked; nor is any other peer that may only answer, which may be
// behind a NAT on the node's own network.
func TestMapMarksGateHostsForMappedOnlyCalls(t *testing.T) {
	w := setup(t)
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	_, gate := w.enrollGate("gw1")
	w.addRoute("app", gate, vps, nil)
	m, code := w.sync(mac, 0)
	if code != 200 {
		t.Fatalf("sync: %d", code)
	}
	gw := peerByName(m, "gw1")
	if gw == nil || !gw.MayOpen {
		t.Fatalf("mac's entry for the gate host: %+v", gw)
	}
	if !gw.CallMappedOnly {
		t.Error("a gate host that may only answer the node is not marked")
	}
	if p := peerByName(m, "vps"); p == nil || p.CallMappedOnly {
		t.Errorf("a peer outside a gate tranche that may only answer: %+v", p)
	}
	m, code = w.sync(vps, 0)
	if code != 200 {
		t.Fatalf("sync: %d", code)
	}
	if p := peerByName(m, "gw1"); p == nil || p.CallMappedOnly {
		t.Errorf("the gate host that may open its route's port on the node: %+v", p)
	}
}

// Round 11: an assertion was signed for a mesh-access route too, which the
// gate takes from nobody; asking told a signed-in user that the route
// exists and whether it lists them. Only a user route gets one, and every
// other gets the answer of a route that doesn't exist.
func TestRouteAssertionOnlyForUserRoutes(t *testing.T) {
	w := setup(t)
	vps := w.enroll("vps", "cloud")
	_, gate := w.enrollGate("gw1")
	if err := w.c.EnsureRouteKey(host); err != nil {
		t.Fatal(err)
	}
	user := w.addRoute("wiki", gate, vps, func(r *model.Route) { r.Access, r.AllowedUsers = model.AccessUser, []string{w.alice.ID} })
	mesh := w.addRoute("files", gate, vps, func(r *model.Route) { r.Access, r.AllowedUsers = model.AccessMesh, []string{w.alice.ID} })
	sess, u := w.session()
	if _, tok, err := w.c.RouteAuthorization(sess, u, w.c.RouteHost(user), "state-1"); err != nil || tok == "" {
		t.Fatalf("a user route the user is on: %v", err)
	}
	_, _, gone := w.c.RouteAuthorization(sess, u, "nothing."+w.c.Deploy.GateDomain, "state-1")
	if gone == nil {
		t.Fatal("an assertion for a route that doesn't exist")
	}
	if _, tok, err := w.c.RouteAuthorization(sess, u, w.c.RouteHost(mesh), "state-1"); err == nil || tok != "" || err.Error() != gone.Error() {
		t.Fatalf("a mesh route the user is listed on: token %q, %v (want the answer of no route: %v)", tok, err, gone)
	}
}
