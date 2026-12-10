// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// meshWorld is relayWorld plus tranches cloud (routable), edge and gate,
// user alice, and nodes web (cloud) and mw (gate), both alice's.
func meshWorld(t *testing.T) *coord.Coordinator {
	t.Helper()
	c, _ := relayWorld(t)
	tr := map[string]model.Tranche{}
	for _, spec := range []coord.TrancheSpec{{Name: "cloud", Level: 1, Routable: true}, {Name: "edge", Level: 2, Exposed: true, Routable: true}, {Name: "gate", Level: 3, Gate: true}} {
		x, err := c.AddTranche(hostActor, spec)
		if err != nil {
			t.Fatal(err)
		}
		tr[x.Name] = x
	}
	err := c.Store.Update(hostActor, "test.fill", func(tx *store.Tx) error {
		alice := model.User{ID: db.NewID(), Username: "alice", Status: model.UserActive, Roles: []string{model.RoleUser},
			EnrollTranches: []string{tr["cloud"].ID, tr["edge"].ID, tr["gate"].ID}, CreatedAt: tx.Now()}
		if err := store.Insert(tx, db.Users, alice); err != nil {
			return err
		}
		for name, t := range map[string]model.Tranche{"web1": tr["cloud"], "mw1": tr["gate"]} {
			ip, err := coord.AllocIP4(tx, t)
			if err != nil {
				return err
			}
			wg := make([]byte, 32)
			rand.Read(wg)
			n := model.Node{ID: db.NewID(), OwnerUserID: alice.ID, TrancheID: t.ID, Name: name, MeshIP4: ip, WGPublicKey: wg,
				MLKEMStatic: make([]byte, model.KEMPublicKeySize), KeyExpiresAt: tx.Now().Add(180 * 24 * time.Hour), Status: model.NodeActive, CreatedAt: tx.Now()}
			if err := store.Insert(tx, db.Nodes, n); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func routeRow(t *testing.T, c *coord.Coordinator, label string) model.Route {
	t.Helper()
	var r model.Route
	c.Store.View(func(v *store.View) error { r, _ = routeByLabel(v, label); return nil })
	return r
}

// restrict_scope could be read by policy but set by nothing (finding #85):
// `node restrict` sets it, by name, and it only ever narrows.
func TestNodeRestrict(t *testing.T) {
	c := meshWorld(t)
	if out := mustRun(t, c, "policy test", "web1", "mw1", "tcp/22"); !strings.Contains(out, "ALLOW") {
		t.Fatalf("before any restriction:\n%s", out)
	}
	out := mustRun(t, c, "node restrict", "web1", "tranche:edge, self,tranche:edge")
	if !strings.Contains(out, "only to: tranche:edge, self") {
		t.Fatalf("node restrict:\n%s", out)
	}
	var web model.Node
	c.Store.View(func(v *store.View) error { web, _ = nodeByName(v, "web1"); return nil })
	if strings.Contains(web.RestrictScope, "edge") || !strings.HasPrefix(web.RestrictScope, "tranche:") || !strings.HasSuffix(web.RestrictScope, ",self") {
		t.Fatalf("restrict_scope as stored (by id): %q", web.RestrictScope)
	}
	if out := mustRun(t, c, "policy test", "web1", "mw1", "tcp/22"); !strings.Contains(out, "ALLOW") {
		t.Fatalf("self is in the scope:\n%s", out)
	}
	mustRun(t, c, "node restrict", "web1", "tranche:edge")
	if out := mustRun(t, c, "policy test", "web1", "mw1", "tcp/22"); !strings.Contains(out, "DENY") || !strings.Contains(out, "restriction") {
		t.Fatalf("mw is outside the scope:\n%s", out)
	}
	if out := mustRun(t, c, "node restrict", "web1"); !strings.Contains(out, "only to: tranche:edge") {
		t.Fatalf("showing the restriction:\n%s", out)
	}
	mustRefuse(t, c, "no tranche", "node restrict", "web1", "tranche:nosuch")
	mustRefuse(t, c, "restricts nothing", "node restrict", "web1", "*")
	mustRefuse(t, c, "no node", "node restrict", "nosuch", "self")
	mustRun(t, c, "node restrict", "web1", "none")
	if out := mustRun(t, c, "policy test", "web1", "mw1", "tcp/22"); !strings.Contains(out, "ALLOW") {
		t.Fatalf("after removing the restriction:\n%s", out)
	}
	// The store takes only targets, by reference.
	err := c.Store.Update(hostActor, "test", func(tx *store.Tx) error {
		web.RestrictScope = "*"
		return store.Put(tx, db.Nodes, web)
	})
	if err == nil || !strings.Contains(err.Error(), "restrict_scope") {
		t.Fatalf("restrict_scope \"*\" stored: %v", err)
	}
}

// A route carries HTTP for midway and is never a way to a target's SSH
// (round-6 #184): port 22 is refused, other ports still work.
func TestRouteRefusesSSHPort(t *testing.T) {
	c := meshWorld(t)
	mustRefuse(t, c, "port 22", "route add", "shell", "-to", "web1:22", "-access", "public", "-paths", "/")
	if r := routeRow(t, c, "shell"); r.ID != "" {
		t.Fatalf("route to port 22 stored: %+v", r)
	}
	mustRun(t, c, "route add", "app", "-to", "web1:2222", "-access", "public", "-paths", "/")
}

// Finding #74: route rules midway can't read are refused when the route
// is written, not weakened when it is served; the cross-origin and compress
// switches; route edit.
func TestRouteRules(t *testing.T) {
	c := meshWorld(t)
	base := []string{"-to", "web1:8080", "-access", "public", "-paths", "/"}
	for flag, bad := range map[string]string{"-rate": "5/min", "-jail": "5/1d", "-methods": "GET,FETCH"} {
		mustRefuse(t, c, bad[strings.LastIndex(bad, ",")+1:], "route add", append([]string{"calendar", flag, bad}, base...)...)
	}
	mustRun(t, c, "route add", append([]string{"calendar", "-rate", "10/s", "-jail", "20/10m", "-methods", "get,post", "-cross-origin", "-compress"}, base...)...)
	r := routeRow(t, c, "calendar")
	if r.Rate != "10/s" || r.Jail != "20/10m" || strings.Join(r.Methods, ",") != "GET,POST" || !r.CrossOrigin || !r.Compress {
		t.Fatalf("route as stored: %+v", r)
	}
	if out := mustRun(t, c, "route list"); !strings.Contains(out, "GET+POST rate 10/s jail 20/10m cross-origin compress") {
		t.Fatalf("route list:\n%s", out)
	}
	// Compression only where nothing secret is mixed with reflected input.
	mustRefuse(t, c, "public routes only", "route add", "private", "-to", "web1:8081", "-access", "user", "-users", "alice", "-paths", "/", "-compress")

	// edit changes what is given and nothing else.
	mustRun(t, c, "route edit", "calendar", "-rate", "600/h", "-compress=false")
	r = routeRow(t, c, "calendar")
	if r.Rate != "600/h" || r.Jail != "20/10m" || r.Compress || !r.CrossOrigin || len(r.Methods) != 2 || len(r.Paths) != 1 {
		t.Fatalf("route after edit: %+v", r)
	}
	mustRun(t, c, "route edit", "calendar", "-methods", "", "-jail", "", "-paths", "/a,/b", "-cross-origin=false")
	r = routeRow(t, c, "calendar")
	if r.Jail != "" || r.Methods != nil || len(r.Paths) != 2 || r.CrossOrigin {
		t.Fatalf("route after clearing rules: %+v", r)
	}
	mustRefuse(t, c, "rate", "route edit", "calendar", "-rate", "NaN/s")
	mustRefuse(t, c, "nothing to change", "route edit", "calendar")
	mustRefuse(t, c, "no route", "route edit", "nosuch", "-rate", "1/s")
	// A disabled route's rules are checked on edit too, not only when it is
	// enabled.
	mustRun(t, c, "route disable", "calendar")
	mustRefuse(t, c, "jail", "route edit", "calendar", "-jail", "5/0s")
	if out := mustRun(t, c, "status"); strings.Contains(out, "NOT SERVED") {
		t.Fatalf("status flags a route with readable rules:\n%s", out)
	}
}
