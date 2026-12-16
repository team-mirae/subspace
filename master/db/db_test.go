// SPDX-License-Identifier: BSD-2-Clause

package db

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/store"
)

var (
	hostActor = store.Actor{Host: "root@master"}
	t0        = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
)

func spec() validate.Deployment {
	return validate.Deployment{
		ControlHost: "master.example.com", RPID: "master.example.com",
		MeshDomain: "subspace.example.com", GateDomain: "midway.example.com",
		MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")},
	}
}

type fixture struct {
	s                       *store.Store
	admin                   model.User
	alice, svc              model.User
	core, cloud, edge, gate model.Tranche
	mac, vps, web, mw       model.Node
	now                     time.Time
}

func (f *fixture) as(u model.User) store.Actor {
	return store.Actor{UserID: u.ID, CredentialID: "cred-" + u.Username, AuthClass: model.AuthClassical}
}

func (f *fixture) update(t *testing.T, fn func(tx *store.Tx) error) error {
	t.Helper()
	return f.s.Update(f.as(f.admin), "test", fn)
}

func (f *fixture) mustUpdate(t *testing.T, fn func(tx *store.Tx) error) {
	t.Helper()
	if err := f.update(t, fn); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) mustFail(t *testing.T, what, want string, fn func(tx *store.Tx) error) {
	t.Helper()
	err := f.update(t, fn)
	if err == nil {
		t.Fatalf("%s: accepted", what)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: error %q doesn't mention %q", what, err, want)
	}
}

func node(name string, owner model.User, tr model.Tranche, ip string, key byte) model.Node {
	wg := make([]byte, 32)
	wg[0] = key
	return model.Node{
		ID: NewID(), OwnerUserID: owner.ID, TrancheID: tr.ID, Name: name,
		MeshIP4: netip.MustParseAddr(ip), WGPublicKey: wg, MLKEMStatic: make([]byte, model.KEMPublicKeySize),
		KeyExpiresAt: t0.Add(180 * 24 * time.Hour), Status: model.NodeActive, CreatedAt: t0,
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{now: t0}
	s, _, err := store.Open(t.TempDir(), Schema, store.Options{Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f.s = s
	if f.admin, err = Init(s, hostActor, spec(), "admin", HardwareKeysWarn); err != nil {
		t.Fatal(err)
	}
	mk := func(name string, level int, exposed, routable, gate bool) model.Tranche {
		var tr model.Tranche
		f.mustUpdate(t, func(tx *store.Tx) error {
			sub, err := FreeSubnet4(tx, 16)
			if err != nil {
				return err
			}
			tr = model.Tranche{ID: NewID(), Name: name, Level: level, Exposed: exposed, Routable: routable, Gate: gate, Subnet4: sub, CreatedAt: t0}
			return store.Insert(tx, Tranches, tr)
		})
		return tr
	}
	f.core = mk("core", 0, false, false, false)
	f.cloud = mk("cloud", 1, false, true, false)
	f.edge = mk("edge", 2, true, true, false)
	f.gate = mk("gate", 3, true, false, true)
	f.alice = model.User{ID: NewID(), Username: "alice", Status: model.UserActive, Roles: []string{model.RoleUser},
		EnrollTranches: []string{f.core.ID, f.cloud.ID, f.edge.ID}, CreatedAt: t0}
	f.svc = model.User{ID: NewID(), Username: "svc-gate", Status: model.UserActive, Roles: []string{model.RoleUser},
		EnrollTranches: []string{f.gate.ID}, CreatedAt: t0}
	f.mac = node("mac", f.alice, f.core, "10.96.0.2", 1)
	f.vps = node("vps", f.alice, f.cloud, "10.97.0.2", 2)
	f.web = node("web1", f.alice, f.edge, "10.98.0.2", 3)
	f.mw = node("mw1", f.svc, f.gate, "10.99.0.2", 4)
	f.mustUpdate(t, func(tx *store.Tx) error {
		for _, u := range []model.User{f.alice, f.svc} {
			if err := store.Insert(tx, Users, u); err != nil {
				return err
			}
		}
		for _, n := range []model.Node{f.mac, f.vps, f.web, f.mw} {
			if err := store.Insert(tx, Nodes, n); err != nil {
				return err
			}
		}
		return nil
	})
	return f
}

func TestFixtureSubnets(t *testing.T) {
	f := newFixture(t)
	for tr, want := range map[*model.Tranche]string{&f.core: "10.96.0.0/16", &f.cloud: "10.97.0.0/16", &f.edge: "10.98.0.0/16", &f.gate: "10.99.0.0/16"} {
		if tr.Subnet4.String() != want {
			t.Errorf("%s: %v, want %s", tr.Name, tr.Subnet4, want)
		}
	}
}

func TestInitOnce(t *testing.T) {
	f := newFixture(t)
	if _, err := Init(f.s, hostActor, spec(), "admin2", HardwareKeysWarn); !errors.Is(err, ErrInitialized) {
		t.Fatalf("second init: %v", err)
	}
	if _, err := Init(f.s, f.as(f.admin), spec(), "x", HardwareKeysWarn); err == nil {
		t.Fatal("init accepted from a non-host actor")
	}
	f.mustFail(t, "config change", "can't be changed", func(tx *store.Tx) error {
		d := spec()
		d.MeshDomain = "mesh.example.com"
		return store.Put(tx, Config, ConfigRow{ID: ConfigID, Deployment: d})
	})
}

func TestUsers(t *testing.T) {
	f := newFixture(t)
	f.mustFail(t, "duplicate username", "already used", func(tx *store.Tx) error {
		return store.Insert(tx, Users, model.User{ID: NewID(), Username: "alice", Status: model.UserActive, Roles: []string{"user"}})
	})
	f.mustFail(t, "rename", "immutable", func(tx *store.Tx) error {
		u := f.alice
		u.Username = "alicia"
		return store.Put(tx, Users, u)
	})
	// spec §3 Lifecycle: delete is blocked while the user owns nodes.
	f.mustFail(t, "delete owner", "still referenced", func(tx *store.Tx) error { return store.Delete(tx, Users, f.alice.ID) })
}

func TestTranches(t *testing.T) {
	f := newFixture(t)
	base := func(name string, sub string) model.Tranche {
		return model.Tranche{ID: NewID(), Name: name, Level: 4, Subnet4: netip.MustParsePrefix(sub), CreatedAt: t0}
	}
	f.mustFail(t, "duplicate name", "already used", func(tx *store.Tx) error { return store.Insert(tx, Tranches, base("edge", "10.100.0.0/16")) })
	f.mustFail(t, "overlapping subnet", "overlaps", func(tx *store.Tx) error { return store.Insert(tx, Tranches, base("lab", "10.98.128.0/17")) })
	f.mustFail(t, "outside mesh", "outside mesh_cidr", func(tx *store.Tx) error { return store.Insert(tx, Tranches, base("lab", "192.168.0.0/16")) })
	f.mustFail(t, "routable level 0", "never routable", func(tx *store.Tx) error {
		tr := base("lab", "10.100.0.0/16")
		tr.Level, tr.Routable = 0, true
		return store.Insert(tx, Tranches, tr)
	})
	f.mustFail(t, "routable gate", "not routable", func(tx *store.Tx) error {
		tr := base("gate2", "10.100.0.0/16")
		tr.Gate, tr.Exposed, tr.Routable = true, true, true
		return store.Insert(tx, Tranches, tr)
	})
	f.mustFail(t, "level change", "immutable", func(tx *store.Tx) error {
		tr := f.edge
		tr.Level = 1
		return store.Put(tx, Tranches, tr)
	})
	f.mustFail(t, "delete non-empty", "still referenced", func(tx *store.Tx) error { return store.Delete(tx, Tranches, f.cloud.ID) })
	// Description edits are fine.
	f.mustUpdate(t, func(tx *store.Tx) error {
		tr := f.edge
		tr.Description = "public-facing"
		return store.Put(tx, Tranches, tr)
	})
}

func TestNodes(t *testing.T) {
	f := newFixture(t)
	f.mustFail(t, "duplicate name", "already used", func(tx *store.Tx) error {
		return store.Insert(tx, Nodes, node("mac", f.alice, f.core, "10.96.0.3", 9))
	})
	f.mustFail(t, "duplicate wg key", "wg_pubkey", func(tx *store.Tx) error {
		return store.Insert(tx, Nodes, node("mac2", f.alice, f.core, "10.96.0.3", 1))
	})
	f.mustFail(t, "duplicate ip", "mesh_ip4", func(tx *store.Tx) error {
		return store.Insert(tx, Nodes, node("mac2", f.alice, f.core, "10.96.0.2", 9))
	})
	f.mustFail(t, "ip outside tranche", "not a host address", func(tx *store.Tx) error {
		return store.Insert(tx, Nodes, node("mac2", f.alice, f.core, "10.97.0.9", 9))
	})
	f.mustFail(t, "network address", "not a host address", func(tx *store.Tx) error {
		return store.Insert(tx, Nodes, node("mac2", f.alice, f.core, "10.96.0.0", 9))
	})
	f.mustFail(t, "tranche not in enroll_tranches", "may not own nodes", func(tx *store.Tx) error {
		return store.Insert(tx, Nodes, node("mw2", f.alice, f.gate, "10.99.0.3", 9))
	})
	f.mustFail(t, "ownerless", "owner", func(tx *store.Tx) error {
		n := node("x", f.alice, f.core, "10.96.0.9", 9)
		n.OwnerUserID = ""
		return store.Insert(tx, Nodes, n)
	})
	f.mustFail(t, "reserved name", "reserved", func(tx *store.Tx) error {
		return store.Insert(tx, Nodes, node("relay", f.alice, f.core, "10.96.0.9", 9))
	})
	f.mustFail(t, "a top-level domain's name", "top-level domain", func(tx *store.Tx) error {
		return store.Insert(tx, Nodes, node("dev", f.alice, f.core, "10.96.0.9", 9))
	})
	f.mustFail(t, "renamed to a top-level domain's name", "top-level domain", func(tx *store.Tx) error {
		n := f.web
		n.Name = "com"
		return store.Put(tx, Nodes, n)
	})
	// A node that held such a name before the rule keeps it through other
	// changes: only a new name is checked.
	f.mustUpdate(t, func(tx *store.Tx) error {
		held := f.web
		held.Name = "web"
		changed := held
		changed.OS = "freebsd"
		if err := checkNode(tx, &held, &changed); err != nil {
			t.Errorf("a node already named like a top-level domain can't change: %v", err)
		}
		if err := checkNode(tx, nil, &held); err == nil {
			t.Error("the same name accepted for a new node")
		}
		return nil
	})
	// Likewise a reserved name: midway's own node was named "midway" before
	// the label was reserved, and its certificate renewals (a write to its
	// row) must not be refused for it (2026-12-16 outage).
	f.mustUpdate(t, func(tx *store.Tx) error {
		held := f.mw
		held.Name = "midway"
		if err := held.Validate(); err != nil {
			t.Errorf("a node holding a reserved name fails Validate: %v", err)
		}
		changed := held
		changed.OS = "linux"
		if err := checkNode(tx, &held, &changed); err != nil {
			t.Errorf("a node already holding a reserved name can't change: %v", err)
		}
		if err := checkNode(tx, nil, &held); err == nil {
			t.Error("a reserved name accepted for a new node")
		}
		renamed := f.web
		renamed.Name = "midway"
		if err := checkNode(tx, &f.web, &renamed); err == nil {
			t.Error("a rename to a reserved name accepted")
		}
		return nil
	})

	// §3c: promotion is never in place; demotion is; never into gate.
	f.mustFail(t, "promotion", "not a demotion", func(tx *store.Tx) error {
		n := f.web
		n.TrancheID, n.MeshIP4 = f.cloud.ID, netip.MustParseAddr("10.97.0.3")
		return store.Put(tx, Nodes, n)
	})
	f.mustFail(t, "into gate", "gate tranche", func(tx *store.Tx) error {
		n := f.web
		n.TrancheID, n.MeshIP4 = f.gate.ID, netip.MustParseAddr("10.99.0.3")
		return store.Put(tx, Nodes, n)
	})
	f.mustFail(t, "new keys in place", "re-enroll", func(tx *store.Tx) error {
		n := f.vps
		n.WGPublicKey = make([]byte, 32)
		return store.Put(tx, Nodes, n)
	})
	// Nor out of gate, even toward a less trusted tranche: the node's routes
	// would go with it (finding #55).
	var iot model.Tranche
	f.mustUpdate(t, func(tx *store.Tx) error {
		sub, err := FreeSubnet4(tx, 16)
		if err != nil {
			return err
		}
		iot = model.Tranche{ID: NewID(), Name: "iot", Level: 4, Subnet4: sub, CreatedAt: t0}
		return store.Insert(tx, Tranches, iot)
	})
	f.mustFail(t, "out of gate", "out of a gate tranche", func(tx *store.Tx) error {
		n := f.mw
		n.TrancheID, n.MeshIP4 = iot.ID, iot.Subnet4.Addr().Next().Next()
		return store.Put(tx, Nodes, n)
	})
	// A node that a route publishes can't move where routes may not point
	// (finding #85); it can move to another routable tranche.
	f.mustUpdate(t, func(tx *store.Tx) error {
		return store.Insert(tx, Routes, model.Route{ID: NewID(), Host: "calendar", GateTrancheID: f.gate.ID, TargetNodeID: f.vps.ID, TargetPort: 8080,
			UpstreamScheme: "http", Access: model.AccessPublic, Paths: []string{"/"}, ReviewAt: f.now.Add(24 * time.Hour),
			CreatedBy: f.admin.ID, CreatedAt: f.now, Status: model.RouteDisabled})
	})
	f.mustFail(t, "route target into a tranche that isn't routable", "delete the route first", func(tx *store.Tx) error {
		n := f.vps
		n.TrancheID, n.MeshIP4 = iot.ID, iot.Subnet4.Addr().Next().Next()
		return store.Put(tx, Nodes, n)
	})
	f.mustUpdate(t, func(tx *store.Tx) error {
		n := f.vps
		n.TrancheID, n.MeshIP4 = f.edge.ID, netip.MustParseAddr("10.98.0.3")
		return store.Put(tx, Nodes, n)
	})
	// Transfer to a user who can't enroll there is refused.
	f.mustFail(t, "transfer", "may not own nodes", func(tx *store.Tx) error {
		n := f.mac
		n.OwnerUserID = f.svc.ID
		return store.Put(tx, Nodes, n)
	})
}

// One user owns at most model.MaxNodesPerUser nodes, by enrollment or by
// transfer: every member may enroll, and each node is in the map of each of
// its owner's other nodes.
func TestNodesPerUserCap(t *testing.T) {
	f := newFixture(t)
	bob := model.User{ID: NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser},
		EnrollTranches: []string{f.edge.ID}, CreatedAt: t0}
	f.mustUpdate(t, func(tx *store.Tx) error { return store.Insert(tx, Users, bob) })
	mk := func(i int, owner model.User) model.Node {
		n := node("n-"+strings.Repeat("x", i/26)+string(rune('a'+i%26)), owner, f.edge, netip.AddrFrom4([4]byte{10, 98, 1, byte(i + 1)}).String(), 0)
		n.WGPublicKey[1], n.WGPublicKey[2] = byte(i), 1
		return n
	}
	// alice has one edge node (web) and two elsewhere: 97 more fill her up.
	f.mustUpdate(t, func(tx *store.Tx) error {
		for i := range model.MaxNodesPerUser - 3 {
			if err := store.Insert(tx, Nodes, mk(i, f.alice)); err != nil {
				return err
			}
		}
		return nil
	})
	f.mustFail(t, "one node too many", "the most one user may", func(tx *store.Tx) error { return store.Insert(tx, Nodes, mk(200, f.alice)) })
	extra := mk(201, bob)
	f.mustUpdate(t, func(tx *store.Tx) error { return store.Insert(tx, Nodes, extra) })
	f.mustFail(t, "transfer to a user at the cap", "the most one user may", func(tx *store.Tx) error {
		extra.OwnerUserID = f.alice.ID
		return store.Put(tx, Nodes, extra)
	})
	// Changing one of her nodes is not owning one more.
	f.mustUpdate(t, func(tx *store.Tx) error {
		n := f.web
		n.Status = model.NodeQuarantined
		return store.Put(tx, Nodes, n)
	})
}

func TestPinholes(t *testing.T) {
	f := newFixture(t)
	ph := func(from, to model.Node, life time.Duration) model.Pinhole {
		return model.Pinhole{
			ID: NewID(), FromNodeID: from.ID, ToNodeID: to.ID, Reason: "push metrics",
			Ports: []model.PortRange{{Proto: "tcp", From: 9090, To: 9090}}, CreatedBy: f.admin.ID,
			CreatedAt: f.now, ExpiresAt: f.now.Add(life),
		}
	}
	f.mustUpdate(t, func(tx *store.Tx) error { return store.Insert(tx, Pinholes, ph(f.web, f.vps, 30*24*time.Hour)) })
	f.mustFail(t, "over 90 days", "90 days", func(tx *store.Tx) error { return store.Insert(tx, Pinholes, ph(f.web, f.vps, 91*24*time.Hour)) })
	f.mustFail(t, "downhill is not a pinhole", "not needed", func(tx *store.Tx) error { return store.Insert(tx, Pinholes, ph(f.mac, f.web, time.Hour)) })
	f.mustFail(t, "out of gate", "only way out of a gate", func(tx *store.Tx) error { return store.Insert(tx, Pinholes, ph(f.mw, f.vps, time.Hour)) })
	f.mustFail(t, "no reason", "reason", func(tx *store.Tx) error {
		p := ph(f.web, f.vps, time.Hour)
		p.Reason = ""
		return store.Insert(tx, Pinholes, p)
	})
	f.mustFail(t, "already expired", "future", func(tx *store.Tx) error {
		p := ph(f.web, f.vps, time.Hour)
		p.CreatedAt, p.ExpiresAt = f.now.Add(-2*time.Hour), f.now.Add(-time.Hour)
		return store.Insert(tx, Pinholes, p)
	})
	// The destination node can't be deleted while a pinhole points at it.
	f.mustFail(t, "delete target", "still referenced", func(tx *store.Tx) error { return store.Delete(tx, Nodes, f.vps.ID) })
}

func TestRoutes(t *testing.T) {
	f := newFixture(t)
	rt := func(host string, target model.Node) model.Route {
		return model.Route{
			ID: NewID(), Host: host, GateTrancheID: f.gate.ID, TargetNodeID: target.ID, TargetPort: 8080,
			UpstreamScheme: "http", Access: model.AccessPublic, Paths: []string{"/mcp"},
			ReviewAt: f.now.Add(90 * 24 * time.Hour), CreatedBy: f.admin.ID, CreatedAt: f.now, Status: model.RouteActive,
		}
	}
	f.mustUpdate(t, func(tx *store.Tx) error { return store.Insert(tx, Routes, rt("calendar", f.vps)) })
	f.mustFail(t, "duplicate host", "already used", func(tx *store.Tx) error { return store.Insert(tx, Routes, rt("calendar", f.web)) })
	f.mustFail(t, "core target", "not routable", func(tx *store.Tx) error { return store.Insert(tx, Routes, rt("mac", f.mac)) })
	f.mustFail(t, "gate target", "not routable", func(tx *store.Tx) error { return store.Insert(tx, Routes, rt("mw1", f.mw)) })
	f.mustFail(t, "no paths", "serves nothing", func(tx *store.Tx) error {
		r := rt("x", f.web)
		r.Paths = nil
		return store.Insert(tx, Routes, r)
	})
	f.mustFail(t, "review > 180d", "180 days", func(tx *store.Tx) error {
		r := rt("x", f.web)
		r.ReviewAt = f.now.Add(181 * 24 * time.Hour)
		return store.Insert(tx, Routes, r)
	})
	f.mustFail(t, "non-gate gate", "not a gate tranche", func(tx *store.Tx) error {
		r := rt("x", f.web)
		r.GateTrancheID = f.edge.ID
		return store.Insert(tx, Routes, r)
	})
	f.mustFail(t, "gate node outside gate", "not in a gate tranche", func(tx *store.Tx) error {
		r := rt("x", f.web)
		r.GateTrancheID, r.GateNodeID = "", f.web.ID
		return store.Insert(tx, Routes, r)
	})
	f.mustFail(t, "user route without users", "allowed user", func(tx *store.Tx) error {
		r := rt("x", f.web)
		r.Access = model.AccessUser
		return store.Insert(tx, Routes, r)
	})
	// Renewal resets the 180-day window; an expired active route can't be
	// re-saved without renewing, but can be disabled.
	f.now = f.now.Add(100 * 24 * time.Hour)
	var r model.Route
	f.s.View(func(v *store.View) error { r = store.List(v, Routes)[0]; return nil })
	f.mustUpdate(t, func(tx *store.Tx) error {
		r.RenewedAt, r.ReviewAt = f.now, f.now.Add(170*24*time.Hour)
		return store.Put(tx, Routes, r)
	})
}

func TestSessionsAndCredentials(t *testing.T) {
	f := newFixture(t)
	cred := model.Credential{ID: NewID(), UserID: f.alice.ID, RPID: "master.example.com", CredentialID: []byte{1, 2, 3},
		COSEAlg: model.COSEAlgES256, PublicKey: []byte{4}, Status: model.CredentialActive, CreatedAt: t0}
	f.mustUpdate(t, func(tx *store.Tx) error { return store.Insert(tx, Credentials, cred) })
	f.mustFail(t, "duplicate credential id", "already used", func(tx *store.Tx) error {
		c := cred
		c.ID = NewID()
		return store.Insert(tx, Credentials, c)
	})
	f.mustFail(t, "swap key", "immutable", func(tx *store.Tx) error {
		c := cred
		c.PublicKey = []byte{5}
		return store.Put(tx, Credentials, c)
	})
	sess := model.Session{ID: NewID(), UserID: f.alice.ID, CredentialID: cred.ID, AuthClass: model.AuthClassical, IssuedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	f.mustUpdate(t, func(tx *store.Tx) error { return store.Insert(tx, Sessions, sess) })
	f.mustFail(t, "pq claim on classical key", "doesn't match", func(tx *store.Tx) error {
		s := sess
		s.ID, s.AuthClass = NewID(), model.AuthPQ
		return store.Insert(tx, Sessions, s)
	})
	f.mustFail(t, "someone else's credential", "another user", func(tx *store.Tx) error {
		s := sess
		s.ID, s.UserID = NewID(), f.svc.ID
		return store.Insert(tx, Sessions, s)
	})
}

// spec §3b: a sunset change between restarts is audited; postponing is
// flagged.
func TestHostSettingsAudit(t *testing.T) {
	f := newFixture(t)
	env := func(d string) *hostenv.Env {
		e, err := hostenv.FromVars(map[string]string{hostenv.VarSunset: d})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	ch, err := RecordHostSettings(f.s, hostActor, env("2027-06-30"))
	if err != nil || !ch.FirstRecord || !ch.Changed {
		t.Fatalf("first: %+v %v", ch, err)
	}
	ch, _ = RecordHostSettings(f.s, hostActor, env("2027-06-30"))
	if ch.Changed {
		t.Fatal("unchanged value reported as change")
	}
	ch, _ = RecordHostSettings(f.s, hostActor, env("2027-12-31"))
	if !ch.Changed || !ch.MovedLater || ch.Old != "2027-06-30" {
		t.Fatalf("postpone: %+v", ch)
	}
	var found bool
	f.s.View(func(v *store.View) error {
		for _, a := range func() []store.AuditEntry { a, _ := store.ListJournal(f.s, store.Audit); return a }() {
			if a.Action == "host.env" && strings.Contains(string(a.Changes[0].After), "2027-12-31") &&
				strings.Contains(string(a.Changes[0].Before), "2027-06-30") {
				found = true
			}
		}
		return nil
	})
	if !found {
		t.Fatal("no audit row for the sunset change")
	}
}

// The schema survives a restart: everything replays and still validates.
func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	s, _, err := store.Open(dir, Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Init(s, hostActor, spec(), "admin", HardwareKeysWarn); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := os.Stat(filepath.Join(dir, "snapshot")); err != nil {
		t.Fatal("Close should snapshot")
	}
	s, rep, err := store.Open(dir, Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.View(func(v *store.View) error {
		if _, ok := store.Get(v, Config, ConfigID); !ok || len(store.List(v, Users)) != 1 {
			t.Fatalf("lost state after reopen (%+v)", rep)
		}
		return nil
	})
}
