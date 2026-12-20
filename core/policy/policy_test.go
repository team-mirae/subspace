// SPDX-License-Identifier: BSD-2-Clause

package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
)

var now = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)

func tcp(p uint16) model.PortRange { return model.PortRange{Proto: "tcp", From: p, To: p} }

func world() (*Snapshot, map[string]*model.Node) {
	tr := map[string]model.Tranche{
		"core":  {ID: "core", Name: "core", Level: 0},
		"cloud": {ID: "cloud", Name: "cloud", Level: 1, Routable: true},
		"edge":  {ID: "edge", Name: "edge", Level: 2, Exposed: true, Routable: true},
		"gate":  {ID: "gate", Name: "gate", Level: 3, Exposed: true, Gate: true},
	}
	us := map[string]model.User{
		"alice": {ID: "alice", Status: model.UserActive},
		"bob":   {ID: "bob", Status: model.UserActive},
		"svc":   {ID: "svc", Status: model.UserActive},
	}
	n := func(id, owner, tranche string) model.Node {
		return model.Node{ID: id, Name: id, OwnerUserID: owner, TrancheID: tranche, Status: model.NodeActive, KeyExpiresAt: now.Add(time.Hour)}
	}
	nodes := map[string]model.Node{
		"mac": n("mac", "alice", "core"), "vps": n("vps", "alice", "cloud"), "web": n("web", "alice", "edge"),
		"bobvps": n("bobvps", "bob", "cloud"), "mw": n("mw", "svc", "gate"), "mw2": n("mw2", "svc", "gate"),
		"web2": n("web2", "alice", "edge"),
	}
	s := &Snapshot{Tranches: tr, Users: us, Nodes: nodes, Policy: Default(), Now: now,
		Groups: []model.Group{{ID: "ops", Name: "ops", Members: []string{"alice", "bob"}}}}
	ptr := map[string]*model.Node{}
	for id := range nodes {
		x := nodes[id]
		ptr[id] = &x
	}
	return s, ptr
}

func TestCeiling(t *testing.T) {
	s, n := world()
	cases := []struct {
		src, dst string
		allow    bool
		step     string
	}{
		{"mac", "vps", true, "allowed"},         // downhill, own node
		{"mac", "web", true, "allowed"},         // downhill two levels
		{"vps", "mac", false, "ceiling"},        // uphill: never, even for the owner
		{"web", "vps", false, "ceiling"},        // uphill
		{"web", "web2", true, "allowed"},        // same tranche
		{"mw", "mw2", false, "ceiling"},         // gate nodes don't talk to each other
		{"mw", "web", false, "ceiling"},         // out of gate needs a route
		{"vps", "bobvps", false, "owner-scope"}, // ceiling open, no rule for bob's nodes
	}
	for _, c := range cases {
		d := s.Check(n[c.src], n[c.dst], "tcp", 443)
		if d.Allow != c.allow || d.Step != c.step {
			t.Errorf("%s -> %s: %+v", c.src, c.dst, d)
		}
	}
}

func TestPinhole(t *testing.T) {
	s, n := world()
	s.Pinholes = []model.Pinhole{{ID: "p", FromTrancheID: "edge", ToNodeID: "vps", Ports: []model.PortRange{tcp(9090)}, ExpiresAt: now.Add(time.Hour)}}
	if d := s.Check(n["web"], n["vps"], "tcp", 9090); !d.Allow {
		t.Fatalf("pinhole port: %+v", d)
	}
	if d := s.Check(n["web"], n["vps"], "tcp", 9091); d.Allow || d.Step != "ceiling" {
		t.Fatalf("other port through pinhole: %+v", d)
	}
	// A pinhole only lifts the ceiling; owner scope still applies.
	s.Pinholes[0].ToNodeID = "bobvps"
	if d := s.Check(n["web"], n["bobvps"], "tcp", 9090); d.Allow || d.Step != "owner-scope" {
		t.Fatalf("pinhole without owner grant: %+v", d)
	}
	// Expired pinholes do nothing.
	s.Pinholes[0].ToNodeID, s.Pinholes[0].ExpiresAt = "vps", now
	if d := s.Check(n["web"], n["vps"], "tcp", 9090); d.Allow {
		t.Fatal("expired pinhole honored")
	}
}

func TestRoute(t *testing.T) {
	s, n := world()
	s.Routes = []model.Route{{ID: "r", GateTrancheID: "gate", TargetNodeID: "web", TargetPort: 8080, Status: model.RouteActive, ReviewAt: now.Add(time.Hour)}}
	// svc has no policy rule for alice's node: the route is its own grant.
	if d := s.Check(n["mw"], n["web"], "tcp", 8080); !d.Allow {
		t.Fatalf("route: %+v", d)
	}
	if d := s.Check(n["mw"], n["web"], "tcp", 8081); d.Allow {
		t.Fatal("route opened another port")
	}
	if g := s.Grants(n["mw"], n["web"]).Ranges(); len(g) != 1 || g[0] != tcp(8080) {
		t.Fatalf("grants: %v", g)
	}
	s.Routes[0].Status = model.RouteDisabled
	if s.Check(n["mw"], n["web"], "tcp", 8080).Allow {
		t.Fatal("disabled route honored")
	}
}

// Finding #55: "routes are the only way out of gate" held only while the
// gate tranche had the highest level number. With a tranche below it, or a
// second gate tranche, a midway host opened connections there like any
// node going downhill (with `* -> *`: every port of a camera).
func TestGateOpensOnlyThroughRoutes(t *testing.T) {
	s, n := world()
	s.Tranches["iot"] = model.Tranche{ID: "iot", Name: "iot", Level: 4}
	s.Tranches["gate2"] = model.Tranche{ID: "gate2", Name: "gate2", Level: 5, Exposed: true, Gate: true}
	add := func(id, tranche string) *model.Node {
		x := model.Node{ID: id, Name: id, OwnerUserID: "svc", TrancheID: tranche, Status: model.NodeActive, KeyExpiresAt: now.Add(time.Hour)}
		s.Nodes[id] = x
		return &x
	}
	cam, mw3 := add("cam", "iot"), add("mw3", "gate2")
	s.Policy = Policy{Rules: []Rule{{From: "*", To: "*", Ports: AllPorts}}}
	for _, dst := range []*model.Node{cam, mw3, n["mw2"], n["web"], n["mac"]} {
		if d := s.Check(n["mw"], dst, "tcp", 443); d.Allow || d.Step != "ceiling" {
			t.Errorf("mw -> %s: %+v", dst.ID, d)
		}
		if g := s.Grants(n["mw"], dst); !g.Empty() {
			t.Errorf("mw -> %s: granted %v", dst.ID, g.Ranges())
		}
	}
	// Other tranches still open downhill into the lower ones.
	if d := s.Check(n["web"], cam, "tcp", 443); !d.Allow {
		t.Fatalf("edge -> iot: %+v", d)
	}
	// A pinhole out of gate doesn't count (the store refuses to create one).
	s.Pinholes = []model.Pinhole{{ID: "p", FromNodeID: "mw", ToNodeID: "cam", Ports: []model.PortRange{tcp(554)}, ExpiresAt: now.Add(time.Hour)}}
	if d := s.Check(n["mw"], cam, "tcp", 554); d.Allow {
		t.Fatalf("pinhole out of gate: %+v", d)
	}
	if g := s.Grants(n["mw"], cam); !g.Empty() {
		t.Fatalf("pinhole out of gate granted %v", g.Ranges())
	}
	// A route does, for its port only.
	s.Routes = []model.Route{{ID: "r", GateNodeID: "mw", TargetNodeID: "cam", TargetPort: 8080, Status: model.RouteActive, ReviewAt: now.Add(time.Hour)}}
	if d := s.Check(n["mw"], cam, "tcp", 8080); !d.Allow {
		t.Fatalf("route out of gate: %+v", d)
	}
	if g := s.Grants(n["mw"], cam).Ranges(); len(g) != 1 || g[0] != tcp(8080) {
		t.Fatalf("route out of gate granted %v", g)
	}
	// A route is a grant to a midway host: if its gate node were in
	// another tranche (the store refuses that move), it would grant nothing.
	s.Policy = Policy{}
	n["mw"].TrancheID = "iot"
	if g := s.Grants(n["mw"], cam); !g.Empty() {
		t.Fatalf("a route for a node outside gate granted %v", g.Ranges())
	}
}

func TestOwnerScopeRules(t *testing.T) {
	s, n := world()
	s.Policy.Rules = append(s.Policy.Rules, Rule{From: "group:ops", To: "user:bob", Ports: []model.PortRange{tcp(22), {Proto: "tcp", From: 8000, To: 8100}}})
	if !s.Check(n["vps"], n["bobvps"], "tcp", 8050).Allow || s.Check(n["vps"], n["bobvps"], "tcp", 8101).Allow {
		t.Fatal("group rule ranges wrong")
	}
	g := s.Grants(n["vps"], n["bobvps"]).Ranges()
	if len(g) != 2 || g[0] != tcp(22) {
		t.Fatalf("grants %v", g)
	}
}

func TestInactiveAndRestriction(t *testing.T) {
	s, n := world()
	n["vps"].Status = model.NodeQuarantined
	if d := s.Check(n["mac"], n["vps"], "tcp", 22); d.Allow || d.Step != "inactive" {
		t.Fatalf("quarantined: %+v", d)
	}
	n["vps"].Status = model.NodeActive
	n["mac"].KeyExpiresAt = now
	if s.Check(n["mac"], n["vps"], "tcp", 22).Allow {
		t.Fatal("expired keys allowed")
	}
	n["mac"].KeyExpiresAt = now.Add(time.Hour)
	n["mac"].RestrictScope = "tranche:edge"
	if d := s.Check(n["mac"], n["vps"], "tcp", 22); d.Allow || d.Step != "restriction" {
		t.Fatalf("restriction: %+v", d)
	}
	if !s.Check(n["mac"], n["web"], "tcp", 22).Allow {
		t.Fatal("restriction should allow its own target")
	}
	// A scope that names nothing usable restricts to nothing; only the
	// empty one is no restriction. "*" is not a way to lift one.
	for _, scope := range []string{" ", ",", "*", "nonsense", "tranche:"} {
		n["mac"].RestrictScope = scope
		if d := s.Check(n["mac"], n["web"], "tcp", 22); d.Allow || d.Step != "restriction" {
			t.Fatalf("restrict_scope %q: %+v, want everything refused", scope, d)
		}
		if g := s.Grants(n["mac"], n["web"]); !g.Empty() {
			t.Fatalf("restrict_scope %q grants %v", scope, g.Ranges())
		}
	}
	n["mac"].RestrictScope = "tranche:edge"
	s.Users["alice"] = model.User{ID: "alice", Status: model.UserSuspended}
	if s.Check(n["mac"], n["web"], "tcp", 22).Allow {
		t.Fatal("suspended owner's node allowed")
	}
}

func TestSSHPrincipals(t *testing.T) {
	s, n := world()
	s.Policy.Rules = append(s.Policy.Rules, Rule{From: "user:alice", To: "self", Ports: []model.PortRange{tcp(22)}, SSHAs: []string{"ec2-user", "root"}})
	p, touch, err := s.SSHPrincipals(n["mac"], n["vps"])
	if err != nil || strings.Join(p, ",") != "ec2-user,root" || touch {
		t.Fatalf("%v %v %v", p, touch, err)
	}
	if _, touch, _ := s.SSHPrincipals(n["mac"], n["web"]); !touch {
		t.Fatal("exposed tranche must require touch by default")
	}
	if _, _, err := s.SSHPrincipals(n["vps"], n["mac"]); err == nil {
		t.Fatal("ssh uphill allowed")
	}
	// Forwarding only where a rule grants it, and only for its principals.
	if g, _ := s.SSHAccess(n["mac"], n["vps"]); len(g.Forwarding) != 0 {
		t.Fatalf("forwarding without ssh_forwarding: %+v", g)
	}
	s.Policy.Rules = append(s.Policy.Rules, Rule{From: "user:alice", To: "self", Ports: []model.PortRange{tcp(22)}, SSHAs: []string{"dev"}, SSHForwarding: true})
	g, err := s.SSHAccess(n["mac"], n["vps"])
	if err != nil || strings.Join(g.Principals, ",") != "dev,ec2-user,root" || strings.Join(g.Forwarding, ",") != "dev" {
		t.Fatalf("%+v %v", g, err)
	}
}

// ssh_as counts only from rules whose ports reach tcp/22: another rule
// opening the port doesn't turn the logins of a rule for, say, a metrics
// port into SSH principals.
func TestSSHAsNeedsPort22InItsRule(t *testing.T) {
	s, n := world()
	s.Policy.Rules = append(s.Policy.Rules,
		Rule{From: "user:bob", To: "tranche:cloud", Ports: []model.PortRange{tcp(22)}, SSHAs: []string{"deploy"}},
		Rule{From: "user:bob", To: "node:vps", Ports: []model.PortRange{tcp(8443)}, SSHAs: []string{"root"}, SSHForwarding: true, RequireTouch: true},
	)
	// A stored policy like this still loads; setting it is refused.
	if err := s.Policy.Validate(); err != nil {
		t.Fatalf("stored policy refused: %v", err)
	}
	if err := s.Policy.CheckNew(); err == nil || !strings.Contains(err.Error(), "rule 3") {
		t.Fatalf("new policy with ssh_as on a rule without tcp/22: %v", err)
	}
	g, err := s.SSHAccess(n["bobvps"], n["vps"])
	if err != nil || strings.Join(g.Principals, ",") != "deploy" || len(g.Forwarding) != 0 || g.Allows("root") {
		t.Fatalf("%+v %v", g, err)
	}
	// The touch such a rule asks for still holds.
	if !g.Touch {
		t.Fatal("require_touch of a stored rule without tcp/22 dropped")
	}

	// tcp/22 from a rule without logins, logins from a rule without tcp/22:
	// no principal.
	s.Policy.Rules = s.Policy.Rules[:len(s.Policy.Rules)-2]
	s.Policy.Rules = append(s.Policy.Rules,
		Rule{From: "*", To: "tranche:cloud", Ports: []model.PortRange{tcp(22)}},
		Rule{From: "user:bob", To: "node:vps", Ports: []model.PortRange{tcp(8443)}, SSHAs: []string{"root"}},
	)
	if g, err := s.SSHAccess(n["bobvps"], n["vps"]); err == nil || g.Allows("root") {
		t.Fatalf("login from a rule without tcp/22: %+v %v", g, err)
	}

	// Ranges and "*" that include 22 count; udp/22 doesn't.
	for _, pr := range [][]model.PortRange{{{Proto: "tcp", From: 1, To: 1024}}, AllPorts, {tcp(22), tcp(8443)}} {
		p := Policy{Rules: []Rule{{From: "user:bob", To: "node:vps", Ports: pr, SSHAs: []string{"root"}}}}
		if err := p.CheckNew(); err != nil {
			t.Errorf("%v: %v", pr, err)
		}
	}
	for _, pr := range [][]model.PortRange{{{Proto: "udp", From: 22, To: 22}}, {{Proto: "tcp", From: 23, To: 65535}}} {
		p := Policy{Rules: []Rule{{From: "user:bob", To: "node:vps", Ports: pr, SSHForwarding: true, SSHAs: []string{"root"}}}}
		if p.CheckNew() == nil {
			t.Errorf("%v accepted with ssh_as", pr)
		}
	}
}

// A route is an HTTP path for midway, never SSH: even with a route on
// tcp/22 and a rule granting the gate node's owner ssh_as everywhere, a
// gate node gets no principals on the target (round-6 #184).
func TestGateRouteGrantsNoSSH(t *testing.T) {
	s, n := world()
	s.Policy.Rules = append(s.Policy.Rules, Rule{From: "user:svc", To: "*", Ports: []model.PortRange{tcp(22)}, SSHAs: []string{"root"}})
	for _, rt := range []model.Route{
		{ID: "r", GateNodeID: "mw", TargetNodeID: "vps", TargetPort: 22, Status: model.RouteActive, ReviewAt: now.Add(time.Hour)},
		{ID: "r", GateTrancheID: "gate", TargetNodeID: "vps", TargetPort: 22, Status: model.RouteActive, ReviewAt: now.Add(time.Hour)},
	} {
		s.Routes = []model.Route{rt}
		if !s.Check(n["mw"], n["vps"], "tcp", 22).Allow {
			t.Fatal("the route itself should still open tcp/22 for proxying")
		}
		if g, err := s.SSHAccess(n["mw"], n["vps"]); err == nil || len(g.Principals) != 0 {
			t.Fatalf("gate node got SSH access through a route: %+v", g)
		}
		if d := s.check(n["mw"], n["vps"], "tcp", 22, false); d.Allow || d.Step != "ceiling" {
			t.Fatalf("route counted with routes left out: %+v", d)
		}
	}
	// A gate node gets nothing even where policy would otherwise allow it.
	s.Routes = nil
	if _, err := s.SSHAccess(n["mw"], n["mw2"]); err == nil {
		t.Fatal("gate node got SSH access")
	}
	s.Policy.Rules = append(s.Policy.Rules, Rule{From: "user:alice", To: "self", Ports: []model.PortRange{tcp(22)}, SSHAs: []string{"root"}})
	// Other nodes still may.
	if g, err := s.SSHAccess(n["mac"], n["vps"]); err != nil || len(g.Principals) == 0 {
		t.Fatalf("ordinary SSH refused: %+v %v", g, err)
	}
}

func TestPortSet(t *testing.T) {
	var a PortSet
	a.Add(tcp(10), tcp(11), model.PortRange{Proto: "tcp", From: 5, To: 9}, model.PortRange{Proto: "udp", From: 53, To: 53})
	if r := a.Ranges(); len(r) != 2 || r[0] != (model.PortRange{Proto: "tcp", From: 5, To: 11}) {
		t.Fatalf("merge: %v", r)
	}
	var b PortSet
	b.Add(model.PortRange{Proto: "tcp", From: 8, To: 100})
	if r := a.Intersect(b).Ranges(); len(r) != 1 || r[0] != (model.PortRange{Proto: "tcp", From: 8, To: 11}) {
		t.Fatalf("intersect: %v", r)
	}
	var c PortSet
	c.Add(model.PortRange{Proto: "tcp", From: 65535, To: 65535}, model.PortRange{Proto: "tcp", From: 1, To: 65534})
	if r := c.Ranges(); len(r) != 1 || r[0].To != 65535 {
		t.Fatalf("full range merge: %v", r)
	}
}

func TestValidate(t *testing.T) {
	if Default().Validate() != nil {
		t.Fatal("default invalid")
	}
	for _, bad := range []Rule{
		{From: "self", To: "*", Ports: AllPorts},
		{From: "*", To: "bogus:x", Ports: AllPorts},
		{From: "*", To: "*"},
		{From: "user:", To: "*", Ports: AllPorts},
		{From: "*", To: "*", Ports: AllPorts, SSHForwarding: true},
	} {
		if (Policy{Rules: []Rule{bad}}).Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	// ssh_as is a POSIX login name (finding #89): the certificate principal
	// is login@fqdn, so "root@mac.core" or "root x" must not be a login.
	ok := Rule{From: "*", To: "self", Ports: AllPorts, SSHAs: []string{"root", "ec2-user", "first.last", "_svc", "Administrator", "u1"}}
	if err := (Policy{Rules: []Rule{ok}}).Validate(); err != nil {
		t.Fatalf("login names refused: %v", err)
	}
	for _, login := range []string{"", "root@mac.core.subspace.example.com", "root x", "root\n", "-rf", "ro/ot", "naïve", "a,b", strings.Repeat("a", 33), "root\x00"} {
		bad := Rule{From: "*", To: "self", Ports: AllPorts, SSHAs: []string{"root", login}}
		if err := (Policy{Rules: []Rule{bad}}).Validate(); err == nil {
			t.Errorf("ssh_as %q accepted", login)
		}
	}
}

// Fixed rule: a superadmin's own devices (level-0 tranche) reach every node's
// SSH, as any login, without a touch, whatever the policy says. Only SSH,
// only from level 0, never from a gate tranche.
func TestSuperadminSSH(t *testing.T) {
	s, n := world()
	s.Policy = Policy{} // no rules at all
	root := s.Users["alice"]
	root.Roles = []string{model.RoleSuperadmin}
	s.Users["alice"] = root
	// alice's mac (core) to bob's vps (cloud): another owner, no rule.
	if d := s.Check(n["mac"], n["bobvps"], "tcp", 22); !d.Allow {
		t.Fatalf("superadmin SSH to another owner's node: %+v", d)
	}
	if d := s.Check(n["mac"], n["bobvps"], "tcp", 443); d.Allow {
		t.Fatal("superadmin reach is SSH only")
	}
	if !s.Grants(n["mac"], n["bobvps"]).Contains("tcp", 22) {
		t.Fatal("Grants misses superadmin SSH (no filter opening, no peer)")
	}
	g, err := s.SSHAccess(n["mac"], n["web"])
	if err != nil || !g.Allows("root") || !g.Allows("anyone") || g.Touch {
		t.Fatalf("superadmin SSH grant: %+v, %v (exposed target, still no touch)", g, err)
	}
	// A superadmin's server is not their device: alice's vps (cloud) gets
	// nothing uphill, and nothing on bob's nodes.
	if d := s.Check(n["vps"], n["mac"], "tcp", 22); d.Allow {
		t.Fatal("superadmin's cloud server reached core")
	}
	if d := s.Check(n["vps"], n["bobvps"], "tcp", 22); d.Allow {
		t.Fatal("superadmin's cloud server reached another owner's node")
	}
	// Others: unchanged.
	bob := s.Users["bob"]
	if _, err := s.SSHAccess(n["bobvps"], n["vps"]); err == nil {
		t.Fatalf("%s got SSH with no rule", bob.ID)
	}
	// A suspended superadmin gets nothing.
	root.Status = model.UserSuspended
	s.Users["alice"] = root
	if d := s.Check(n["mac"], n["bobvps"], "tcp", 22); d.Allow {
		t.Fatal("suspended superadmin")
	}
	// Never out of a gate tranche, even when a superadmin owns it.
	svc := s.Users["svc"]
	svc.Roles = []string{model.RoleSuperadmin}
	s.Users["svc"] = svc
	if d := s.Check(n["mw"], n["web"], "tcp", 22); d.Allow {
		t.Fatal("SSH out of a gate tranche")
	}
}
