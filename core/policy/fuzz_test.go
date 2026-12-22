// SPDX-License-Identifier: BSD-2-Clause

package policy

import (
	"fmt"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
)

// FuzzCeiling makes a network of the fuzzer's bytes (tranches of any level
// and kind, nodes, people, rules, pinholes, routes, some of them expired)
// and holds every pair of nodes against the rules of docs/spec.md §3,
// written down a second time here:
//
//   - a connection towards a more trusted tranche, or between two tranches
//     of one level, needs a live pinhole from the source, or its tranche, to
//     that very node and port. No policy rule opens it;
//   - out of a gate tranche nothing but an active route opens anything, and
//     that its one tcp port;
//   - relays, and nodes that aren't active, neither open nor receive;
//   - SSH on a superadmin's own most trusted device is the one exception
//     from the first;
//   - Check, which explains, and Grants, which the maps are built from,
//     agree, and an SSH login needs tcp/22.
func FuzzCeiling(f *testing.F) {
	for i := range 200 {
		seed := make([]byte, 160)
		x := uint32(i)*2654435761 + 1
		for j := range seed {
			x ^= x << 13
			x ^= x >> 17
			x ^= x << 5
			seed[j] = byte(x)
		}
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		next := func() int {
			if len(in) == 0 {
				return 0
			}
			b := in[0]
			in = in[1:]
			return int(b)
		}
		pick := func(ids []string) string { return ids[next()%len(ids)] }
		ports := []uint16{1, 22, 443, 65535}
		some := func() []model.PortRange {
			b := next()
			pr := model.PortRange{Proto: "tcp", From: ports[b&3], To: ports[b>>2&3]}
			if b&16 != 0 {
				pr.Proto = "udp"
			}
			if pr.From > pr.To {
				pr.From, pr.To = pr.To, pr.From
			}
			return []model.PortRange{pr}
		}
		until := func() time.Time { return now.Add(time.Duration(next()%4-1) * time.Hour) } // one in two is over

		s := &Snapshot{Now: now, Tranches: map[string]model.Tranche{}, Users: map[string]model.User{}, Nodes: map[string]model.Node{}}
		var tranches, users, nodes []string
		for i := range 4 {
			id, b := fmt.Sprint("t", i), next()
			tr := model.Tranche{ID: id, Name: id, Level: b & 3, Exposed: b&4 != 0, Routable: b&8 != 0}
			switch b >> 4 & 7 {
			case 0:
				tr.Gate, tr.Exposed = true, true
			case 1:
				tr.Relay, tr.Exposed = true, true
			}
			tranches, s.Tranches[id] = append(tranches, id), tr
		}
		for i := range 3 {
			id, b := fmt.Sprint("u", i), next()
			u := model.User{ID: id, Status: model.UserActive, Roles: []string{[]string{model.RoleSuperadmin, model.RoleService, model.RoleAdmin, model.RoleUser}[b&3]}}
			if b&28 == 0 {
				u.Status = model.UserSuspended
			}
			users, s.Users[id] = append(users, id), u
		}
		s.Groups = []model.Group{{ID: "g", Name: "g", Members: users[:next()%4]}}
		for i := range 6 {
			id := fmt.Sprint("n", i)
			n := model.Node{ID: id, Name: id, OwnerUserID: pick(users), TrancheID: pick(tranches), Status: model.NodeActive, KeyExpiresAt: now.Add(time.Hour)}
			switch next() % 8 {
			case 0:
				n.Status = model.NodeQuarantined
			case 1:
				n.KeyExpiresAt = now
			}
			nodes, s.Nodes[id] = append(nodes, id), n
		}
		for range next() % 5 {
			to := []string{"*", "self", "user:" + pick(users), "group:g", "node:" + pick(nodes), "tranche:" + pick(tranches)}
			r := Rule{From: []string{"*", "user:" + pick(users), "group:g"}[next()%3], To: pick(to), Ports: some()}
			if next()%2 == 0 {
				r.SSHAs = []string{"alice"}
			}
			s.Policy.Rules = append(s.Policy.Rules, r)
		}
		for range next() % 4 {
			p := model.Pinhole{ToNodeID: pick(nodes), Ports: some(), ExpiresAt: until()}
			if next()%2 == 0 {
				p.FromNodeID = pick(nodes)
			} else {
				p.FromTrancheID = pick(tranches)
			}
			s.Pinholes = append(s.Pinholes, p)
		}
		for range next() % 4 {
			r := model.Route{TargetNodeID: pick(nodes), TargetPort: ports[next()%4], Status: model.RouteActive, ReviewAt: until()}
			if next()%2 == 0 {
				r.GateNodeID = pick(nodes)
			} else {
				r.GateTrancheID = pick(tranches)
			}
			if next()%4 == 0 {
				r.Status = model.RouteDisabled
			}
			s.Routes = append(s.Routes, r)
		}

		covers := func(rs []model.PortRange, proto string, port uint16) bool {
			for _, r := range rs {
				if r.Proto == proto && r.From <= port && port <= r.To {
					return true
				}
			}
			return false
		}
		for _, a := range nodes {
			for _, b := range nodes {
				src, dst := s.Nodes[a], s.Nodes[b]
				st, dt := s.Tranches[src.TrancheID], s.Tranches[dst.TrancheID]
				super := s.Users[src.OwnerUserID].Roles[0] == model.RoleSuperadmin && st.Level == 0 && !st.Exposed && !st.Gate
				grants := s.Grants(&src, &dst)
				up := st.Gate || st.ID != dt.ID && st.Level >= dt.Level
				for _, proto := range []string{"tcp", "udp"} {
					for _, port := range []uint16{1, 21, 22, 23, 443, 444, 65535} {
						ok := grants.Contains(proto, port)
						if d := s.Check(&src, &dst, proto, port); d.Allow != ok {
							t.Fatalf("%s -> %s %s/%d: Grants says %v, Check %+v", a, b, proto, port, ok, d)
						}
						if !ok {
							continue
						}
						what := fmt.Sprintf("%s (%+v) -> %s (%+v) %s/%d", a, st, b, dt, proto, port)
						if a == b || st.Relay || dt.Relay || !s.Active(&src) || !s.Active(&dst) {
							t.Fatal(what, "is open for a node that takes no part")
						}
						if !up || super && proto == "tcp" && port == 22 {
							continue
						}
						why := false
						for _, p := range s.Pinholes {
							why = why || !st.Gate && p.ToNodeID == b && now.Before(p.ExpiresAt) && covers(p.Ports, proto, port) &&
								(p.FromNodeID == a || p.FromTrancheID == st.ID)
						}
						for _, r := range s.Routes {
							why = why || st.Gate && r.TargetNodeID == b && now.Before(r.ReviewAt) && r.Status == model.RouteActive &&
								proto == "tcp" && r.TargetPort == port && (r.GateNodeID == a || r.GateTrancheID == st.ID)
						}
						if !why {
							t.Fatal(what, "is open with neither a pinhole nor a route")
						}
					}
				}
				if g, err := s.SSHAccess(&src, &dst); err == nil {
					if st.Gate || !grants.Contains("tcp", 22) || len(g.Principals) == 0 {
						t.Fatalf("%s -> %s: SSH as %v without tcp/22", a, b, g.Principals)
					}
					if dt.Exposed && !super && !g.Touch {
						t.Fatalf("%s -> %s: SSH into an exposed tranche without a touch", a, b)
					}
				}
			}
		}
	})
}
