// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/identity"
	"github.com/team-mirae/subspace/master/store"
)

func (e *env) actor() store.Actor { return store.Actor{Host: "host:" + e.caller} }

// update commits what fn does. What fn prints says what the commit did, so
// it goes when there is none.
func (e *env) update(action string, fn func(tx *store.Tx) error) error {
	before := e.out.Len()
	err := e.c.Store.Update(e.actor(), action, fn)
	if err != nil {
		e.out.Truncate(before)
	}
	return err
}

func userByName(r store.Reader, name string) (model.User, error) {
	for _, u := range store.List(r, db.Users) {
		if u.Username == name {
			return u, nil
		}
	}
	return model.User{}, fmt.Errorf("no user %q", name)
}

func nodeByName(r store.Reader, name string) (model.Node, error) {
	for _, n := range store.List(r, db.Nodes) {
		if n.Name == name {
			return n, nil
		}
	}
	return model.Node{}, fmt.Errorf("no node %q", name)
}

func trancheByName(r store.Reader, name string) (model.Tranche, error) {
	for _, t := range store.List(r, db.Tranches) {
		if t.Name == name {
			return t, nil
		}
	}
	return model.Tranche{}, fmt.Errorf("no tranche %q", name)
}

func ago(t time.Time, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return now.Sub(t).Round(time.Second).String() + " ago"
}

var commands = map[string]command{
	"status": {usage: "", run: cmdStatus},
	// What a node pins at enrollment (subspace up --fingerprint, relay
	// enroll --fingerprint), for scripts that enroll one from this host's
	// word instead of the web PKI's.
	"fingerprint": {usage: "", run: func(e *env, _ *flag.FlagSet, _ []string) error {
		if e.offline {
			return errors.New("fingerprint: needs the running server")
		}
		e.printf("%s\n", e.c.Fingerprint())
		return nil
	}},

	"user add": {
		usage: "<username> [-role superadmin|admin|user|service] [-display NAME] [-ttl 1h]",
		flags: func(fs *flag.FlagSet) {
			fs.String("role", model.RoleUser, "")
			fs.String("display", "", "")
			fs.Duration("ttl", auth.DefaultLinkTTL, "")
		},
		run: func(e *env, fs *flag.FlagSet, a []string) error {
			if err := need(a, 1, "user add <username>"); err != nil {
				return err
			}
			role := fs.Lookup("role").Value.String()
			roles := []string{role}
			err := e.update("user.add", func(tx *store.Tx) error {
				return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: a[0], DisplayName: fs.Lookup("display").Value.String(),
					Status: model.UserActive, Roles: roles, CreatedAt: tx.Now()})
			})
			if err != nil {
				return err
			}
			if role == model.RoleService {
				fmt.Fprintf(e.out, "service account %s added: it never signs in; enroll its nodes with a token\n", a[0])
				return nil
			}
			return registerLink(e, a[0], fs.Lookup("ttl").Value.(flag.Getter).Get().(time.Duration), false)
		},
	},
	"user register-link": {
		usage: "<username> [-ttl 1h]",
		flags: func(fs *flag.FlagSet) { fs.Duration("ttl", auth.DefaultLinkTTL, "") },
		run: func(e *env, fs *flag.FlagSet, a []string) error {
			if err := need(a, 1, "user register-link <username>"); err != nil {
				return err
			}
			return registerLink(e, a[0], fs.Lookup("ttl").Value.(flag.Getter).Get().(time.Duration), false)
		},
	},
	"recover": {
		usage: "<admin-username> [-ttl 1h]   break-glass: new key registration link for an admin",
		flags: func(fs *flag.FlagSet) { fs.Duration("ttl", auth.DefaultLinkTTL, "") },
		run: func(e *env, fs *flag.FlagSet, a []string) error {
			if err := need(a, 1, "recover <admin-username>"); err != nil {
				return err
			}
			return registerLink(e, a[0], fs.Lookup("ttl").Value.(flag.Getter).Get().(time.Duration), true)
		},
	},
	"user list": {usage: "", run: func(e *env, _ *flag.FlagSet, _ []string) error {
		var rows [][]string
		e.c.Store.View(func(v *store.View) error {
			tr := map[string]string{}
			for _, t := range store.List(v, db.Tranches) {
				tr[t.ID] = t.Name
			}
			for _, u := range store.List(v, db.Users) {
				keys, pq, hw := 0, 0, 0
				for _, c := range store.Filter(v, db.Credentials, func(c *model.Credential) bool { return c.UserID == u.ID && c.Status == model.CredentialActive }) {
					keys++
					if c.PQ() {
						pq++
					}
					if identity.KeyKind(c.Kind) == identity.HardwareKey {
						hw++
					}
				}
				var ts []string
				for _, id := range u.EnrollTranches {
					ts = append(ts, tr[id])
				}
				rows = append(rows, []string{u.Username, strings.Join(u.Roles, ","), u.Status, fmt.Sprintf("%d (pq %d, hardware %d)", keys, pq, hw), strings.Join(ts, ",")})
			}
			return nil
		})
		e.table("USER\tROLES\tSTATUS\tKEYS\tMAY ENROLL INTO", rows)
		return nil
	}},
	"user tranches": {
		usage: "<username> [+tranche|-tranche ...]",
		run: func(e *env, _ *flag.FlagSet, a []string) error {
			if len(a) < 1 {
				return errors.New("usage: user tranches <username> [+tranche|-tranche ...]")
			}
			return e.update("user.tranches", func(tx *store.Tx) error {
				u, err := userByName(tx, a[0])
				if err != nil {
					return err
				}
				for _, op := range a[1:] {
					if len(op) < 2 || (op[0] != '+' && op[0] != '-') {
						return fmt.Errorf("%q: use +tranche or -tranche", op)
					}
					t, err := trancheByName(tx, op[1:])
					if err != nil {
						return err
					}
					if op[0] == '+' && !slices.Contains(u.EnrollTranches, t.ID) {
						u.EnrollTranches = append(u.EnrollTranches, t.ID)
					} else if op[0] == '-' {
						u.EnrollTranches = slices.DeleteFunc(u.EnrollTranches, func(id string) bool { return id == t.ID })
					}
				}
				if err := store.Put(tx, db.Users, u); err != nil {
					return err
				}
				var names []string
				for _, id := range u.EnrollTranches {
					t, _ := store.Get(tx, db.Tranches, id)
					names = append(names, t.Name)
				}
				e.printf("%s may enroll into: %s\n", u.Username, strings.Join(names, ", "))
				return nil
			})
		},
	},
	"user reset-keys": {
		usage: "<username> [-ttl 1h]   remove every key, end their sessions and links, print a new registration link",
		flags: func(fs *flag.FlagSet) { fs.Duration("ttl", auth.DefaultLinkTTL, "") },
		run: func(e *env, fs *flag.FlagSet, a []string) error {
			if err := need(a, 1, "user reset-keys <username>"); err != nil {
				return err
			}
			n := 0
			err := e.update("user.reset_keys", func(tx *store.Tx) error {
				u, err := userByName(tx, a[0])
				if err != nil {
					return err
				}
				if u.Role() == model.RoleService {
					return fmt.Errorf("%s is a service account: it has no keys", u.Username)
				}
				for _, c := range store.Filter(tx, db.Credentials, func(c *model.Credential) bool {
					return c.UserID == u.ID && c.Status != model.CredentialRemoved
				}) {
					c.Status = model.CredentialRemoved
					if err := store.Put(tx, db.Credentials, c); err != nil {
						return err
					}
					n++
				}
				return auth.EndUserAccess(tx, u.ID)
			})
			if err != nil {
				return err
			}
			e.printf("%s: %d key(s) removed, sessions and links ended\n", a[0], n)
			return registerLink(e, a[0], fs.Lookup("ttl").Value.(flag.Getter).Get().(time.Duration), false)
		},
	},
	"user suspend": {usage: "<username>", run: func(e *env, _ *flag.FlagSet, a []string) error { return setUserStatus(e, a, model.UserSuspended) }},
	"user resume":  {usage: "<username>", run: func(e *env, _ *flag.FlagSet, a []string) error { return setUserStatus(e, a, model.UserActive) }},

	"tranche add": {
		usage: "<name> -level N [-exposed] [-routable] [-gate] [-desc TEXT] [-subnet CIDR]",
		flags: func(fs *flag.FlagSet) {
			fs.Int("level", -1, "")
			fs.Bool("exposed", false, "")
			fs.Bool("routable", false, "")
			fs.Bool("gate", false, "")
			fs.String("desc", "", "")
			fs.String("subnet", "", "")
		},
		run: func(e *env, fs *flag.FlagSet, a []string) error {
			if err := need(a, 1, "tranche add <name> -level N"); err != nil {
				return err
			}
			get := func(n string) any { return fs.Lookup(n).Value.(flag.Getter).Get() }
			spec := coord.TrancheSpec{Name: a[0], Level: get("level").(int), Exposed: get("exposed").(bool),
				Routable: get("routable").(bool), Gate: get("gate").(bool), Description: get("desc").(string)}
			if spec.Level < 0 {
				return errors.New("-level is required (0 = most trusted)")
			}
			if s := get("subnet").(string); s != "" {
				p, err := netip.ParsePrefix(s)
				if err != nil {
					return err
				}
				spec.Subnet4 = p
			}
			t, err := e.c.AddTranche(e.actor(), spec)
			if err != nil {
				return err
			}
			e.printf("tranche %s: level %d, subnet %v, zone %s.%s (intermediate CA and SSH CAs created)\n", t.Name, t.Level, t.Subnet4, t.Name, e.c.Deploy.MeshDomain)
			return nil
		},
	},
	"tranche list": {usage: "", run: func(e *env, _ *flag.FlagSet, _ []string) error {
		exp := e.c.CA.IntermediateExpiry()
		var rows [][]string
		e.c.Store.View(func(v *store.View) error {
			ts := store.List(v, db.Tranches)
			slices.SortFunc(ts, func(x, y model.Tranche) int { return x.Level - y.Level })
			for _, t := range ts {
				n := len(store.Filter(v, db.Nodes, func(n *model.Node) bool { return n.TrancheID == t.ID }))
				var flags []string
				for f, on := range map[string]bool{"exposed": t.Exposed, "routable": t.Routable, "gate": t.Gate, "relay": t.Relay} {
					if on {
						flags = append(flags, f)
					}
				}
				slices.Sort(flags)
				sub := "-" // the relay tranche has no subnet
				if t.Subnet4.IsValid() {
					sub = t.Subnet4.String()
				}
				rows = append(rows, []string{t.Name, fmt.Sprint(t.Level), sub, strings.Join(flags, ","), fmt.Sprint(n), exp[t.ID].Format("2006-01-02")})
			}
			return nil
		})
		e.table("TRANCHE\tLEVEL\tSUBNET\tFLAGS\tNODES\tCA EXPIRES", rows)
		return nil
	}},

	"node list":       {usage: "", run: cmdNodeList},
	"node quarantine": {usage: "<node>", run: func(e *env, _ *flag.FlagSet, a []string) error { return setNodeStatus(e, a, model.NodeQuarantined) }},
	"node release":    {usage: "<node>", run: func(e *env, _ *flag.FlagSet, a []string) error { return setNodeStatus(e, a, model.NodeActive) }},
	"node disable":    {usage: "<node>", run: func(e *env, _ *flag.FlagSet, a []string) error { return setNodeStatus(e, a, model.NodeDisabled) }},
	"node enable":     {usage: "<node>", run: func(e *env, _ *flag.FlagSet, a []string) error { return setNodeStatus(e, a, model.NodeActive) }},
	"node delete": {usage: "<node>", run: func(e *env, _ *flag.FlagSet, a []string) error {
		if err := need(a, 1, "node delete <node>"); err != nil {
			return err
		}
		return e.update("node.delete", func(tx *store.Tx) error {
			n, err := nodeByName(tx, a[0])
			if err != nil {
				return err
			}
			e.printf("deleted %s\n", n.Name)
			if err := coord.RetireNode(tx, n); err != nil {
				return err
			}
			if _, ok := store.Get(tx, db.Relays, n.ID); ok {
				if err := store.Delete(tx, db.Relays, n.ID); err != nil {
					return err
				}
			}
			if _, ok := store.Get(tx, db.RelayUsage, n.ID); ok {
				if err := store.Delete(tx, db.RelayUsage, n.ID); err != nil {
					return err
				}
			}
			return store.Delete(tx, db.Nodes, n.ID)
		})
	}},
	"node rename": {usage: "<node> <new-name>", run: func(e *env, _ *flag.FlagSet, a []string) error {
		if err := need(a, 2, "node rename <node> <new-name>"); err != nil {
			return err
		}
		return e.update("node.rename", func(tx *store.Tx) error {
			n, err := nodeByName(tx, a[0])
			if err != nil {
				return err
			}
			// The rename owners make too (coord.RenameNode): the node's
			// certificates are revoked at once (finding #49).
			if _, err := coord.RenameNode(tx, n.ID, a[1]); err != nil {
				return err
			}
			e.printf("%s is now %s; it renews its certificate automatically\n", a[0], a[1])
			return nil
		})
	}},
	"node reauthorize": {
		usage: "<node> [-days N]   let the node's keys expire N days from now (default and most: its tranche's key lifetime)",
		flags: func(fs *flag.FlagSet) { fs.Int("days", 0, "") },
		run:   cmdNodeReauthorize,
	},
	"node restrict": {usage: "<node> [<target>,...|none]   narrow what the node may open connections to (self, user:NAME, group:NAME, node:NAME, tranche:NAME); no targets: show", run: func(e *env, _ *flag.FlagSet, a []string) error {
		if len(a) < 1 || len(a) > 2 {
			return errors.New("usage: node restrict <node> [<target>,...|none]")
		}
		show := func(r store.Reader, n model.Node) {
			if names := coord.RestrictScopeNames(r, n.RestrictScope); len(names) > 0 {
				e.printf("%s opens connections only to: %s (and only where its owner's scope and its tranche allow)\n", n.Name, strings.Join(names, ", "))
			} else {
				e.printf("%s has no restriction beyond its owner's scope and its tranche\n", n.Name)
			}
		}
		if len(a) == 1 {
			return e.c.Store.View(func(v *store.View) error {
				n, err := nodeByName(v, a[0])
				if err == nil {
					show(v, n)
				}
				return err
			})
		}
		return e.update("node.restrict", func(tx *store.Tx) error {
			n, err := nodeByName(tx, a[0])
			if err != nil {
				return err
			}
			n.RestrictScope = ""
			if a[1] != "none" {
				if n.RestrictScope, err = coord.RestrictScopeFromNames(tx, strings.Split(a[1], ",")); err != nil {
					return err
				}
			}
			show(tx, n)
			return store.Put(tx, db.Nodes, n)
		})
	}},
	"node exit": {usage: "<node> [<user>,...|off]   make the node an exit node for these users' nodes (Linux nodes only); no users: show", run: func(e *env, _ *flag.FlagSet, a []string) error {
		if len(a) < 1 || len(a) > 2 {
			return errors.New("usage: node exit <node> [<user>,...|off]")
		}
		show := func(r store.Reader, n model.Node) {
			var names []string
			for _, id := range n.ExitUsers {
				if u, ok := store.Get(r, db.Users, id); ok {
					names = append(names, u.Username)
				}
			}
			if len(names) == 0 {
				e.printf("%s is not an exit node\n", n.Name)
				return
			}
			e.printf("%s is an exit node for the nodes of: %s (they turn it on with subspace exit %s)\n", n.Name, strings.Join(names, ", "), n.Name)
		}
		if len(a) == 1 {
			return e.c.Store.View(func(v *store.View) error {
				n, err := nodeByName(v, a[0])
				if err == nil {
					show(v, n)
				}
				return err
			})
		}
		return e.update("node.exit", func(tx *store.Tx) error {
			n, err := nodeByName(tx, a[0])
			if err != nil {
				return err
			}
			n.ExitUsers = nil
			if a[1] != "off" {
				if n.OS != "" && n.OS != "linux" {
					return fmt.Errorf("%s runs %s: only a Linux node can be an exit node", n.Name, n.OS)
				}
				for _, name := range strings.Split(a[1], ",") {
					u, err := userByName(tx, name)
					if err != nil {
						return err
					}
					if u.Role() == model.RoleService {
						return fmt.Errorf("%s is a service account: its nodes don't browse the internet", u.Username)
					}
					if !slices.Contains(n.ExitUsers, u.ID) {
						n.ExitUsers = append(n.ExitUsers, u.ID)
					}
				}
			}
			show(tx, n)
			return store.Put(tx, db.Nodes, n)
		})
	}},
	"node transfer": {usage: "<node> <username>", run: func(e *env, _ *flag.FlagSet, a []string) error {
		if err := need(a, 2, "node transfer <node> <username>"); err != nil {
			return err
		}
		return e.update("node.transfer", func(tx *store.Tx) error {
			n, err := nodeByName(tx, a[0])
			if err != nil {
				return err
			}
			u, err := userByName(tx, a[1])
			if err != nil {
				return err
			}
			if n.OwnerUserID != u.ID {
				// Its certificates name the old owner: revoke them; the
				// node renews into the new identity.
				n.RetireCerts(tx.Now(), tx.Now().Add(ca.LeafLifetime))
			}
			n.OwnerUserID = u.ID
			return store.Put(tx, db.Nodes, n)
		})
	}},
	"node demote": {usage: "<node> <tranche> [-force]   move toward less trusted (immediate)", flags: func(fs *flag.FlagSet) { fs.Bool("force", false, "") }, run: func(e *env, fs *flag.FlagSet, a []string) error {
		if err := need(a, 2, "node demote <node> <tranche> [-force]"); err != nil {
			return err
		}
		force := fs.Lookup("force").Value.(flag.Getter).Get().(bool)
		return e.update("node.demote", func(tx *store.Tx) error {
			n, err := nodeByName(tx, a[0])
			if err != nil {
				return err
			}
			t, err := trancheByName(tx, a[1])
			if err != nil {
				return err
			}
			// The node keeps its name, and may answer for another record's
			// short name from its new zone than from the one it is in.
			old, _ := store.Get(tx, db.Tranches, n.TrancheID)
			hid := db.HiddenRecords(tx, n.ID, old, n.Name)
			hides := slices.DeleteFunc(db.HiddenRecords(tx, n.ID, t, n.Name), func(rec string) bool { return slices.Contains(hid, rec) })
			if len(hides) > 0 && !force {
				return fmt.Errorf("in %s the node would answer for the short name of the dns record %s, on the nodes that reach it: rename the node first (master node rename), or move it all the same with -force", t.Name, strings.Join(hides, ", "))
			}
			ip, err := coord.AllocIP4(tx, t)
			if err != nil {
				return err
			}
			if n.TrancheID != t.ID {
				// Certificates from the old tranche are revoked at once,
				// not left valid until they expire.
				n.RetireCerts(tx.Now(), tx.Now().Add(ca.LeafLifetime))
			}
			// The address it leaves is given to no other node for a while.
			coord.HoldIP4(&n, tx.Now())
			n.TrancheID, n.MeshIP4, n.MeshIP6 = t.ID, ip, netip.Addr{}
			e.printf("%s moved to %s with address %v; it renews its certificate automatically\n", n.Name, t.Name, ip)
			for _, rec := range hides {
				e.printf("  note: it now answers for the short name of the dns record %s on the nodes that reach it: use the full name, or rename the node\n", rec)
			}
			return store.Put(tx, db.Nodes, n)
		})
	}},

	"pinhole add": {
		usage: "<from-node|tranche:NAME> <to-node> <ports> -reason TEXT [-expires 30d]",
		flags: func(fs *flag.FlagSet) {
			fs.String("reason", "", "")
			fs.String("expires", "30d", "")
		},
		run: func(e *env, fs *flag.FlagSet, a []string) error {
			if err := need(a, 3, "pinhole add <from> <to-node> <ports> -reason TEXT"); err != nil {
				return err
			}
			life, err := parseDays(fs.Lookup("expires").Value.String())
			if err != nil {
				return err
			}
			ports, err := coord.ParsePorts([]string{a[2]})
			if err != nil {
				return err
			}
			return e.update("pinhole.add", func(tx *store.Tx) error {
				p := model.Pinhole{ID: db.NewID(), Ports: ports, Reason: fs.Lookup("reason").Value.String(),
					CreatedAt: tx.Now(), ExpiresAt: tx.Now().Add(life)}
				if t, ok := strings.CutPrefix(a[0], "tranche:"); ok {
					tr, err := trancheByName(tx, t)
					if err != nil {
						return err
					}
					p.FromTrancheID = tr.ID
				} else {
					n, err := nodeByName(tx, a[0])
					if err != nil {
						return err
					}
					p.FromNodeID = n.ID
				}
				to, err := nodeByName(tx, a[1])
				if err != nil {
					return err
				}
				p.ToNodeID = to.ID
				p.CreatedBy, err = hostUserID(tx)
				if err != nil {
					return err
				}
				e.printf("pinhole %s: %s -> %s %s until %s\n", p.ID[:8], a[0], a[1], coord.FormatPorts(ports), p.ExpiresAt.Format(time.RFC3339))
				return store.Insert(tx, db.Pinholes, p)
			})
		},
	},
	"pinhole list": {usage: "", run: func(e *env, _ *flag.FlagSet, _ []string) error {
		var rows [][]string
		e.c.Store.View(func(v *store.View) error {
			for _, p := range store.List(v, db.Pinholes) {
				from := p.FromNodeID
				if n, ok := store.Get(v, db.Nodes, p.FromNodeID); ok {
					from = n.Name
				} else if t, ok := store.Get(v, db.Tranches, p.FromTrancheID); ok {
					from = "tranche:" + t.Name
				}
				to, _ := store.Get(v, db.Nodes, p.ToNodeID)
				rows = append(rows, []string{p.ID[:8], from, to.Name, coord.FormatPorts(p.Ports), p.ExpiresAt.Format("2006-01-02"), p.Reason})
			}
			return nil
		})
		e.table("ID\tFROM\tTO\tPORTS\tEXPIRES\tREASON", rows)
		return nil
	}},
	"pinhole revoke": {usage: "<id-prefix>", run: func(e *env, _ *flag.FlagSet, a []string) error {
		if err := need(a, 1, "pinhole revoke <id-prefix>"); err != nil {
			return err
		}
		return e.update("pinhole.revoke", func(tx *store.Tx) error {
			ps := store.Filter(tx, db.Pinholes, func(p *model.Pinhole) bool { return strings.HasPrefix(p.ID, a[0]) })
			if len(ps) != 1 {
				return fmt.Errorf("%q matches %d pinholes", a[0], len(ps))
			}
			return store.Delete(tx, db.Pinholes, ps[0].ID)
		})
	}},

	"policy show": {usage: "", run: func(e *env, _ *flag.FlagSet, _ []string) error {
		var np coord.NamedPolicy
		e.c.Store.View(func(v *store.View) error {
			p, _ := store.Get(v, db.Policies, db.PolicyID)
			np = coord.PolicyToNamed(v, p.Policy)
			return nil
		})
		b, _ := json.MarshalIndent(np, "", "  ")
		e.printf("%s\n", b)
		return nil
	}},
	"policy set": {
		usage: "<file.json> [-moved]   (a file holding one JSON policy, entities by name, e.g. {\"rules\":[{\"from\":\"*\",\"to\":\"self\",\"ports\":[\"*\"]}]}; -moved: a node name means the node that has it now, whichever had it when the policy was last set)",
		flags: func(fs *flag.FlagSet) { fs.Bool("moved", false, "") },
		run:   cmdPolicySet,
	},
	"policy test": {usage: "<from-node> <to-node> <tcp/PORT|udp/PORT>", run: func(e *env, _ *flag.FlagSet, a []string) error {
		if err := need(a, 3, "policy test <from-node> <to-node> tcp/22"); err != nil {
			return err
		}
		ports, err := coord.ParsePorts([]string{a[2]})
		if err != nil || len(ports) != 1 || ports[0].From != ports[0].To {
			return errors.New("give one port, e.g. tcp/22")
		}
		return e.c.Store.View(func(v *store.View) error {
			src, err := nodeByName(v, a[0])
			if err != nil {
				return err
			}
			dst, err := nodeByName(v, a[1])
			if err != nil {
				return err
			}
			d := coord.Snapshot(v, e.c.Now()).Check(&src, &dst, ports[0].Proto, ports[0].From)
			verdict := "DENY"
			if d.Allow {
				verdict = "ALLOW"
			}
			e.printf("%s %s -> %s %s (step: %s)\n  %s\n", verdict, a[0], a[1], a[2], d.Step, d.Reason)
			return nil
		})
	}},

	"audit": {
		usage: "[-n 30] [-user NAME]",
		flags: func(fs *flag.FlagSet) {
			fs.Int("n", 30, "")
			fs.String("user", "", "")
		},
		run: func(e *env, fs *flag.FlagSet, _ []string) error {
			n := fs.Lookup("n").Value.(flag.Getter).Get().(int)
			who := fs.Lookup("user").Value.String()
			var rows [][]string
			names := map[string]string{}
			var keys keyLabelMap
			e.c.Store.View(func(v *store.View) error {
				for _, u := range store.List(v, db.Users) {
					names[u.ID] = u.Username
				}
				keys = keyLabels(v)
				return nil
			})
			// Newest first, from the audit journal (older rotated
			// segments are read only when -n reaches them).
			err := store.ReadJournal(e.c.Store, store.Audit, 0, func(a store.AuditEntry) bool {
				if len(rows) >= n {
					return false
				}
				actor := a.Actor.Host
				if a.Actor.UserID != "" {
					actor = names[a.Actor.UserID] + "/" + a.Actor.AuthClass
					if a.Actor.Host != "" {
						actor += " via " + a.Actor.Host
					}
				}
				if who != "" && !strings.HasPrefix(actor, who+"/") {
					return true
				}
				var targets []string
				for _, c := range a.Changes {
					targets = append(targets, c.Table)
				}
				rows = append(rows, []string{a.Time.Format("2006-01-02 15:04:05"), actor, keys.of(a.Actor.CredentialID), a.Action, strings.Join(targets, ",")})
				return true
			})
			if err != nil {
				return err
			}
			e.table("TIME (UTC)\tACTOR\tKEY\tACTION\tCHANGED", rows)
			return nil
		},
	},
	"ca status": {usage: "", run: func(e *env, _ *flag.FlagSet, _ []string) error {
		root, _ := e.c.CA.Root()
		e.printf("root CA: %s, expires %s, constrained to %v (excluded %v)\n", root.Subject.CommonName, root.NotAfter.Format("2006-01-02"), root.PermittedDNSDomains, root.ExcludedDNSDomains)
		if len(root.PermittedIPRanges)+len(root.ExcludedIPRanges) > 0 {
			e.printf("root CA IP constraints: permitted %v, excluded %v\n", root.PermittedIPRanges, root.ExcludedIPRanges)
		} else {
			e.printf("root CA IP constraints: none (made before they existed; intermediates refuse IP SANs)\n")
		}
		exp := e.c.CA.IntermediateExpiry()
		var rows [][]string
		e.c.Store.View(func(v *store.View) error {
			for _, t := range store.List(v, db.Tranches) {
				left := time.Until(exp[t.ID]).Round(time.Hour)
				state := "ok"
				if left < ca.RotateBefore {
					state = "rotation due"
				}
				rows = append(rows, []string{t.Name, exp[t.ID].Format("2006-01-02 15:04"), left.String(), state})
			}
			return nil
		})
		e.table("TRANCHE\tINTERMEDIATE EXPIRES\tLEFT\tSTATE", rows)
		return nil
	}},
	"route add": {
		usage: "<label> -to NODE:PORT [-https] -access public|user|mesh [-users a,b] [-groups g] -paths /p,/q [-methods GET,POST] [-body-limit 1048576] [-rate 10/s] [-jail 20/10m] [-cross-origin] [-compress] [-review 180d] [-gate-node NODE]   -compress is only for a route that gives everyone the same bytes, not for pages behind a sign-in of their own",
		flags: func(fs *flag.FlagSet) {
			for _, f := range []string{"to", "access", "users", "groups", "paths", "methods", "rate", "jail", "gate-node"} {
				fs.String(f, "", "")
			}
			fs.Bool("https", false, "")
			fs.Bool("cross-origin", false, "")
			fs.Bool("compress", false, "")
			fs.Int64("body-limit", 1<<20, "")
			fs.String("review", "180d", "")
		},
		run: func(e *env, fs *flag.FlagSet, a []string) error {
			if err := need(a, 1, "route add <label> -to NODE:PORT -access ... -paths ..."); err != nil {
				return err
			}
			get := func(n string) string { return fs.Lookup(n).Value.String() }
			split := func(v string) []string {
				if v == "" {
					return nil
				}
				return strings.Split(v, ",")
			}
			review, err := parseDays(get("review"))
			if err != nil {
				return err
			}
			node, portStr, ok := strings.Cut(get("to"), ":")
			var port int
			if _, err := fmt.Sscan(portStr, &port); !ok || err != nil || port < 1 || port > 65535 {
				return errors.New("-to must be NODE:PORT")
			}
			// midway proxies HTTP; a route to SSH would make the gate an
			// SSH client of the target, which it must never be (spec §3e).
			if port == 22 {
				return errors.New("a route can't target port 22: routes carry HTTP, not SSH")
			}
			return e.update("route.add", func(tx *store.Tx) error {
				target, err := nodeByName(tx, node)
				if err != nil {
					return err
				}
				creator, err := hostUserID(tx)
				if err != nil {
					return err
				}
				flagOn := func(n string) bool { return fs.Lookup(n).Value.(flag.Getter).Get().(bool) }
				rt := model.Route{ID: db.NewID(), Host: a[0], TargetNodeID: target.ID, TargetPort: uint16(port), UpstreamScheme: "http",
					Access: get("access"), Paths: split(get("paths")), Methods: split(strings.ToUpper(get("methods"))),
					BodyLimit: fs.Lookup("body-limit").Value.(flag.Getter).Get().(int64), Rate: get("rate"), Jail: get("jail"),
					CrossOrigin: flagOn("cross-origin"), Compress: flagOn("compress"),
					ReviewAt: tx.Now().Add(review), CreatedBy: creator, CreatedAt: tx.Now(), Status: model.RouteActive}
				if flagOn("https") {
					rt.UpstreamScheme = "https"
				}
				for _, un := range split(get("users")) {
					u, err := userByName(tx, un)
					if err != nil {
						return err
					}
					rt.AllowedUsers = append(rt.AllowedUsers, u.ID)
				}
				for _, gn := range split(get("groups")) {
					var found bool
					for _, g := range store.List(tx, db.Groups) {
						if g.Name == gn {
							rt.AllowedGroups, found = append(rt.AllowedGroups, g.ID), true
						}
					}
					if !found {
						return fmt.Errorf("no group %q", gn)
					}
				}
				if gn := get("gate-node"); gn != "" {
					g, err := nodeByName(tx, gn)
					if err != nil {
						return err
					}
					rt.GateNodeID = g.ID
				} else {
					var gates []model.Tranche
					for _, t := range store.List(tx, db.Tranches) {
						if t.Gate {
							gates = append(gates, t)
						}
					}
					if len(gates) != 1 {
						return fmt.Errorf("found %d gate tranches; pick one with -gate-node", len(gates))
					}
					rt.GateTrancheID = gates[0].ID
				}
				e.printf("route https://%s.%s -> %s:%d (%s), review by %s\n", rt.Host, e.c.Deploy.GateDomain, target.Name, port, rt.Access, rt.ReviewAt.Format(time.DateOnly))
				return store.Insert(tx, db.Routes, rt)
			})
		},
	},
	"route list": {usage: "", run: func(e *env, _ *flag.FlagSet, _ []string) error {
		var rows [][]string
		e.c.Store.View(func(v *store.View) error {
			for _, r := range store.List(v, db.Routes) {
				t, _ := store.Get(v, db.Nodes, r.TargetNodeID)
				status := r.Status
				if r.Status == model.RouteActive && r.CheckRules() != nil {
					status = "not served (rules; see status)"
				}
				rows = append(rows, []string{r.Host + "." + e.c.Deploy.GateDomain, fmt.Sprintf("%s:%d", t.Name, r.TargetPort), r.Access, strings.Join(r.Paths, ","), routeRules(r), status, r.ReviewAt.Format(time.DateOnly)})
			}
			return nil
		})
		e.table("ROUTE\tTARGET\tACCESS\tPATHS\tRULES\tSTATUS\tREVIEW BY", rows)
		return nil
	}},
	"route edit": {
		usage: "<label> [-paths /p,/q] [-methods GET,POST] [-body-limit N] [-rate 10/s] [-jail 20/10m] [-cross-origin=true|false] [-compress=true|false]   change the rules given; \"\" for a default; -compress as for route add",
		flags: func(fs *flag.FlagSet) {
			for _, f := range []string{"paths", "methods", "rate", "jail"} {
				fs.String(f, "", "")
			}
			fs.Bool("cross-origin", false, "")
			fs.Bool("compress", false, "")
			fs.Int64("body-limit", 1<<20, "")
		},
		run: cmdRouteEdit,
	},
	"route disable": {usage: "<label>", run: func(e *env, _ *flag.FlagSet, a []string) error { return setRoute(e, a, "disable") }},
	"route enable":  {usage: "<label>", run: func(e *env, _ *flag.FlagSet, a []string) error { return setRoute(e, a, "enable") }},
	"route renew":   {usage: "<label>   push the review date 180 days out (a fresh decision)", run: func(e *env, _ *flag.FlagSet, a []string) error { return setRoute(e, a, "renew") }},
	"route delete":  {usage: "<label>", run: func(e *env, _ *flag.FlagSet, a []string) error { return setRoute(e, a, "delete") }},
	"release list": {usage: "   published client releases (the one nodes are offered is marked)", run: func(e *env, _ *flag.FlagSet, _ []string) error {
		versions, current := e.c.Releases()
		var rows [][]string
		for _, v := range versions {
			mark := ""
			if v == current {
				mark = "current"
			}
			rows = append(rows, []string{v, mark})
		}
		e.table("VERSION\tOFFERED", rows)
		return nil
	}},
	"release publish": {usage: "<dir>   verify a signed release (both signatures, every hash) and offer it to nodes", run: func(e *env, _ *flag.FlagSet, a []string) error {
		if err := need(a, 1, "release publish <dir>"); err != nil {
			return err
		}
		m, err := e.c.PublishRelease(a[0])
		if err != nil {
			return err
		}
		var plats []string
		for _, f := range m.Files {
			plats = append(plats, f.OS+"/"+f.Arch)
		}
		e.printf("published %s (%s); nodes are now offered it\n", m.Version, strings.Join(plats, ", "))
		return nil
	}},
	"release offer": {usage: "<version>   offer an already published release (nodes never install a lower version)", run: func(e *env, _ *flag.FlagSet, a []string) error {
		if err := need(a, 1, "release offer <version>"); err != nil {
			return err
		}
		if err := e.c.SetCurrentRelease(a[0]); err != nil {
			return err
		}
		e.printf("nodes are now offered %s\n", a[0])
		return nil
	}},
	"backup": {
		usage: "[-dir DIR] [-keep N]   encrypted snapshot (KEK-sealed; the KEK itself is never included); keeps the newest N backups in DIR (default 30, 0: all)",
		flags: func(fs *flag.FlagSet) { fs.String("dir", "", ""); fs.Int("keep", defaultBackupsKept, "") },
		run: func(e *env, fs *flag.FlagSet, _ []string) error {
			dir := fs.Lookup("dir").Value.String()
			if dir == "" {
				dir = e.c.BackupDir
			}
			keep, err := strconv.Atoi(fs.Lookup("keep").Value.String())
			if err != nil || keep < 0 {
				return errors.New("-keep takes a number of backups, 0 for all")
			}
			data, info, err := e.c.Store.Backup()
			if err != nil {
				return err
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			// Named after the snapshot inside (its time and sequence), which
			// the file also carries sealed: restore -newer-than compares them.
			name := filepath.Join(dir, fmt.Sprintf("master-%s-seq%d.ssbk", info.Time.UTC().Format("20060102T150405Z"), info.Seq))
			data = e.c.KEK.SealBackup(data, info.Seq, info.Time)
			if err := roomFor(dir, len(data)); err != nil {
				return err
			}
			if err := store.WriteFile(name, data); err != nil {
				return err
			}
			// The output is the file's path and nothing else: the installed
			// backup unit passes all of it to the upload hook as one path.
			e.printf("%s\n", name)
			// Each backup is a new file of up to 64 MiB of journal plus the
			// state; kept forever, they fill the volume the store commits to
			// (finding #123). The upload hook has its own copy of each. What
			// pruning did goes to the server's log, not to the output.
			if removed, err := pruneBackups(dir, keep); err != nil {
				e.c.Log.Warn("could not remove older backups", "dir", dir, "err", err)
			} else if removed > 0 {
				e.c.Log.Info("removed older backups", "removed", removed, "kept", keep)
			}
			return nil
		},
	},
	"ca rotate": {usage: "   rotate intermediates that are due now (normally automatic)", run: func(e *env, _ *flag.FlagSet, _ []string) error {
		r, err := e.c.RotateIntermediates(e.actor())
		if err != nil {
			return err
		}
		e.printf("rotated: %v\n", r)
		return nil
	}},
}

// defaultBackupsKept is how many local backups `master backup` leaves
// in its directory: a month of the daily ones.
const defaultBackupsKept = 30

// roomFor reports why a backup of n bytes should not be written to dir: as
// much again has to stay free, because the store commits to the same disk,
// and a commit that finds it full stops all of them until a restart.
func roomFor(dir string, n int) error {
	free, err := freeSpace(dir)
	if err != nil || free >= 2*uint64(n) {
		return nil // (without an answer, the write itself tells)
	}
	const kib = 1 << 10
	return fmt.Errorf("no room for a backup in %s: it takes %d KiB, and as much again has to stay free for the store, but %d KiB are free: "+
		"remove what isn't needed there, or give another -dir", dir, n/kib, free/kib)
}

// freeSpace is what a file in dir may still take (a variable for tests).
var freeSpace = func(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return spaceLeft(st)
}

// spaceLeft is what st says is free. Some file systems have no size to tell (a
// tmpfs without a limit, some FUSE mounts): 0 blocks in all is no full disk.
func spaceLeft(st syscall.Statfs_t) (uint64, error) {
	if st.Blocks == 0 {
		return 0, errors.New("the file system doesn't say how much room it has")
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

// pruneBackups removes all but the newest keep backup files in dir (0
// keeps all) and reports how many it removed. Only files named as the
// backup command names them are touched; the names carry the snapshot's UTC
// time, so the newest sort last. What a backup that was killed left of its
// file goes too, a day later.
func pruneBackups(dir string, keep int) (int, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	for _, ent := range ents {
		if fi, err := ent.Info(); err == nil && fi.Mode().IsRegular() && strings.HasPrefix(ent.Name(), ".tmp-master-") && time.Since(fi.ModTime()) > 24*time.Hour {
			os.Remove(filepath.Join(dir, ent.Name()))
		}
	}
	if keep <= 0 {
		return 0, nil
	}
	var names []string
	for _, ent := range ents {
		if n := ent.Name(); ent.Type().IsRegular() && strings.HasPrefix(n, "master-") && strings.HasSuffix(n, ".ssbk") {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	removed := 0
	for len(names) > keep {
		if err := os.Remove(filepath.Join(dir, names[0])); err != nil {
			return removed, err
		}
		names, removed = names[1:], removed+1
	}
	return removed, nil
}

func registerLink(e *env, username string, ttl time.Duration, adminOnly bool) error {
	if adminOnly {
		var ok bool
		e.c.Store.View(func(v *store.View) error {
			u, err := userByName(v, username)
			ok = err == nil && u.AtLeast(model.RoleAdmin)
			return nil
		})
		if !ok {
			return fmt.Errorf("%q is not an admin", username)
		}
	}
	link, exp, err := e.c.Auth.NewRegistrationLink(e.actor(), username, ttl)
	if err != nil {
		return err
	}
	e.printf("Registration link for %s (valid until %s, works once):\n\n  %s\n", username, exp.Format(time.RFC3339), link)
	// Say now what the link's page would say after a touch.
	var needs bool
	var mode string
	e.c.Store.View(func(v *store.View) error {
		u, err := userByName(v, username)
		needs, mode = err == nil && u.AtLeast(model.RoleAdmin), db.HardwareKeys(v)
		return nil
	})
	switch {
	case !needs:
	case mode != db.HardwareKeysEnforce:
		e.printf("\n%s is a superadmin or admin, and hardware keys are NOT enforced: any key that verifies them registers (master status).\n", username)
	case e.offline:
		e.printf("\n%s must register a hardware key of an approved model (hardware_keys = enforce).\n", username)
	case !e.c.Auth.CanAttest():
		e.printf("\nWARNING: %s must register a hardware key (hardware_keys = enforce), and this server has no attestation roots or no approved models: the link can't be used until it has both (docs/operations.md, Hardware keys).\n", username)
	default:
		e.printf("\n%s must register a hardware key of an approved model (hardware_keys = enforce).\n", username)
	}
	return nil
}

func setUserStatus(e *env, a []string, status string) error {
	if err := need(a, 1, "user suspend|resume <username>"); err != nil {
		return err
	}
	return e.update("user."+status, func(tx *store.Tx) error {
		u, err := userByName(tx, a[0])
		if err != nil {
			return err
		}
		u.Status = status
		if status == model.UserSuspended {
			// Their sessions and unused registration links end here, for
			// good: resuming the user must not revive them (finding #67).
			if err := auth.EndUserAccess(tx, u.ID); err != nil {
				return err
			}
		}
		return store.Put(tx, db.Users, u)
	})
}

func setNodeStatus(e *env, a []string, status string) error {
	if err := need(a, 1, "node <action> <node>"); err != nil {
		return err
	}
	return e.update("node.status."+status, func(tx *store.Tx) error {
		n, err := nodeByName(tx, a[0])
		if err != nil {
			return err
		}
		n.Status = status
		e.printf("%s is now %s\n", n.Name, status)
		return store.Put(tx, db.Nodes, n)
	})
}

// hostUserID picks the record creator for host-shell changes: the first
// admin (records need a user; the audit row names the host actor).
func hostUserID(r store.Reader) (string, error) {
	for _, u := range store.List(r, db.Users) {
		if u.AtLeast(model.RoleAdmin) {
			return u.ID, nil
		}
	}
	return "", errors.New("no admin user")
}

// maxDays is the longest time a command takes in days, a hundred years. A
// time.Duration ends at 292, and past that wraps around to any length.
const maxDays = 36500

func parseDays(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		var n int
		if _, err := fmt.Sscan(d, &n); err != nil || n <= 0 || n > maxDays {
			return 0, fmt.Errorf("bad duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// cmdPolicySet stores the policy in a file, which names nodes: names their
// owners can change, while the stored policy means the nodes themselves. A
// name that has passed to another node since the policy was last set would
// quietly move its rule there (the file is the same one as last time), so
// that is refused unless -moved says it is meant. Nodes the policy names
// for the first time are listed, for the same reason.
func cmdPolicySet(e *env, fs *flag.FlagSet, a []string) error {
	if err := need(a, 1, "policy set <file.json> [-moved]"); err != nil {
		return err
	}
	np, err := coord.ParseNamedPolicy([]byte(a[0]))
	if err != nil {
		return err
	}
	return e.update("policy.set", func(tx *store.Tx) error {
		p, err := coord.PolicyFromNamed(tx, np)
		if err != nil {
			return err
		}
		old, _ := store.Get(tx, db.Policies, db.PolicyID)
		if !fs.Lookup("moved").Value.(flag.Getter).Get().(bool) {
			if err := coord.CheckNamesNotMoved(tx, old, p); err != nil {
				return fmt.Errorf("%w. If every name in the file is the one its node has now, as policy show prints them, run it again with -moved", err)
			}
		}
		e.printf("policy updated: %d rules\n", len(p.Rules))
		for _, n := range coord.NodesNewInPolicy(tx, old.Policy, p) {
			e.printf("  node:%s is new in it: %s, %v\n", n.Name, coord.NodeWhose(tx, n), n.MeshIP4)
		}
		return store.Put(tx, db.Policies, db.NewPolicyRow(tx, p))
	})
}

func cmdStatus(e *env, _ *flag.FlagSet, _ []string) error {
	st := e.c.Auth.SunsetStatus()
	for _, p := range e.c.Health() {
		e.printf("UNHEALTHY: %s\n", p)
	}
	e.printf("store seq %d\n", e.c.Store.Seq())
	if h := e.c.Store.Health(); !h.OK() {
		e.printf("  STORE %s\n", h)
	}
	e.printf("classical-auth sunset: last day %s UTC (cutoff %s)", st.Sunset, st.Cutoff.Format(time.RFC3339))
	if st.Defaulted {
		e.printf(" [default]")
	}
	if st.Passed {
		e.printf("\n  PASSED: only post-quantum credentials are accepted\n")
	} else {
		e.printf("\n  %d days left\n", st.DaysLeft)
	}
	e.printf("  users without a PQ credential: %d %v\n  every admin has a PQ credential: %v\n", len(st.UsersWithoutPQ), st.UsersWithoutPQ, st.AllAdminsReady)
	if st.LockoutRisk {
		e.printf("  CRITICAL: admins without PQ credentials will be locked out at the cutoff\n")
	}
	keyRuleStatus(e)
	exp := e.c.CA.IntermediateExpiry()
	soonest := time.Time{}
	for _, t := range exp {
		if soonest.IsZero() || t.Before(soonest) {
			soonest = t
		}
	}
	if !soonest.IsZero() {
		e.printf("next intermediate expiry: %s\n", soonest.Format("2006-01-02"))
	}
	// Finding #37 is closed only with -withhold-from-old-clients; say what
	// still stands in its way. With no server running, whether the flag is
	// on is in the service's command line, not in the store.
	if e.offline {
		old := e.c.OldClients()
		e.printf("-withhold-from-old-clients: unknown, no server is running (it is a flag of master serve); ")
		if len(old) > 0 {
			e.printf("%d nodes report a client older than v0.5.8: %s\n", len(old), strings.Join(old, ", "))
		} else {
			e.printf("no node reports a client older than v0.5.8\n")
		}
	} else if !e.c.WithholdFromOldClients {
		if old := e.c.OldClients(); len(old) > 0 {
			e.printf("-withhold-from-old-clients is off; %d nodes report a client older than v0.5.8: %s\n", len(old), strings.Join(old, ", "))
		} else {
			e.printf("-withhold-from-old-clients is off, and no node reports a client older than v0.5.8: turn it on (docs/operations.md, Compatibility switches)\n")
		}
	}
	e.c.Store.View(func(v *store.View) error {
		now := e.c.Now()
		for _, r := range store.List(v, db.Routes) {
			if r.Status == model.RouteActive && r.ReviewAt.Sub(now) < 30*24*time.Hour {
				e.printf("route %s review due %s\n", r.Host, r.ReviewAt.Format("2006-01-02"))
			}
			if err := r.CheckRules(); r.Status == model.RouteActive && err != nil {
				e.printf("route %s is NOT SERVED: %v (correct it with: master route edit %s ...)\n", r.Host, err, r.Host)
			}
		}
		for _, rec := range store.List(v, db.DNSRecords) {
			for _, n := range db.NodesHidingRecord(v, &rec) {
				e.printf("dns record %s: %s\n", rec.Name, hiddenText(v, &rec, n))
			}
		}
		// Node keys about to expire, relays included: at the instant the
		// node is out of the mesh (a relay out of every map) until it is
		// re-authorized.
		for _, n := range store.List(v, db.Nodes) {
			note := keyExpiry(n.KeyExpiresAt, now)
			if note == "" || n.Status != model.NodeActive {
				continue
			}
			t, _ := store.Get(v, db.Tranches, n.TrancheID)
			if note == "EXPIRED" {
				e.printf("node %s (%s): keys EXPIRED on %s; it is out of the mesh until: master node reauthorize %s\n", n.Name, t.Name, n.KeyExpiresAt.Format("2006-01-02"), n.Name)
			} else {
				e.printf("node %s (%s): keys expire %s, %s: master node reauthorize %s\n", n.Name, t.Name, n.KeyExpiresAt.Format("2006-01-02"), note, n.Name)
			}
		}
		e.printf("%d users, %d tranches, %d nodes\n", len(store.List(v, db.Users)), len(store.List(v, db.Tranches)), len(store.List(v, db.Nodes)))
		return nil
	})
	return nil
}

// cmdNodeReauthorize extends a node's key expiry. Keys expire 90 or 180
// days after enrollment, and until this command nothing could move the
// date: at the instant, the node dropped out of the mesh and could only be
// deleted and enrolled again (finding #94).
func cmdNodeReauthorize(e *env, fs *flag.FlagSet, a []string) error {
	if err := need(a, 1, "node reauthorize <node> [-days N]"); err != nil {
		return err
	}
	days := fs.Lookup("days").Value.(flag.Getter).Get().(int)
	return e.update("node.reauthorize", func(tx *store.Tx) error {
		n, err := nodeByName(tx, a[0])
		if err != nil {
			return err
		}
		t, _ := store.Get(tx, db.Tranches, n.TrancheID)
		most := coord.KeyLifetime(t)
		life := most
		if days != 0 {
			if life = time.Duration(days) * 24 * time.Hour; days < 0 || days > maxDays || life > most {
				return fmt.Errorf("-days must be 1 to %d for a node in tranche %s", int(most/(24*time.Hour)), t.Name)
			}
		}
		was := n.KeyExpiresAt
		n.KeyExpiresAt = tx.Now().Add(life)
		e.printf("%s: keys now expire %s (was %s)\n", n.Name, n.KeyExpiresAt.Format("2006-01-02"), was.Format("2006-01-02"))
		if n.Status != model.NodeActive {
			e.printf("  note: the node is %s\n", n.Status)
		}
		// A node whose keys had expired couldn't renew its certificate
		// either. Within the grace it comes back by itself; past it, only
		// a new enrollment brings it back.
		if end := n.CertNotAfter; !end.IsZero() && tx.Now().After(end.Add(model.RenewGrace)) {
			e.printf("  note: its certificate expired on %s, more than %d days ago: it can't renew any more; delete the node and enroll it again\n",
				end.Format("2006-01-02"), int(model.RenewGrace/(24*time.Hour)))
		} else if !end.IsZero() && tx.Now().After(end) {
			e.printf("  its certificate expired on %s; it renews by itself when it next reaches the coordinator\n", end.Format("2006-01-02"))
		}
		return store.Put(tx, db.Nodes, n)
	})
}

// keyExpiry describes how close a node's key expiry is: "" while it is
// more than 30 days away, then a note that gets louder at 7 days and at 1.
func keyExpiry(exp, now time.Time) string {
	left := exp.Sub(now)
	switch {
	case left <= 0:
		return "EXPIRED"
	case left <= 24*time.Hour:
		return fmt.Sprintf("%d hours left!!", int(left/time.Hour))
	case left <= 7*24*time.Hour:
		return fmt.Sprintf("%d days left!", int(left/(24*time.Hour)))
	case left <= 30*24*time.Hour:
		return fmt.Sprintf("%d days left", int(left/(24*time.Hour)))
	}
	return ""
}

func cmdNodeList(e *env, _ *flag.FlagSet, _ []string) error {
	seen := e.c.LastSeen()
	nat := e.c.NAT()
	clients := e.c.ClientVersions()
	now := e.c.Now()
	var rows [][]string
	e.c.Store.View(func(v *store.View) error {
		keys := keyLabels(v)
		relaySeen := e.c.RelayUsages(v)
		for _, n := range store.List(v, db.Nodes) {
			t, _ := store.Get(v, db.Tranches, n.TrancheID)
			u, _ := store.Get(v, db.Users, n.OwnerUserID)
			last := keys.of(n.LastCredentialID)
			if last != "-" {
				last += " " + ago(n.LastCredentialAt, now)
			}
			addr, natType, lastSeen := "-", "-", seen[n.ID]
			if n.MeshIP4.IsValid() {
				addr = n.MeshIP4.String()
			}
			// What the node's client last said it is (relays say nothing;
			// "-" also for a node not heard from since the server started).
			client := clients[n.ID]
			if client == "" {
				client = "-"
			}
			if ni := nat[n.ID]; ni.NAT != "" {
				natType = ni.NAT
			}
			if t.Relay {
				lastSeen = relaySeen[n.ID].LastSeen
			}
			expires := n.KeyExpiresAt.Format("2006-01-02")
			if note := keyExpiry(n.KeyExpiresAt, now); note != "" {
				expires += " (" + note + ")"
			}
			rows = append(rows, []string{n.Name, t.Name, addr, u.Username, n.Status, n.OS + "/" + n.Arch, client, natType, ago(lastSeen, now), expires,
				keys.of(n.EnrollCredentialID), last})
		}
		return nil
	})
	e.table("NODE\tTRANCHE\tADDRESS\tOWNER\tSTATUS\tOS\tCLIENT\tNAT\tLAST SEEN\tKEYS EXPIRE\tENROLLED WITH\tLAST KEY", rows)
	return nil
}

// routeRules summarizes a route's rules for route list.
func routeRules(r model.Route) string {
	var out []string
	if len(r.Methods) > 0 {
		out = append(out, strings.Join(r.Methods, "+"))
	}
	if r.Rate != "" {
		out = append(out, "rate "+r.Rate)
	}
	if r.Jail != "" {
		out = append(out, "jail "+r.Jail)
	}
	if r.CrossOrigin {
		out = append(out, "cross-origin")
	}
	if r.Compress {
		out = append(out, "compress")
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, " ")
}

func routeByLabel(r store.Reader, label string) (model.Route, error) {
	for _, rt := range store.List(r, db.Routes) {
		if rt.Host == label {
			return rt, nil
		}
	}
	return model.Route{}, fmt.Errorf("no route %q", label)
}

// cmdRouteEdit changes the rules given on the command line and leaves the
// others as they are.
func cmdRouteEdit(e *env, fs *flag.FlagSet, a []string) error {
	if err := need(a, 1, "route edit <label> [-paths ...] [-methods ...] [-body-limit N] [-rate ...] [-jail ...] [-cross-origin=BOOL] [-compress=BOOL]"); err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if len(set) == 0 {
		return errors.New("nothing to change; give at least one rule")
	}
	str := func(n string) string { return fs.Lookup(n).Value.String() }
	list := func(v string) []string {
		if v == "" {
			return nil
		}
		return strings.Split(v, ",")
	}
	return e.update("route.edit", func(tx *store.Tx) error {
		rt, err := routeByLabel(tx, a[0])
		if err != nil {
			return err
		}
		if set["paths"] {
			rt.Paths = list(str("paths"))
		}
		if set["methods"] {
			rt.Methods = list(strings.ToUpper(str("methods")))
		}
		if set["rate"] {
			rt.Rate = str("rate")
		}
		if set["jail"] {
			rt.Jail = str("jail")
		}
		if set["body-limit"] {
			rt.BodyLimit = fs.Lookup("body-limit").Value.(flag.Getter).Get().(int64)
		}
		if set["cross-origin"] {
			rt.CrossOrigin = fs.Lookup("cross-origin").Value.(flag.Getter).Get().(bool)
		}
		if set["compress"] {
			rt.Compress = fs.Lookup("compress").Value.(flag.Getter).Get().(bool)
		}
		// Checked here whatever the status, so a typo isn't found only when
		// the route is enabled.
		if err := rt.CheckRules(); err != nil {
			return err
		}
		e.printf("route %s: paths %s, rules %s (%s)\n", rt.Host, strings.Join(rt.Paths, ","), routeRules(rt), rt.Status)
		return store.Put(tx, db.Routes, rt)
	})
}

func setRoute(e *env, a []string, op string) error {
	if err := need(a, 1, "route "+op+" <label>"); err != nil {
		return err
	}
	return e.update("route."+op, func(tx *store.Tx) error {
		rt, err := routeByLabel(tx, a[0])
		if err != nil {
			return err
		}
		switch op {
		case "delete":
			return store.Delete(tx, db.Routes, rt.ID)
		case "disable":
			rt.Status = model.RouteDisabled
		case "enable":
			rt.Status = model.RouteActive
		case "renew":
			rt.RenewedAt, rt.ReviewAt, rt.Status = tx.Now(), tx.Now().Add(model.MaxRouteReview), model.RouteActive
		}
		e.printf("route %s: %s (review by %s)\n", rt.Host, rt.Status, rt.ReviewAt.Format(time.DateOnly))
		return store.Put(tx, db.Routes, rt)
	})
}

// keyLabelMap names security keys by Credential.ID for host output.
type keyLabelMap map[string]string

func keyLabels(r store.Reader) keyLabelMap {
	m := keyLabelMap{}
	for _, c := range store.List(r, db.Credentials) {
		m[c.ID] = c.Label()
		if c.Status == model.CredentialRemoved {
			m[c.ID] = "(removed) " + c.Label()
		}
	}
	return m
}

// of labels a credential id: "-" for none, "(removed) <label>" for a key
// its owner removed, "(removed) key-xxxxxx" for one that no longer exists.
func (m keyLabelMap) of(id string) string {
	switch l, ok := m[id]; {
	case id == "":
		return "-"
	case ok:
		return l
	default:
		return "(removed) " + model.CredentialLabel(id, "")
	}
}
