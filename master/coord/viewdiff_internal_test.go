// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// A view takes over from the one before it what a commit left as it was:
// decoded rows, who is whose peer and with what grants, and which maps
// can't have changed. That is the answer of the authorization rules, so
// here it is held against the plain way to have it: every row decoded for
// this one question, every pair of nodes asked anew, nothing kept.
//
// The test makes random changes of every kind there is (each table maps are
// made from, live state, the clock, the ticket key) and after each one
// compares the two for every node: its peers and grants, its map, the
// configurations of relays and gates, and, for the maps that nodes were
// "sent" at different times before, whether one that the coordinator says
// still stands is the one the node would be sent.
//
// VIEWDIFF_STEPS and VIEWDIFF_SEED run it longer, or again.
func TestViewsAgreeWithOnesMadeFromNothing(t *testing.T) {
	steps, seed := 300, rand.Uint64()
	if s, err := strconv.Atoi(os.Getenv("VIEWDIFF_STEPS")); err == nil {
		steps = s
	}
	if s, err := strconv.ParseUint(os.Getenv("VIEWDIFF_SEED"), 10, 64); err == nil {
		seed = s
	}
	t.Logf("VIEWDIFF_SEED=%d", seed)
	w := newViewWorld(t, seed)
	w.check("the start")
	for range steps {
		var did []string
		for range 1 + w.rng.IntN(2)*w.rng.IntN(3) { // mostly one change, sometimes some at once
			did = append(did, w.change())
		}
		w.check(strings.Join(did, "; "))
		for _, id := range w.ids(func(n *model.Node) bool { return true }) {
			if w.rng.IntN(3) == 0 { // the others hold older maps
				w.c.wake(t, id)
			}
		}
	}
	for kind, change := range w.changes() { // each kind at least once
		for try := 0; w.done[kind] == 0; try++ {
			if try == 1000 {
				t.Fatalf("no change of the kind %q took", kind)
			}
			if change() == nil {
				w.done[kind]++
				w.check(kind)
			}
		}
	}
	t.Logf("changes: %v", w.done)
	t.Logf("of %d maps held, %d were known to stand, and %d of the others were the same when built", w.held, w.stood, w.sameAnyway)
	if w.stood*10 < w.held {
		t.Error("nine maps in ten were built again: the test hardly tests what is taken over")
	}
}

// The same for each thing a node reports, alone: among several differences,
// as a random report has them, the one that sameForMaps doesn't know goes
// unnoticed. Every node holds the map of just before.
func TestViewsAgreeOnEachThingReported(t *testing.T) {
	w := newViewWorld(t, 1)
	ids := w.ids(func(*model.Node) bool { return true })
	for _, id := range ids {
		w.reported(id, w.state(id))
	}
	typ := reflect.TypeFor[nodeState]()
	for i := range typ.NumField() {
		for _, id := range ids {
			for _, id := range ids {
				w.c.wake(t, id)
			}
			if w.reportOneThing(id, i) == nil {
				w.check("a report with another " + typ.Field(i).Name)
			}
		}
	}
}

type viewWorld struct {
	*testing.T
	c        *Coordinator
	rng      *rand.Rand
	now      time.Time
	tranches map[string]model.Tranche // by name
	n        int                      // names given out
	done     map[string]int           // changes that took, by kind
	log      []string

	held, stood, sameAnyway int

	// The view checked last, and what it knew then: views that are made
	// from it leave it alone.
	last    *meshView
	lastVis map[string][]visEntry
}

func newViewWorld(t *testing.T, seed uint64) *viewWorld {
	w := &viewWorld{T: t, rng: rand.New(rand.NewPCG(seed, 1)), now: time.Now().UTC().Truncate(time.Second), tranches: map[string]model.Tranche{}, done: map[string]int{}}
	w.c = newBenchMeshAt(t, 9, 3, func() time.Time { return w.now }).c
	for _, spec := range []TrancheSpec{{Name: "gate", Level: 3, Gate: true}, {Name: "lab", Level: 2}} {
		if _, err := w.c.AddTranche(viewActor, spec); err != nil {
			t.Fatal(err)
		}
	}
	w.view(func(v *store.View) {
		for _, tr := range store.List(v, db.Tranches) {
			w.tranches[tr.Name] = tr
		}
	})
	w.must("everybody may enroll everywhere", func(tx *store.Tx) error {
		for i, u := range store.List(tx, db.Users) {
			if u.Username == db.RelayServiceUser {
				continue
			}
			u.EnrollTranches = nil
			for name, tr := range w.tranches {
				if name != model.RelayTrancheName {
					u.EnrollTranches = append(u.EnrollTranches, tr.ID)
				}
			}
			if err := store.Put(tx, db.Users, u); err != nil {
				return err
			}
			if err := store.Insert(tx, db.Groups, model.Group{ID: db.NewID(), Name: fmt.Sprintf("group%d", i), Members: []string{u.ID}}); err != nil {
				return err
			}
		}
		return nil
	})
	for range 2 {
		w.must("a gate", func(tx *store.Tx) error { return w.enroll(tx, "gate") })
	}
	return w
}

var viewActor = store.Actor{Host: "host:test"}

func (w *viewWorld) view(fn func(v *store.View)) {
	w.c.Store.View(func(v *store.View) error { fn(v); return nil })
}

func (w *viewWorld) must(what string, fn func(tx *store.Tx) error) {
	w.Helper()
	if err := w.c.Store.Update(viewActor, "test", fn); err != nil {
		w.Fatalf("%s: %v", what, err)
	}
}

func pick[T any](w *viewWorld, list []T) T { return list[w.rng.IntN(len(list))] }

// some picks up to max of list, in order.
func some[T any](w *viewWorld, list []T, max int) (out []T) {
	for i, v := range list {
		if len(out) < max && w.rng.IntN(len(list)-i) < max-len(out) && w.rng.IntN(3) > 0 {
			out = append(out, v)
		}
	}
	return out
}

func rowIDs[T any](r store.Reader, t *store.Table[T], keep func(*T) bool) (ids []string) {
	for _, v := range store.List(r, t) {
		if keep == nil || keep(&v) {
			ids = append(ids, t.ID(&v))
		}
	}
	return ids
}

// ids are the ids of the nodes that get maps, of those keep accepts.
func (w *viewWorld) ids(keep func(*model.Node) bool) (ids []string) {
	w.view(func(v *store.View) {
		ids = rowIDs(v, db.Nodes, func(n *model.Node) bool { return n.TrancheID != w.tranches[model.RelayTrancheName].ID && keep(n) })
	})
	return ids
}

func (w *viewWorld) person(tx *store.Tx) string {
	return pick(w, rowIDs(tx, db.Users, func(u *model.User) bool { return u.Username != db.RelayServiceUser }))
}

func (w *viewWorld) tranche(tx *store.Tx) string {
	return pick(w, rowIDs(tx, db.Tranches, func(t *model.Tranche) bool { return !t.Relay }))
}

func (w *viewWorld) node(tx *store.Tx, keep func(*model.Node) bool) model.Node {
	ids := rowIDs(tx, db.Nodes, func(n *model.Node) bool { return n.MeshIP4.IsValid() && (keep == nil || keep(n)) })
	if len(ids) == 0 {
		return model.Node{}
	}
	n, _ := store.Get(tx, db.Nodes, pick(w, ids))
	return n
}

func (w *viewWorld) ports() (ps []model.PortRange) {
	for range 1 + w.rng.IntN(2) {
		p := uint16(20 + w.rng.IntN(5))
		ps = append(ps, model.PortRange{Proto: pick(w, []string{"tcp", "tcp", "udp"}), From: p, To: p + uint16(w.rng.IntN(3))})
	}
	return ps
}

// ref is a target (or, with subject, a source) as rules name it.
func (w *viewWorld) ref(tx *store.Tx, subject bool) string {
	switch w.rng.IntN(6) {
	case 0:
		return "*"
	case 1, 2:
		return "group:" + pick(w, rowIDs(tx, db.Groups, nil))
	case 3:
		return "user:" + w.person(tx)
	}
	if subject {
		return "*"
	}
	switch w.rng.IntN(3) {
	case 0:
		return "node:" + w.node(tx, nil).ID
	case 1:
		return "tranche:" + w.tranche(tx)
	}
	return "self"
}

func (w *viewWorld) bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(w.rng.Uint32())
	}
	return b
}

func (w *viewWorld) cert(life time.Duration) model.IssuedCert {
	return model.IssuedCert{Serial: fmt.Sprintf("%x", w.bytes(16)), NotAfter: w.now.Add(life)}
}

func (w *viewWorld) enroll(tx *store.Tx, tranche string) error {
	t, _ := store.Get(tx, db.Tranches, w.tranches[tranche].ID)
	ip, err := AllocIP4(tx, t)
	if err != nil {
		return err
	}
	w.n++
	cert := w.cert(ca.LeafLifetime)
	return store.Insert(tx, db.Nodes, model.Node{ID: db.NewID(), OwnerUserID: w.person(tx), TrancheID: t.ID, Name: fmt.Sprintf("new%d", w.n), MeshIP4: ip, OS: "linux",
		WGPublicKey: w.bytes(32), MLKEMStatic: w.bytes(model.KEMPublicKeySize), CertSerial: cert.Serial, CertNotAfter: cert.NotAfter, NodeCerts: []model.IssuedCert{cert},
		KeyExpiresAt: tx.Now().Add(time.Duration(1+w.rng.IntN(200)) * 24 * time.Hour), Status: model.NodeActive, CreatedAt: tx.Now()})
}

// renew gives n a new certificate, as handleRenew does.
func (w *viewWorld) renew(n *model.Node) {
	n.PruneCerts(w.now)
	cert := w.cert(ca.LeafLifetime)
	n.PrevCertSerial, n.PrevCertNotAfter, n.PrevCertUntil = n.CertSerial, n.CertNotAfter, n.CertNotAfter
	n.CertSerial, n.CertNotAfter = cert.Serial, cert.NotAfter
	n.NodeCerts = append(n.NodeCerts, cert)
}

// changes are the kinds of change there are. One that the store refuses, or
// that finds nothing to change, says so.
func (w *viewWorld) changes() map[string]func() error {
	commit := func(fn func(tx *store.Tx) error) func() error {
		return func() error { return w.c.Store.Update(viewActor, "test", fn) }
	}
	// change changes a node that keep accepts (nil: any).
	change := func(keep func(*model.Node) bool, fn func(tx *store.Tx, n *model.Node) error) func() error {
		return commit(func(tx *store.Tx) error {
			n := w.node(tx, keep)
			if n.ID == "" {
				return errNothing
			}
			if err := fn(tx, &n); err != nil {
				return err
			}
			return store.Put(tx, db.Nodes, n)
		})
	}
	return map[string]func() error{
		"renew": change(nil, func(tx *store.Tx, n *model.Node) error { w.renew(n); return nil }),
		"renewal used": change(func(n *model.Node) bool { return !n.PrevCertUntil.IsZero() }, func(tx *store.Tx, n *model.Node) error {
			n.PrevCertUntil = w.now.Add(time.Minute)
			return nil
		}),
		"service certificate": change(nil, func(tx *store.Tx, n *model.Node) error {
			n.PruneCerts(w.now)
			n.ServiceCerts = append(n.ServiceCerts, w.cert(24*time.Hour))
			return nil
		}),
		"touch": change(nil, func(tx *store.Tx, n *model.Node) error {
			n.LastCredentialID, n.LastCredentialAt = db.NewID(), tx.Now()
			return nil
		}),
		"node status": change(nil, func(tx *store.Tx, n *model.Node) error {
			n.Status = pick(w, []string{model.NodeActive, model.NodeActive, model.NodeQuarantined, model.NodeDisabled})
			return nil
		}),
		"rename": change(nil, func(tx *store.Tx, n *model.Node) error {
			w.n++
			name := fmt.Sprintf("new%d", w.n)
			n.HoldName(name, tx.Now(), tx.Now().Add(NameHold))
			n.Name = name
			if w.rng.IntN(2) == 0 {
				n.RetireCerts(tx.Now(), tx.Now().Add(ca.LeafLifetime))
			}
			return nil
		}),
		"restrict": change(nil, func(tx *store.Tx, n *model.Node) error {
			n.RestrictScope = pick(w, []string{"", "self", "self,node:" + w.node(tx, nil).ID, "tranche:" + w.tranche(tx), "user:" + w.person(tx)})
			return nil
		}),
		"exit": change(nil, func(tx *store.Tx, n *model.Node) error {
			n.ExitUsers = some(w, rowIDs(tx, db.Users, nil), 2)
			return nil
		}),
		"transfer": change(nil, func(tx *store.Tx, n *model.Node) error {
			n.OwnerUserID = w.person(tx)
			return nil
		}),
		"demote": change(nil, func(tx *store.Tx, n *model.Node) error {
			t, _ := store.Get(tx, db.Tranches, w.tranche(tx))
			ip, err := AllocIP4(tx, t)
			if err != nil {
				return err
			}
			HoldIP4(n, tx.Now())
			n.TrancheID, n.MeshIP4 = t.ID, ip
			return nil
		}),
		"key expiry": change(nil, func(tx *store.Tx, n *model.Node) error {
			n.KeyExpiresAt = w.now.Add(time.Duration(1+w.rng.IntN(4000)) * time.Hour)
			return nil
		}),
		"enroll": commit(func(tx *store.Tx) error {
			if len(rowIDs(tx, db.Nodes, nil)) > 18 {
				return errNothing
			}
			return w.enroll(tx, pick(w, []string{"core", "cloud", "edge", "lab", "gate"}))
		}),
		"import": commit(func(tx *store.Tx) error {
			// More nodes in one commit than answers are revised for.
			if len(rowIDs(tx, db.Nodes, nil)) > 24 || w.rng.IntN(3) > 0 {
				return errNothing
			}
			for range maxRevised + 2 {
				if err := w.enroll(tx, pick(w, []string{"core", "edge"})); err != nil {
					return err
				}
			}
			return nil
		}),
		"delete": commit(func(tx *store.Tx) error {
			all := len(rowIDs(tx, db.Nodes, nil))
			if all < 9 {
				return errNothing
			}
			deleted := false
			for range max(1, all-18) { // after an import, most of it
				n := w.node(tx, func(n *model.Node) bool {
					return len(rowIDs(tx, db.Pinholes, func(p *model.Pinhole) bool { return p.ToNodeID == n.ID || p.FromNodeID == n.ID }))+
						len(rowIDs(tx, db.Routes, func(r *model.Route) bool { return r.TargetNodeID == n.ID || r.GateNodeID == n.ID }))+
						len(rowIDs(tx, db.DNSRecords, func(r *model.DNSRecord) bool { return slices.Contains(r.Nodes, n.ID) })) == 0 &&
						n.TrancheID != w.tranches["gate"].ID
				})
				if n.ID == "" {
					break
				}
				if err := RetireNode(tx, n); err != nil {
					return err
				}
				if err := store.Delete(tx, db.Nodes, n.ID); err != nil {
					return err
				}
				deleted = true
			}
			if !deleted {
				return errNothing
			}
			return nil
		}),
		"user": commit(func(tx *store.Tx) error {
			u, _ := store.Get(tx, db.Users, w.person(tx))
			u.Status = pick(w, []string{model.UserActive, model.UserActive, model.UserActive, model.UserSuspended})
			u.Roles = []string{pick(w, []string{model.RoleUser, model.RoleUser, model.RoleSuperadmin, model.RoleService})}
			return store.Put(tx, db.Users, u)
		}),
		"group": commit(func(tx *store.Tx) error {
			g, _ := store.Get(tx, db.Groups, pick(w, rowIDs(tx, db.Groups, nil)))
			g.Members = some(w, rowIDs(tx, db.Users, nil), 2)
			return store.Put(tx, db.Groups, g)
		}),
		"policy": commit(func(tx *store.Tx) error {
			p := policy.Default()
			for range w.rng.IntN(4) {
				p.Rules = append(p.Rules, policy.Rule{From: w.ref(tx, true), To: w.ref(tx, false), Ports: w.ports()})
			}
			return store.Put(tx, db.Policies, db.NewPolicyRow(tx, p))
		}),
		"pinhole": commit(func(tx *store.Tx) error {
			if ids := rowIDs(tx, db.Pinholes, nil); len(ids) > 4 {
				return store.Delete(tx, db.Pinholes, pick(w, ids))
			}
			level := func(n *model.Node) int { t, _ := store.Get(tx, db.Tranches, n.TrancheID); return t.Level }
			to := w.node(tx, func(n *model.Node) bool { return level(n) < 2 })
			from := w.node(tx, func(n *model.Node) bool { return level(n) > level(&to) && n.TrancheID != w.tranches["gate"].ID })
			p := model.Pinhole{ID: db.NewID(), ToNodeID: to.ID, Ports: w.ports(), Reason: "a test's", CreatedBy: w.person(tx), CreatedAt: tx.Now(),
				ExpiresAt: tx.Now().Add(time.Duration(1+w.rng.IntN(30)) * time.Hour)}
			if w.rng.IntN(2) == 0 {
				p.FromNodeID = from.ID
			} else {
				p.FromTrancheID = from.TrancheID
			}
			return store.Insert(tx, db.Pinholes, p)
		}),
		"route": commit(func(tx *store.Tx) error {
			w.n++
			r := model.Route{ID: db.NewID(), Host: fmt.Sprintf("site%d", w.n), CreatedBy: w.person(tx), CreatedAt: tx.Now()}
			if ids := rowIDs(tx, db.Routes, nil); len(ids) > 2 {
				r, _ = store.Get(tx, db.Routes, pick(w, ids))
				r.RenewedAt = tx.Now()
			}
			r.GateNodeID, r.GateTrancheID = "", w.tranches["gate"].ID
			if g := w.node(tx, func(n *model.Node) bool { return n.TrancheID == w.tranches["gate"].ID }); w.rng.IntN(2) == 0 && g.ID != "" {
				r.GateNodeID, r.GateTrancheID = g.ID, ""
			}
			target := w.node(tx, func(n *model.Node) bool {
				return n.TrancheID == w.tranches["cloud"].ID || n.TrancheID == w.tranches["edge"].ID
			})
			r.TargetNodeID, r.TargetPort, r.UpstreamScheme, r.Access, r.Paths = target.ID, uint16(20+w.rng.IntN(5)), "http", model.AccessPublic, []string{"/"}
			r.Status, r.ReviewAt = pick(w, []string{model.RouteActive, model.RouteActive, model.RouteDisabled}), tx.Now().Add(time.Duration(1+w.rng.IntN(60))*time.Hour)
			return store.Put(tx, db.Routes, r)
		}),
		"dns record": commit(func(tx *store.Tx) error {
			if ids := rowIDs(tx, db.DNSRecords, nil); len(ids) > 5 {
				return store.Delete(tx, db.DNSRecords, pick(w, ids))
			}
			w.n++
			name := fmt.Sprintf("svc%d", w.n)
			if n := w.node(tx, nil); w.rng.IntN(3) > 0 {
				// Under a node's name, of one there is or one to come.
				host := n.Name
				if w.rng.IntN(3) == 0 {
					host = fmt.Sprintf("new%d", w.n+1+w.rng.IntN(5))
				}
				t, _ := store.Get(tx, db.Tranches, n.TrancheID)
				name += "." + host + "." + t.Name
			}
			r := model.DNSRecord{Name: name + "." + w.c.Deploy.MeshDomain, Nodes: some(w, w.idsIn(tx), 2), CreatedBy: "test", UpdatedBy: "test", CreatedAt: tx.Now(), UpdatedAt: tx.Now()}
			if len(r.Nodes) == 0 {
				r.Addrs = []netip.Addr{netip.MustParseAddr("192.0.2.7")}
			}
			if w.rng.IntN(3) == 0 {
				r.Tranches = []string{w.tranche(tx)}
			}
			return store.Insert(tx, db.DNSRecords, r)
		}),
		"dns settings": commit(func(tx *store.Tx) error {
			row := db.DNSSettingsRow{ID: db.DNSSettingsID, UpdatedBy: "test", UpdatedAt: tx.Now()}
			if row.Off = w.rng.IntN(3) == 0; !row.Off {
				row.Upstreams = []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + w.rng.IntN(3))}), 53)}
			}
			return store.Put(tx, db.DNSSettings, row)
		}),
		"relay": commit(func(tx *store.Tx) error {
			r, _ := store.Get(tx, db.Relays, pick(w, rowIDs(tx, db.Relays, nil)))
			r.Status, r.Priority = pick(w, []string{model.RelayActive, model.RelayActive, model.RelayDisabled}), uint32(w.rng.IntN(3))
			r.Serves = some(w, rowIDs(tx, db.Tranches, func(t *model.Tranche) bool { return !t.Relay }), 3)
			return store.Put(tx, db.Relays, r)
		}),
		"relay's node": commit(func(tx *store.Tx) error {
			n, _ := store.Get(tx, db.Nodes, pick(w, rowIDs(tx, db.Relays, nil)))
			if w.rng.IntN(2) == 0 {
				w.renew(&n)
			} else {
				n.Status = pick(w, []string{model.NodeActive, model.NodeActive, model.NodeQuarantined})
			}
			return store.Put(tx, db.Nodes, n)
		}),
		"something no map has": commit(func(tx *store.Tx) error {
			if ids := rowIDs(tx, db.Tombstones, nil); len(ids) > 5 {
				return store.Delete(tx, db.Tombstones, pick(w, ids))
			}
			return store.Insert(tx, db.Tombstones, db.TombstoneRow{NodeID: db.NewID(), WGPublicKey: w.bytes(32), DeletedAt: tx.Now(), Until: tx.Now().Add(time.Hour)})
		}),
		"host setting": commit(func(tx *store.Tx) error {
			return store.Put(tx, db.HostState, db.HostStateRow{ID: db.HostStateID, ClassicalAuthSunset: db.NewID()})
		}),
		"ticket key": func() error {
			if w.rng.IntN(4) > 0 {
				return errNothing
			}
			return w.c.RotateTicketKey(viewActor, time.Duration(w.rng.IntN(2))*time.Hour)
		},
		"moment": func() error { w.now = w.now.Add(time.Duration(w.rng.IntN(90)) * time.Second); return nil },
		"hours":  func() error { w.now = w.now.Add(time.Duration(w.rng.IntN(20*60)) * time.Minute); return nil },
		"weeks": func() error {
			if w.rng.IntN(5) > 0 {
				return errNothing
			}
			w.now = w.now.Add(time.Duration(w.rng.IntN(40*24)) * time.Hour)
			return nil
		},
		"clock set back": func() error { w.now = w.now.Add(-time.Duration(w.rng.IntN(100)) * time.Minute); return nil },
		"report":         w.report,
		"another report": w.report,
		"one thing": func() error {
			return w.reportOneThing(pick(w, w.ids(func(*model.Node) bool { return true })), w.rng.IntN(reflect.TypeFor[nodeState]().NumField()))
		},
	}
}

func (w *viewWorld) idsIn(r store.Reader) []string {
	return rowIDs(r, db.Nodes, func(n *model.Node) bool { return n.MeshIP4.IsValid() })
}

// report is a sync's effect on the live state of a random node.
func (w *viewWorld) report() error {
	id := pick(w, w.ids(func(*model.Node) bool { return true }))
	w.reported(id, w.state(id))
	return nil
}

// reportOneThing is a report by node id that differs from its last in the
// i-th field of nodeState and nothing else.
func (w *viewWorld) reportOneThing(id string, i int) error {
	st, ok := w.c.dynSnapshot()[id]
	if !ok {
		return errNothing
	}
	switch f := reflect.ValueOf(&st).Elem().Field(i); f.Kind() {
	case reflect.Bool:
		f.SetBool(!f.Bool())
	case reflect.Uint16:
		f.SetUint(f.Uint() + 1)
	default:
		was := f.Interface()
		for range 100 {
			if f.Set(reflect.ValueOf(w.state(id)).Field(i)); !reflect.DeepEqual(f.Interface(), was) {
				break
			}
		}
	}
	w.reported(id, st)
	return nil
}

// state is what a node might report.
func (w *viewWorld) state(id string) nodeState {
	st := benchState(w.rng.IntN(5))
	st.WGPort, st.SSHPort, st.LastSeen = uint16(41820+w.rng.IntN(2)), pick(w, []uint16{0, 22, 41822}), w.now
	st.Instance, st.Version = pick(w, []string{"", "a", "b"}), pick(w, []string{"v0.5.7", "v0.5.18"})
	st.NAT = pick(w, []string{"", "endpoint-independent"})
	st.PQRespTag, st.PQSealed, st.PQWGPort = w.rng.IntN(2) == 0, w.rng.IntN(2) == 0, w.rng.IntN(2) == 0
	dyn := w.c.dynSnapshot()
	for _, peer := range some(w, w.ids(func(n *model.Node) bool { return n.ID != id }), 6) {
		ds, ok := dyn[peer]
		if !ok {
			continue
		}
		at := netip.AddrPortFrom(ds.Public, ds.WGPort)
		if len(ds.Mapped) > 0 && w.rng.IntN(3) > 0 {
			at = pick(w, ds.Mapped) // what only a peer's word makes a candidate of
		}
		st.Observed = append(st.Observed, api.ObservedEndpoint{Peer: peer, Addr: at})
	}
	return st
}

func (w *viewWorld) reported(id string, st nodeState) {
	mv := w.c.mesh()
	n := mv.snap.Nodes[id]
	w.c.updateState(id, n.OwnerUserID, st, !mv.snap.Active(&n))
}

var errNothing = fmt.Errorf("nothing to change")

// change makes one random change and says which.
func (w *viewWorld) change() string {
	all := w.changes()
	names := make([]string, 0, len(all))
	for name := range all {
		names = append(names, name)
	}
	slices.Sort(names)
	// Two in three show in few maps or none, as most do in a real mesh:
	// after the others there is little to take over.
	few := []string{"renew", "renewal used", "service certificate", "touch", "node status", "restrict", "exit", "transfer", "demote",
		"key expiry", "enroll", "relay's node", "something no map has", "report", "another report", "one thing", "one thing", "moment"}
	for {
		name := pick(w, names)
		if w.rng.IntN(3) > 0 {
			name = pick(w, few)
		}
		if err := all[name](); err != nil {
			continue // refused by the rules of the store, mostly: another one
		}
		w.done[name]++
		w.log = append(w.log, name)
		return name
	}
}

// fromNothing makes a view that takes nothing from the ones before it, nor
// from what the store keeps of its rows.
func (w *viewWorld) fromNothing() *meshView {
	mv := &meshView{at: w.now, vis: &visCache{m: map[string][]visEntry{}}, kemHash: map[string][]byte{}}
	mv.setLive(w.c.dynSnapshot())
	s := &policy.Snapshot{Tranches: map[string]model.Tranche{}, Users: map[string]model.User{}, Nodes: map[string]model.Node{}, Now: w.now}
	w.view(func(v *store.View) {
		for _, t := range store.List(v, db.Tranches) {
			s.Tranches[t.ID] = t
		}
		for _, u := range store.List(v, db.Users) {
			s.Users[u.ID] = u
		}
		for _, n := range store.List(v, db.Nodes) {
			s.Nodes[n.ID] = n
			if !s.Tranches[n.TrancheID].Relay {
				mv.peers = append(mv.peers, &n)
				mv.kemHash[n.ID] = api.KEMHash(n.MLKEMStatic)
			}
		}
		s.Groups, s.Pinholes, s.Routes, s.DNSRecords = store.List(v, db.Groups), store.List(v, db.Pinholes), store.List(v, db.Routes), store.List(v, db.DNSRecords)
		s.DNSUpstreams = db.DNSUpstreams(v)
		for _, c := range store.List(v, db.RetiredCerts) {
			s.RetiredCerts = append(s.RetiredCerts, model.IssuedCert{Serial: c.Serial, NotAfter: c.NotAfter})
		}
		p, _ := store.Get(v, db.Policies, db.PolicyID)
		s.Policy = p.Policy
		mv.relays = store.List(v, db.Relays)
		for _, tb := range store.List(v, db.Tombstones) {
			if w.now.Before(tb.Until) {
				mv.tombs = append(mv.tombs, tb)
			}
		}
	})
	mv.snap = s
	mv.revoked, _ = revokedSerials(s, w.now)
	mv.expiry, _ = s.NextExpiry()
	mv.observed = mv.observedIndex()
	return mv
}

func (w *viewWorld) check(after string) {
	w.Helper()
	c := w.c
	fail := func(format string, a ...any) {
		w.Helper()
		w.Fatalf("after %s (%d changes before it): %s\nthe last: %v", after, len(w.log), fmt.Sprintf(format, a...), w.log[max(0, len(w.log)-12):])
	}
	want, mv := w.fromNothing(), c.mesh()
	if w.last != nil {
		for id, list := range w.lastVis {
			if now, _ := w.last.vis.get(id); !reflect.DeepEqual(now, list) {
				fail("the view before was changed: %s's peers there were\n%+v\nand are\n%+v", id, list, now)
			}
		}
	}
	w.last, w.lastVis = mv, map[string][]visEntry{}
	for id, list := range mv.vis.m {
		w.lastVis[id] = slices.Clone(list)
	}
	if !mv.expiry.Equal(want.expiry) {
		fail("the next expiry is %v, want %v", mv.expiry, want.expiry)
	}
	if !slices.Equal(mv.revoked, want.revoked) {
		fail("revoked: %v, want %v", mv.revoked, want.revoked)
	}
	// Looked at through a copy of its cache: asking must not fill it for
	// the views to come.
	got := *mv
	got.vis = &visCache{m: map[string][]visEntry{}}
	for id, list := range mv.vis.m {
		got.vis.m[id] = list
	}
	digest := func(v *meshView, id string) [32]byte {
		m, plan, err := c.buildNetMap(v, id, 1, w.now)
		if err != nil {
			fail("map of %s: %v", id, err)
		}
		return mapDigest(m, plan)
	}
	for _, n := range want.peers {
		peers := want.computeVisible(n)
		if list, ok := mv.vis.get(n.ID); ok && !reflect.DeepEqual(list, peers) {
			fail("%s's peers are kept as\n%+v\nwant\n%+v", n.Name, list, peers)
		}
		now := digest(want, n.ID)
		if digest(&got, n.ID) != now {
			fail("%s's map is another one than from nothing", n.Name)
		}
		last, held := c.sent.get(n.ID)
		if !held {
			continue
		}
		w.held++
		switch {
		case c.mapStands(n.ID, &last, mv):
			w.stood++
			if last.digest != now {
				fail("%s's map is said to stand and is an old one (snapshot %d of %d, all until %d)", n.Name, last.gen, mv.gen, mv.allGen)
			}
		case last.digest == now:
			w.sameAnyway++
		}
	}
	for _, n := range want.snap.Nodes {
		if want.snap.IsRelay(&n) {
			a, aok := c.relayConfig(mv, n.ID)
			key := c.CA.TicketKey().Public()
			b, bok := buildRelayConfig(want, n.ID, a.TicketKey, nil)
			a.PreviousTicketKeys, a.Version, b.Version = nil, 0, 0
			if aok != bok || aok && !reflect.DeepEqual(a, b) {
				fail("relay %s's configuration (key %v) is\n%+v\nwant\n%+v", n.Name, key, a, b)
			}
		} else if want.snap.Tranches[n.TrancheID].Gate {
			a, aok := c.gateConfig(mv, n.ID, w.now)
			b, bok := c.gateConfig(want, n.ID, w.now)
			if aok != bok || !reflect.DeepEqual(a, b) {
				fail("gate %s's configuration is\n%+v\nwant\n%+v", n.Name, a, b)
			}
		}
	}
}

// What withoutPaperwork leaves out of a node's row is in no map and is read
// by no rule: with any of it changed (alone, and without the list of
// revoked certificates that views have made of it), every node's peers and
// map stay what they were. A field this fails for belongs to the row.
func TestPaperworkIsInNoMap(t *testing.T) {
	w := newViewWorld(t, 1)
	for range 60 {
		w.change()
	}
	mv := w.fromNothing()
	look := func() (out []any) {
		mv.vis = &visCache{m: map[string][]visEntry{}}
		for _, n := range mv.peers {
			m, plan, err := w.c.buildNetMap(mv, n.ID, 1, w.now)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, mv.visible(n), mapDigest(m, plan))
		}
		return out
	}
	want := look()
	typ := reflect.TypeFor[model.Node]()
	var full model.Node
	for i := range typ.NumField() {
		reflect.ValueOf(&full).Elem().Field(i).Set(other(t, typ.Field(i).Type))
	}
	left := reflect.ValueOf(withoutPaperwork(&full))
	var paperwork []string
	for i := range typ.NumField() {
		if !left.Field(i).IsZero() {
			continue
		}
		name := typ.Field(i).Name
		paperwork = append(paperwork, name)
		old := mv.snap.Nodes
		mv.snap.Nodes = map[string]model.Node{}
		for id, n := range old {
			reflect.ValueOf(&n).Elem().Field(i).Set(reflect.ValueOf(full).Field(i))
			mv.snap.Nodes[id] = n
		}
		oldPeers := mv.peers
		mv.peers = nil
		for _, p := range oldPeers {
			n := mv.snap.Nodes[p.ID]
			mv.peers = append(mv.peers, &n)
		}
		if !reflect.DeepEqual(look(), want) {
			t.Errorf("%s is left out of the comparison of nodes, and shows in maps", name)
		}
		mv.snap.Nodes, mv.peers = old, oldPeers
	}
	if len(paperwork) != 10 {
		t.Errorf("left out: %v", paperwork)
	}
	// And the other way around: another value of any other field is a change.
	for i := range typ.NumField() {
		n := full
		reflect.ValueOf(&n).Elem().Field(i).SetZero()
		if same := sameInMaps(&full, &n); same != slices.Contains(paperwork, typ.Field(i).Name) {
			t.Errorf("nodes that differ in %s: the same is %v", typ.Field(i).Name, same)
		}
	}
}

// other makes a value of a node's field that no node has.
func other(t *testing.T, typ reflect.Type) reflect.Value {
	v := reflect.New(typ).Elem()
	switch p := v.Addr().Interface().(type) {
	case *string:
		*p = "other"
	case *[]byte:
		*p = []byte("other")
	case *[]string:
		*p = []string{"other"}
	case *time.Time:
		*p = time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	case *netip.Addr:
		*p = netip.MustParseAddr("192.0.2.99")
	case *[]model.IssuedCert:
		*p = []model.IssuedCert{{Serial: "0ther", NotAfter: time.Date(2101, 2, 3, 4, 5, 6, 0, time.UTC)}}
	case *[]model.HeldAddr:
		*p = []model.HeldAddr{{}}
	case *[]model.HeldName:
		*p = []model.HeldName{{}}
	default:
		t.Fatalf("no value of type %v: add one", typ)
	}
	return v
}

// Every table whose commits wake the waiting syncs is accounted for in what
// one view takes over from the one before: compared row by row, compared by
// version, or in no map. When you add a table that maps are made from, add
// it to mapRows, and here.
func TestEveryWatchedTableCounts(t *testing.T) {
	how := map[string]string{
		"tranche": "rules", "user": "rules", "group": "rules", "policy": "rules", "pinhole": "rules", "route": "rules",
		"node":  "each by itself (changedNodes)",
		"relay": "elsewhere", "dnsrecord": "elsewhere", "dnssettings": "elsewhere",
		"config": "version", "hoststate": "version", "key": "version",
		"retiredcerts": "the list of revoked certificates (meshView.revoked)",
		"tombstone":    "in no map: relays' denylists",
	}
	for _, ti := range db.Schema.Tables() {
		if ti.Journal || ti.Unwatched {
			continue
		}
		if how[ti.Name] == "" {
			t.Errorf("table %q wakes the waiting syncs, and a change of it is not looked at (mapRows): the maps it shows in would stay as they are", ti.Name)
		}
		delete(how, ti.Name)
	}
	if len(how) > 0 {
		t.Errorf("no such watched tables: %v", how)
	}

	// Those compared by version: any commit has every map built.
	w := newBenchMesh(t, 3, 1)
	for what, fn := range map[string]func(tx *store.Tx) error{
		"config": func(tx *store.Tx) error {
			c, _ := store.Get(tx, db.Config, db.ConfigID)
			c.HardwareKeys = db.HardwareKeysEnforce
			return store.Put(tx, db.Config, c)
		},
		"hoststate": func(tx *store.Tx) error {
			return store.Put(tx, db.HostState, db.HostStateRow{ID: db.HostStateID, ClassicalAuthSunset: "x"})
		},
		"key": func(tx *store.Tx) error {
			k := store.List(tx, db.Keys)[0]
			k.ID, k.Purpose = db.NewID(), ca.PurposeRelayTicket
			return store.Insert(tx, db.Keys, k)
		},
	} {
		before := w.c.mesh()
		if err := w.c.Store.Update(viewActor, "test", fn); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if after := w.c.mesh(); after.allGen <= before.gen {
			t.Errorf("a commit to %s leaves maps as they are", what)
		}
	}
}
