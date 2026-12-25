// SPDX-License-Identifier: BSD-2-Clause

// Package coord is the master coordinator: PKI bootstrap, tranches,
// device-code enrollment, network maps and the node API (docs/spec.md §3,
// §3a, §3c, §5, §6).
package coord

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/release"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Coordinator ties the store, sign-in service and CA together.
type Coordinator struct {
	Store  *store.Store
	Auth   *auth.Service
	CA     *ca.Authority
	KEK    *ca.KEK
	Deploy validate.Deployment
	Origin string // public base URL, for verification links
	Log    *slog.Logger
	Now    func() time.Time
	// LongPoll bounds how long a sync request waits for a change.
	LongPoll time.Duration
	// BackupDir is where `master backup` writes by default.
	BackupDir string
	// ReleaseDir holds published client releases (release.go).
	ReleaseDir string
	// ReleaseKeys overrides the compiled-in release keys (tests only).
	ReleaseKeys *release.Keys
	// WithholdFromOldClients gives every node the peers it may only answer
	// as keys and mesh addresses (finding #37), also when one of the two
	// is a client from before v0.5.8 (master serve
	// -withhold-from-old-clients; see buildNetMap). Until it is set, a
	// node that poses as an old client is told what such a client is.
	WithholdFromOldClients bool
	// StartHold is how long after its start the coordinator holds back
	// maps for nodes that already hold one (DefaultStartHold; tests set 0).
	// Live state is memory only, so after a restart every node's first
	// sync is a change to every map it is in: answered as they came, a
	// node was sent about half as many maps as it has peers (finding P7).
	// Held, each gets one, built when the others have reported too.
	StartHold time.Duration
	// ResendEvery is how often a node that says it doesn't hold the map it
	// was last sent is sent that map again, after one resend at once
	// (DefaultResendEvery; 0: every time it asks).
	ResendEvery time.Duration
	// ChangeDebounce is how long a change of a node's live state may wait
	// before it wakes the waiting syncs, so the changes made in that time
	// wake them once (DefaultChangeDebounce; 0: at once).
	ChangeDebounce time.Duration

	enroll     enrollments
	ssh        sshTouches
	meshTLS    meshTLS
	limits     limits
	syncs      syncSlots
	reading    reportRoom
	sent       sentMaps
	whole      wholeTurns
	held       heldMaps
	keyChanges keyChanges // what nodes report of peers whose keys changed, for the log
	// gatePolls is the same for gate configuration polls.
	gatePolls syncSlots
	started   time.Time // wall clock: the hold is real time, whatever Now says
	stopOnce  sync.Once
	stopping  chan struct{} // closed when the server stops (StopPolls)

	relMu    sync.Mutex
	relCache *releaseCache
	// relFiles is held while files of a published release are put in place
	// or removed; relDeltas wakes RunReleaseDeltas.
	relFiles  sync.Mutex
	relDeltas chan struct{}

	// dynMu guards the live state. Like relayMu it is a leaf lock: nothing
	// may call the store while holding it.
	dynMu      sync.Mutex
	dyn        map[string]*nodeState // node id -> live state
	dynVersion uint64                // counts changes to what maps carry; part of the map version
	dynGen     uint64                // counts every change to what dyn holds for maps (the view cache's key)
	dynChanged chan struct{}
	// What each change of live state can show in: dynMark counts the
	// changes, dynTouched has for each node the count at the last change
	// that shows in the maps that hold it (its own state, or what others
	// see of it), and dynAll the count at the last change that may show in
	// any map. A waiting sync asks them whether anything changed for its
	// node since its map was last built (mapStands), and so builds a map
	// only for a change that can be in it: every change still wakes every
	// waiting sync (round 11: each of them then built its whole map, to
	// find it the same).
	dynMark    uint64
	dynTouched map[string]uint64
	dynAll     uint64
	// dynNotifyPending: a debounced wake (ChangeDebounce) is scheduled.
	dynNotifyPending bool
	// expired is closed (and replaced) when an expiry instant passes
	// (RunExpiries): what waits for configurations that carry no live
	// state, the gates' and the relays', wakes on it and not on every
	// node's report.
	expired chan struct{}
	// reports holds each node's last report as it came (api.ReportDigest)
	// and as it was read, for the syncs that name it by hash instead of
	// sending it again.
	reports map[string]savedReport

	// meshMu guards meshCur, the shared view (mesh.go). It is held while a
	// view is built, which reads the store: never take it inside a store
	// view or update.
	meshMu  sync.Mutex
	meshCur *meshView
	// Counters, for tests and benchmarks: views decoded and maps built.
	meshBuilds, mapBuilds atomic.Uint64

	healthMu sync.Mutex
	problems map[string]*problem // what Health reports, by kind
	// sshRecordErr, when set, stands for a store that can't commit SSH
	// issuance records (tests).
	sshRecordErr error

	// relayMu guards relays. It is taken inside store views (RelayUsages),
	// so nothing may call the store while holding it.
	relayMu sync.Mutex
	relays  map[string]*relayState // relay node id -> live state
	// relayPolls holds each relay's one waiting configuration poll, and
	// relayCfgs the configurations computed from the current view (relay.go).
	relayPolls syncSlots
	relayCfgs  relayConfigs
}

// nodeState is what a node reports on each sync; kept in memory, not in the
// store, so frequent endpoint updates don't flood the audit log.
type nodeState struct {
	Endpoints []netip.AddrPort // as reported, in the node's order
	Public    netip.Addr       // the address the node's last sync came from
	WGPort    uint16
	PQPort    uint16
	SSHPort   uint16
	// Observed is where this node sees its peers (api.SyncRequest.Observed).
	Observed []api.ObservedEndpoint
	Mapped   []netip.AddrPort // its own public mappings (relay echoes)
	NAT      string
	LastSeen time.Time
	Version  string
	Datapath string
	// Instance is the token of the node's current daemon session
	// (api.SyncRequest.Instance): a new one means the node started over.
	Instance string
	// PQRespTag: the node's report lists api.SyncCapPQRespTag, which its
	// peers' maps pass on as api.PeerCapPQRespTag.
	PQRespTag bool
	// PQSealed and PQWGPort: the same for api.SyncCapPQSealed and
	// api.PeerCapPQSealed, and api.SyncCapPQWGPort and api.PeerCapPQWGPort.
	PQSealed, PQWGPort bool
}

// mappedCandidates returns the relay-observed mappings peers can use on
// the node's word: behind an endpoint-independent NAT the mapping is the
// same for every destination (it need not keep the WireGuard port, so the
// coordinator's public-address guess can miss it); behind a symmetric one
// it is useless. An IPv4 mapping must be on the address the node's syncs
// come from: what a relay's echo says is not authenticated, so a relay (or
// whoever answers in its place) could otherwise name any host as the
// node's mapping and have the node's peers send their handshakes there
// (finding #36). An IPv6 mapping must be in the /64 of the address the
// syncs come from, or of a private address the node reports as its own: the
// node could otherwise name any IPv6 host and port as its mapping.
func (s *nodeState) mappedCandidates() []netip.AddrPort {
	if s.NAT != "endpoint-independent" {
		return nil
	}
	same64 := func(a, b netip.Addr) bool {
		b = b.Unmap()
		if !b.Is6() {
			return false
		}
		p, _ := b.Prefix(64)
		return p.Contains(a)
	}
	var out []netip.AddrPort
	for _, m := range s.Mapped {
		a := m.Addr().Unmap()
		switch {
		case a.Is4() && s.Public.IsValid() && a == s.Public.Unmap():
		// (A public address the node reports as its own counts only
		// where the node is seen, as for the address itself: candidates.)
		case a.Is6() && (s.Public.IsValid() && same64(a, s.Public) ||
			slices.ContainsFunc(s.Endpoints, func(e netip.AddrPort) bool {
				return same64(a, e.Addr()) && (!publicAddr(e.Addr()) || s.atSource(e.Addr()))
			})):
		default:
			continue
		}
		out = append(out, m)
	}
	return out
}

// DefaultStartHold is how long a coordinator holds maps back after it
// starts (Coordinator.StartHold): about what nodes take to notice the
// restart and sync again.
const DefaultStartHold = 5 * time.Second

// DefaultResendEvery is Coordinator.ResendEvery's default.
const DefaultResendEvery = time.Minute

// DefaultChangeDebounce is Coordinator.ChangeDebounce's default: short
// against the map pacing (limitSyncMap), long enough to gather a burst.
const DefaultChangeDebounce = 500 * time.Millisecond

// New builds a coordinator. The authority must already be unsealed.
func New(s *store.Store, a *auth.Service, authority *ca.Authority, kek *ca.KEK, d validate.Deployment, origin string, log *slog.Logger) *Coordinator {
	return &Coordinator{Store: s, Auth: a, CA: authority, KEK: kek, Deploy: d, Origin: origin, Log: log, Now: time.Now, LongPoll: api.DefaultLongPoll,
		StartHold: DefaultStartHold, ResendEvery: DefaultResendEvery, ChangeDebounce: DefaultChangeDebounce, started: time.Now(),
		dyn: map[string]*nodeState{}, dynChanged: make(chan struct{}), enroll: enrollments{pending: map[string]*pending{}},
		reports: map[string]savedReport{}, expired: make(chan struct{}),
		// Map versions are store seq + dynVersion, and dynVersion lives in
		// memory: start it at the clock (ms) so versions keep growing across
		// restarts (nodes ask for "newer than what I have").
		dynVersion: uint64(time.Now().UnixMilli()),
		relays:     map[string]*relayState{}, relDeltas: make(chan struct{}, 1), stopping: make(chan struct{})}
}

// StopPolls answers the long polls that wait for a change, and those that
// still arrive (endPoll). For a server that stops: http.Server.Shutdown
// waits for the requests in progress, and every node, relay and gate has one
// of these waiting, always.
func (c *Coordinator) StopPolls() { c.stopOnce.Do(func() { close(c.stopping) }) }

// problem is something wrong with the running coordinator that an operator
// has to look at (Health).
type problem struct {
	msg   string
	since time.Time
	count int
}

// raise records a problem of one kind; it stays until the process ends.
func (c *Coordinator) raise(kind, msg string) {
	c.healthMu.Lock()
	defer c.healthMu.Unlock()
	if c.problems == nil {
		c.problems = map[string]*problem{}
	}
	p := c.problems[kind]
	if p == nil {
		p = &problem{since: c.Now().UTC()}
		c.problems[kind] = p
	}
	p.msg, p.count = msg, p.count+1
}

// Health lists what is wrong with the running coordinator, nothing when
// all is well: for `master status` and a health endpoint. A problem
// stays listed until the process is restarted.
func (c *Coordinator) Health() []string {
	c.healthMu.Lock()
	defer c.healthMu.Unlock()
	var out []string
	for _, p := range c.problems {
		out = append(out, fmt.Sprintf("%s (%d times since %s)", p.msg, p.count, p.since.Format(time.RFC3339)))
	}
	slices.Sort(out)
	return out
}

// InitPKI creates the root CA, the coordinator identity key and the default
// policy, in one commit, from a host shell (part of master init).
func InitPKI(s *store.Store, actor store.Actor, kek *ca.KEK, d validate.Deployment, now time.Time) error {
	root, err := ca.NewRoot(kek, db.NewID(), d.MeshDomain, []string{d.ControlHost, d.GateDomain}, now, d.MeshCIDR...)
	if err != nil {
		return err
	}
	ident, err := ca.NewSuiteKey(kek, db.NewID(), ca.PurposeIdentity, now)
	if err != nil {
		return err
	}
	routeKey, err := ca.NewEd25519(kek, db.NewID(), ca.PurposeRouteAssert, "", now)
	if err != nil {
		return err
	}
	return s.Update(actor, "init.pki", func(tx *store.Tx) error {
		if len(store.Filter(tx, db.Keys, func(k *ca.Key) bool { return k.Purpose == ca.PurposeRoot })) > 0 {
			return errors.New("PKI already initialized")
		}
		for _, k := range []*ca.Key{root, ident, routeKey} {
			if err := store.Insert(tx, db.Keys, *k); err != nil {
				return err
			}
		}
		return store.Insert(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Default()})
	})
}

// LoadAuthority unseals the online keys from the store.
func LoadAuthority(s *store.Store, kek *ca.KEK) (*ca.Authority, error) {
	var keys []ca.Key
	s.View(func(v *store.View) error {
		keys = store.List(v, db.Keys)
		return nil
	})
	return ca.NewAuthority(kek, keys)
}

// TrancheSpec describes a new tranche.
type TrancheSpec struct {
	Name        string
	Level       int
	Exposed     bool
	Routable    bool
	Gate        bool
	Description string
	Subnet4     netip.Prefix // zero = next free /16
}

// AddTranche creates a tranche with its intermediate CA and SSH CAs in one
// commit (spec §3c "Separate certificate authorities").
func (c *Coordinator) AddTranche(actor store.Actor, spec TrancheSpec) (model.Tranche, error) {
	var t model.Tranche
	now := c.Now().UTC()
	tid := db.NewID()
	inter, err := ca.NewIntermediate(c.KEK, c.rootKey(), db.NewID(), tid, spec.Name+"."+c.Deploy.MeshDomain, now)
	if err != nil {
		return t, err
	}
	su, err := ca.NewEd25519(c.KEK, db.NewID(), ca.PurposeSSHUserCA, tid, now)
	if err != nil {
		return t, err
	}
	sh, err := ca.NewEd25519(c.KEK, db.NewID(), ca.PurposeSSHHostCA, tid, now)
	if err != nil {
		return t, err
	}
	err = c.Store.Update(actor, "tranche.add", func(tx *store.Tx) error {
		sub := spec.Subnet4
		if !sub.IsValid() {
			var err error
			if sub, err = db.FreeSubnet4(tx, 16); err != nil {
				return err
			}
		}
		t = model.Tranche{ID: tid, Name: spec.Name, Level: spec.Level, Exposed: spec.Exposed || spec.Gate,
			Routable: spec.Routable, Gate: spec.Gate, Description: spec.Description, Subnet4: sub, CreatedAt: now}
		if err := store.Insert(tx, db.Tranches, t); err != nil {
			return err
		}
		for _, k := range []*ca.Key{inter, su, sh} {
			if err := store.Insert(tx, db.Keys, *k); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return t, err
	}
	for _, k := range []*ca.Key{inter, su, sh} {
		if err := c.CA.AddKey(k); err != nil {
			return t, err
		}
	}
	return t, nil
}

func (c *Coordinator) rootKey() *ca.Key {
	_, k := c.CA.Root()
	return k
}

// RotateIntermediates creates new intermediates for tranches whose current
// one expires within ca.RotateBefore. It runs automatically (spec §3d).
func (c *Coordinator) RotateIntermediates(actor store.Actor) ([]string, error) {
	var tranches []model.Tranche
	c.Store.View(func(v *store.View) error {
		tranches = store.List(v, db.Tranches)
		return nil
	})
	ids := make([]string, len(tranches))
	byID := map[string]model.Tranche{}
	for i, t := range tranches {
		ids[i], byID[t.ID] = t.ID, t
	}
	now := c.Now().UTC()
	var rotated []string
	for _, tid := range c.CA.NeedsRotation(ids, now) {
		t := byID[tid]
		k, err := ca.NewIntermediate(c.KEK, c.rootKey(), db.NewID(), tid, t.Name+"."+c.Deploy.MeshDomain, now)
		if err != nil {
			return rotated, err
		}
		if err := c.Store.Update(actor, "ca.rotate", func(tx *store.Tx) error { return store.Insert(tx, db.Keys, *k) }); err != nil {
			return rotated, err
		}
		if err := c.CA.AddKey(k); err != nil {
			return rotated, err
		}
		rotated = append(rotated, t.Name)
	}
	return rotated, nil
}

// RunMaintenance rotates intermediates and renews the mesh TLS certificate
// now and then hourly until stop is closed.
func (c *Coordinator) RunMaintenance(stop <-chan struct{}) {
	actor := store.Actor{Host: "master:maintenance"}
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		if r, err := c.RotateIntermediates(actor); err != nil {
			c.Log.Error("intermediate rotation failed", "err", err)
		} else if len(r) > 0 {
			c.Log.Info("rotated intermediates", "tranches", r)
		}
		if err := c.EnsureMeshTLS(); err != nil {
			c.Log.Error("mesh TLS certificate renewal failed", "err", err)
		}
		select {
		case <-stop:
			return
		case <-tick.C:
		}
	}
}

// RunExpiries re-sends every map at the instant something expires by the
// clock alone (a pinhole, a route's review date, a node's keys), until
// stop is closed. Maps are built for the moment they are sent and a node
// gets a new one only when the version changes: without this, a
// destination kept accepting on an expired pinhole or route until some
// unrelated change, or its map's lease (a day), came along.
func (c *Coordinator) RunExpiries(stop <-chan struct{}) {
	for {
		_, changed := c.Store.Watch()
		next := c.mesh().expiry
		wait := time.Hour // look again now and then, whatever the clock does
		if !next.IsZero() {
			wait = max(min(wait, next.Sub(c.Now())), 0)
		}
		t := time.NewTimer(wait)
		select {
		case <-stop:
			t.Stop()
			return
		case <-changed: // the store changed: what expires next may have too
			t.Stop()
		case <-t.C:
			if !next.IsZero() && !c.Now().Before(next) {
				c.Log.Info("a pinhole, route review date or node key expired; sending new maps")
				c.dynMu.Lock()
				c.dynVersion++
				c.touchAllLocked()
				close(c.dynChanged)
				c.dynChanged = make(chan struct{})
				close(c.expired)
				c.expired = make(chan struct{})
				c.dynMu.Unlock()
			}
		}
	}
}

// expiredCh returns the channel that is closed at the next expiry instant.
func (c *Coordinator) expiredCh() <-chan struct{} {
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	return c.expired
}

// Snapshot builds the policy evaluation input from a consistent view. It
// shares the store's rows (store.Rows): nothing in it may be modified.
func Snapshot(r store.Reader, now time.Time) *policy.Snapshot {
	rows := readMapRows(r)
	return rows.snapshot(now)
}

// AddrHold is how long a mesh address stays out of use after its node was
// deleted or moved to another tranche: a map lease, the longest a peer may
// go on using a map that still gives the address to the old node.
const AddrHold = api.NetMapLeaseValid

// NameHold is how long a node's name is kept from other owners' nodes
// after a rename or the node's deletion (db.NameHeld): a map lease, the
// longest a host that hears nothing of the change goes on serving peers
// under the old name.
const NameHold = api.NetMapLeaseValid

// HoldIP4 records, in the node's own row, that n is giving up its mesh
// address (it is about to be moved), so AllocIP4 gives the address to no
// other node for AddrHold. The caller writes the row.
func HoldIP4(n *model.Node, now time.Time) {
	held := n.HeldIP4[:0:0]
	for _, h := range n.HeldIP4 {
		if now.Before(h.Until) {
			held = append(held, h)
		}
	}
	if n.MeshIP4.IsValid() {
		held = append(held, model.HeldAddr{IP: n.MeshIP4, Until: now.Add(AddrHold)})
	}
	n.HeldIP4 = held
}

// AllocIP4 hands out a tranche's next unused host address and records it
// in the tranche. Addresses go round robin from the last one handed out
// (on older tranches without one, from the highest in use), and an address
// a node was deleted from or moved away from is skipped for AddrHold:
// peers may still hold flows, rules or known_hosts lines for it, and the
// next node must not inherit them. When only such addresses are left the
// allocation is refused, not served from them.
func AllocIP4(tx *store.Tx, t model.Tranche) (netip.Addr, error) {
	if t.Relay || !t.Subnet4.IsValid() {
		return netip.Addr{}, fmt.Errorf("tranche %q has no mesh addresses", t.Name)
	}
	if cur, ok := store.Get(tx, db.Tranches, t.ID); ok {
		t = cur
	}
	p := t.Subnet4.Masked()
	if p.Bits() > 30 {
		return netip.Addr{}, fmt.Errorf("tranche %q has no host addresses", t.Name)
	}
	// Host addresses: not the network or the broadcast address.
	isHost := func(a netip.Addr) bool { return p.Contains(a) && a != p.Addr() && p.Contains(a.Next()) }
	used := map[netip.Addr]bool{}
	last := t.LastIP4
	// held: given up less than AddrHold ago, and until when.
	now := tx.Now()
	held := map[netip.Addr]time.Time{}
	hold := func(a netip.Addr, until time.Time) {
		if isHost(a) && now.Before(until) && held[a].Before(until) {
			held[a] = until
		}
	}
	for _, n := range store.Rows(tx, db.Nodes) {
		used[n.MeshIP4] = true
		if !t.LastIP4.IsValid() && isHost(n.MeshIP4) && (!last.IsValid() || last.Less(n.MeshIP4)) {
			last = n.MeshIP4
		}
		for _, h := range n.HeldIP4 {
			hold(h.IP, h.Until)
		}
	}
	for _, tb := range store.Rows(tx, db.Tombstones) {
		for _, a := range tb.HeldIP4 {
			hold(a, tb.Until)
		}
	}
	if !isHost(last) {
		last = p.Addr() // the next one is the first host
	}
	a := last
	for range 1<<(32-p.Bits()) - 2 { // every host address once
		if a = a.Next(); !isHost(a) {
			a = p.Addr().Next()
		}
		if _, wait := held[a]; !used[a] && !wait {
			t.LastIP4 = a
			if err := store.Put(tx, db.Tranches, t); err != nil {
				return netip.Addr{}, err
			}
			return a, nil
		}
	}
	var soonest time.Time
	free := 0
	for a, until := range held {
		if !used[a] {
			free++
			if soonest.IsZero() || until.Before(soonest) {
				soonest = until
			}
		}
	}
	if free > 0 {
		return netip.Addr{}, fmt.Errorf("tranche %q has no free addresses: %d given up in the last %v are kept out of use (the first until %s); "+
			"wait, or use a tranche with room", t.Name, free, AddrHold, soonest.UTC().Format(time.RFC3339))
	}
	return netip.Addr{}, fmt.Errorf("tranche %q has no free addresses", t.Name)
}

// ---- live node state ----

// sameForMaps reports whether two states put the same into every map: all
// but when the node was last seen and what it says about itself for
// diagnostics only.
func (s *nodeState) sameForMaps(o *nodeState) bool {
	// NAT reaches maps only through what it makes of Mapped; Mapped itself
	// also as what a peer's observation may confirm.
	return s.Version == o.Version && s.Instance == o.Instance && s.PQRespTag == o.PQRespTag && s.PQSealed == o.PQSealed && s.PQWGPort == o.PQWGPort && slices.Equal(s.Endpoints, o.Endpoints) && s.Public == o.Public && s.WGPort == o.WGPort && s.PQPort == o.PQPort && s.SSHPort == o.SSHPort &&
		slices.Equal(s.Observed, o.Observed) && slices.Equal(s.Mapped, o.Mapped) && slices.Equal(s.mappedCandidates(), o.mappedCandidates())
}

// updateState records what a node reports about itself. A change to what
// maps carry bumps the live-state version, which re-sends every node's
// map, so a node gets only so many (limitSyncChange), and all nodes of one
// owner only so many together (limitSyncOwner): past that the change waits
// for the node's next sync. A new session token or client version, which
// has each peer that may open connections to the node start a new key
// exchange with it, is limited further (limitSyncIdentity): past that the
// old ones stay in maps, and the rest of the change goes through. quiet (a
// node that is in nobody's map: quarantined, suspended owner) records the
// state without a bump.
func (c *Coordinator) updateState(nodeID, ownerID string, st nodeState, quiet bool) {
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	old := c.dyn[nodeID]
	if !quiet && old != nil && (st.Instance != old.Instance || st.Version != old.Version) {
		if ok, _ := c.take(limitSyncIdentity, nodeID); !ok {
			st.Instance, st.Version = old.Instance, old.Version
		}
	}
	changed := old == nil || !old.sameForMaps(&st)
	if changed && !quiet && old != nil {
		ok, _ := c.take(limitSyncChange, nodeID)
		if ok && ownerID != "" {
			ok, _ = c.take(limitSyncOwner, ownerID)
		}
		if !ok {
			held := *old
			held.LastSeen = st.LastSeen
			c.dyn[nodeID] = &held
			return
		}
	}
	c.dyn[nodeID] = &st
	if changed {
		c.dynGen++ // a quiet node's own map still shows its state
		// It shows where the node does, and where the peers do that it
		// sees at another address than before (netmap.go, observedIndex).
		var was []api.ObservedEndpoint
		if old != nil {
			was = old.Observed
		}
		c.touchLocked(append(observedChanges(was, st.Observed), nodeID)...)
	}
	if changed && !quiet {
		c.dynVersion++
		c.notifyDynLocked()
	}
}

// touchLocked records a change of live state that shows in the maps that
// hold these nodes. Caller holds dynMu.
func (c *Coordinator) touchLocked(ids ...string) {
	if c.dynTouched == nil {
		c.dynTouched = map[string]uint64{}
	}
	c.dynMark++
	for _, id := range ids {
		c.dynTouched[id] = c.dynMark
	}
}

// touchAllLocked records a change that may show in every map. Caller holds
// dynMu.
func (c *Coordinator) touchAllLocked() {
	c.dynMark++
	c.dynAll = c.dynMark
}

// observedChanges lists the peers that a and b, two reports of one node,
// say something different about: other addresses, or the same in another
// order (the first few of each observer count).
func observedChanges(a, b []api.ObservedEndpoint) []string {
	if slices.Equal(a, b) {
		return nil
	}
	by := func(list []api.ObservedEndpoint) map[string][]netip.AddrPort {
		m := map[string][]netip.AddrPort{}
		for _, o := range list {
			m[o.Peer] = append(m[o.Peer], o.Addr)
		}
		return m
	}
	am, bm := by(a), by(b)
	var out []string
	for peer, addrs := range am {
		if !slices.Equal(addrs, bm[peer]) {
			out = append(out, peer)
		}
	}
	for peer := range bm {
		if _, ok := am[peer]; !ok {
			out = append(out, peer)
		}
	}
	return out
}

// mapStands reports whether the map a node was last sent (last) is still
// what it would be sent now, from mv, the view of now: since the snapshot
// and the count of live-state changes it was made from, nothing changed
// that may show in any map, or in this node's, or that shows of one of the
// peers in it. (A commit that gives it another peer, or changes or takes
// away one it has, shows in its own map: visCache.revised.) When in doubt
// it says no, and the map is built and compared as before.
func (c *Coordinator) mapStands(nodeID string, last *sentMap, mv *meshView) bool {
	if last.gen == 0 || last.gen < mv.allGen || last.gen > mv.gen || mv.touched[nodeID] > last.gen {
		return false
	}
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	if c.dynAll > last.mark || c.dynTouched[nodeID] > last.mark {
		return false
	}
	if c.dynMark == last.mark && len(mv.moved) == 0 {
		return true // no need to ask for each peer
	}
	for peer := range last.peers {
		if c.dynTouched[peer] > last.mark || mv.moved[peer] > last.gen {
			return false
		}
	}
	return true
}

// notifyDynLocked wakes what waits for live-state changes: at once, or with
// ChangeDebounce set, once at the end of that window for every change made
// in it, so a burst of reports wakes every waiting sync once and not once
// per report. (The version counts every change at once: a sync woken for
// another reason sees it.) Caller holds dynMu.
func (c *Coordinator) notifyDynLocked() {
	if c.ChangeDebounce <= 0 {
		close(c.dynChanged)
		c.dynChanged = make(chan struct{})
		return
	}
	if c.dynNotifyPending {
		return
	}
	c.dynNotifyPending = true
	ch := c.dynChanged
	time.AfterFunc(c.ChangeDebounce, func() {
		c.dynMu.Lock()
		defer c.dynMu.Unlock()
		c.dynNotifyPending = false
		if c.dynChanged == ch { // not woken since by an expiry
			close(c.dynChanged)
			c.dynChanged = make(chan struct{})
		}
	})
}

// savedReport is a node's last report: its digest and what it said.
type savedReport struct {
	digest []byte
	st     nodeState
}

// saveReport keeps a node's report for the syncs that will name it by hash.
func (c *Coordinator) saveReport(nodeID string, digest []byte, st nodeState) {
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	c.reports[nodeID] = savedReport{digest: digest, st: st}
}

// reportByHash returns the node's last report if hash names it.
func (c *Coordinator) reportByHash(nodeID string, hash []byte) (nodeState, bool) {
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	r, ok := c.reports[nodeID]
	if !ok || !bytes.Equal(r.digest, hash) {
		return nodeState{}, false
	}
	return r.st, true
}

func (c *Coordinator) state(nodeID string) (nodeState, bool) {
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	s, ok := c.dyn[nodeID]
	if !ok {
		return nodeState{}, false
	}
	return *s, true
}

// version combines the store sequence and the live-state counter; both
// only grow, so their sum does too.
func (c *Coordinator) version() (uint64, <-chan struct{}, <-chan struct{}) {
	seq, dyn, _, storeCh, dynCh := c.versions()
	return seq + dyn, storeCh, dynCh
}

// versions is version in its parts, with the count of live-state changes
// (dynMark) as it stood: a map built from a view made after this call
// holds every change up to that count.
func (c *Coordinator) versions() (seq, dyn, mark uint64, storeCh, dynCh <-chan struct{}) {
	seq, storeCh = c.Store.Watch()
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	return seq, c.dynVersion, c.dynMark, storeCh, c.dynChanged
}

// dynSnapshot copies the live state of every node.
func (c *Coordinator) dynSnapshot() map[string]nodeState {
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	m := make(map[string]nodeState, len(c.dyn))
	for id, s := range c.dyn {
		m[id] = *s
	}
	return m
}

// LastSeen returns when each node last synced.
func (c *Coordinator) LastSeen() map[string]time.Time {
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	m := map[string]time.Time{}
	for id, s := range c.dyn {
		m[id] = s.LastSeen
	}
	return m
}

// NATInfo is what a node last reported about its own NAT.
type NATInfo struct {
	NAT    string
	Mapped []netip.AddrPort
}

// ClientVersions returns the client version each node last reported. A
// node not heard from since the coordinator started is not in it.
func (c *Coordinator) ClientVersions() map[string]string {
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	m := map[string]string{}
	for id, s := range c.dyn {
		if s.Version != "" {
			m[id] = s.Version
		}
	}
	return m
}

// NAT returns each node's last reported NAT type and public mappings.
func (c *Coordinator) NAT() map[string]NATInfo {
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	m := map[string]NATInfo{}
	for id, s := range c.dyn {
		m[id] = NATInfo{NAT: s.NAT, Mapped: slices.Clone(s.Mapped)}
	}
	return m
}
