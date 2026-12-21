// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// meshView is the coordinator's state as its handlers read it: the store's
// tables decoded once, the live state of every node, and what is derived
// from both for every map alike. One is built per (store sequence,
// live-state generation) and shared, read-only, by everything that asks
// while those stand: before, each sync decoded the whole store twice and
// copied every node's live state, and each change made every waiting sync
// do that again, so one change cost as many decodes as the mesh has nodes
// (finding P7).
//
// Nothing in a view may be modified, by its builder after it is published
// or by its readers.
type meshView struct {
	seq    uint64 // store state sequence it was decoded at (or just after)
	dynGen uint64 // live-state generation it was copied at (or just after)
	// at is when it was built. until is the first instant after at when
	// the passing of time alone changes what it holds (zero: never): the
	// view serves any now in [at, until).
	at, until time.Time
	// expiry is the first instant after at when time alone changes what
	// policy allows (Snapshot.NextExpiry; zero: none). New maps go out then.
	expiry time.Time

	snap     *policy.Snapshot  // Now is at; its answers hold until `until`
	peers    []string          // ids of the nodes that can be peers (all but relays), sorted
	kemHash  map[string][]byte // their ML-KEM keys' hashes (api.KEMHash)
	relays   []model.Relay
	tombs    []db.TombstoneRow // of deleted nodes, still in force at `at`
	dyn      map[string]nodeState
	observed map[string][]netip.AddrPort // node id -> where peers confirm it
	revoked  []string                    // revokedSerials, for every map and config
	// vis is who each node is a peer of, and with what grants, as asked for
	// so far: what the policy says of the snapshot, which no live state
	// changes. The views of one snapshot share it (mesh).
	vis *visCache
}

// visEntry is one peer of a node: the ports the node may open on it (out)
// and it on the node (in), and whether the node may use it as an exit
// node, or serves it as one. The sets are shared by every map built from
// them and are never added to.
type visEntry struct {
	id                 string
	out, in            policy.PortSet
	useExit, serveExit bool
}

// visCache holds the peers of the nodes of one snapshot (visEntry).
//
// What it keeps is the answer of the authorization rules, so it lives
// exactly as long as what they read: one decoded snapshot, whose answers
// hold from the view's at to its until (policy.Snapshot reads the store's
// rows and its Now, and NextExpiry, which bounds until, is the first
// instant at which time alone changes an answer). A commit, or the passing
// of until, makes a new snapshot and with it an empty cache; nothing is
// carried from one snapshot to another (round 11: the rules were evaluated
// for every pair of nodes each time any node's address changed).
type visCache struct {
	mu sync.Mutex
	m  map[string][]visEntry
}

// visible returns self's peers in the order of mv.peers.
func (mv *meshView) visible(self *model.Node) []visEntry {
	if mv.vis == nil {
		return mv.computeVisible(self)
	}
	mv.vis.mu.Lock()
	v, ok := mv.vis.m[self.ID]
	mv.vis.mu.Unlock()
	if ok {
		return v
	}
	// Outside the lock: two syncs of one node don't run at once, and two
	// answers for one node would be the same answer.
	v = mv.computeVisible(self)
	mv.vis.mu.Lock()
	mv.vis.m[self.ID] = v
	mv.vis.mu.Unlock()
	return v
}

func (mv *meshView) computeVisible(self *model.Node) []visEntry {
	snap := mv.snap
	out := []visEntry{}
	for _, id := range mv.peers {
		if id == self.ID {
			continue
		}
		other := snap.Nodes[id]
		e := visEntry{id: id, out: snap.Grants(self, &other), in: snap.Grants(&other, self),
			// An exit node and the nodes that may use it are peers whatever
			// the rules say about connections between them: the exit carries
			// their internet traffic, and its own address stays as closed to
			// them as the rules have it.
			useExit: snap.MayUseExit(self, &other), serveExit: snap.MayUseExit(&other, self)}
		if e.out.Empty() && e.in.Empty() && !e.useExit && !e.serveExit {
			continue // not visible at all: no keys, no address, no name
		}
		out = append(out, e)
	}
	return out
}

// holdsAt reports whether the view answers for now.
func (mv *meshView) holdsAt(now time.Time) bool {
	return !now.Before(mv.at) && (mv.until.IsZero() || now.Before(mv.until))
}

// newMeshView decodes a view from a consistent read of the store.
func (c *Coordinator) newMeshView(r store.Reader, now time.Time) *meshView {
	c.meshBuilds.Add(1)
	mv := &meshView{at: now, snap: Snapshot(r, now), relays: store.List(r, db.Relays), dyn: c.dynSnapshot(), vis: &visCache{m: map[string][]visEntry{}}}
	mv.kemHash = make(map[string][]byte, len(mv.snap.Nodes))
	for id, n := range mv.snap.Nodes {
		if !mv.snap.IsRelay(&n) { // relays are never peers (docs/relay.md)
			mv.peers = append(mv.peers, id)
			mv.kemHash[id] = api.KEMHash(n.MLKEMStatic)
		}
	}
	sort.Strings(mv.peers)
	mv.observed = observedIndex(mv.snap, mv.dyn)
	var certEnd time.Time
	mv.revoked, certEnd = revokedSerials(mv.snap, now)
	if next, ok := mv.snap.NextExpiry(); ok {
		mv.expiry, mv.until = next, next
	}
	sooner := func(t time.Time) {
		if !t.IsZero() && (mv.until.IsZero() || t.Before(mv.until)) {
			mv.until = t
		}
	}
	sooner(certEnd)
	for _, tb := range store.List(r, db.Tombstones) {
		if now.Before(tb.Until) {
			mv.tombs = append(mv.tombs, tb)
			sooner(tb.Until)
		}
	}
	return mv
}

// mesh returns the view for the current store and live state, building it
// if the one at hand is for an earlier state or another time.
//
// It reads the store (Store.Watch, and Store.View to build): never call it
// inside a store view or update, where taking the store's read lock again
// can deadlock with a commit (finding #92).
func (c *Coordinator) mesh() *meshView {
	// One build at a time: the syncs a change wakes all want the same view.
	// The clock and the two counters are read under the lock too, so each
	// caller's are no older than those of the one before it: read outside,
	// callers arriving out of order would each find the view made for a
	// later moment than theirs, and build again.
	c.meshMu.Lock()
	defer c.meshMu.Unlock()
	now := c.Now().UTC()
	// Read before building: a commit that lands in between makes the view
	// newer than its label, never older, and the next caller builds again.
	seq, _ := c.Store.Watch()
	c.dynMu.Lock()
	gen := c.dynGen
	c.dynMu.Unlock()
	if mv := c.meshCur; mv != nil && mv.seq == seq && mv.dynGen == gen && mv.holdsAt(now) {
		return mv
	}
	if old := c.meshCur; old != nil && old.seq == seq && old.vis != nil && old.holdsAt(now) {
		// Only the live state changed, and the view at hand still answers
		// for the store at this sequence and for this moment: the next view
		// is that one with the live state of now. Nothing of the store is
		// read again, so what it holds of the store, and what was worked
		// out from that alone (vis), is the same as a whole, never part
		// one snapshot and part another. (A view decoded while a commit
		// landed holds the later state under the earlier sequence; then the
		// sequence read above is not its own, and it is not taken here.)
		mv := *old
		mv.dyn = c.dynSnapshot()
		mv.observed = observedIndex(mv.snap, mv.dyn)
		mv.dynGen = gen
		c.meshCur = &mv
		return &mv
	}
	var mv *meshView
	c.Store.View(func(v *store.View) error {
		mv = c.newMeshView(v, now)
		return nil
	})
	if mv != nil && (c.meshCur == nil || c.meshCur.seq != seq) {
		c.sent.prune(mv.snap.Nodes) // nodes go only with a commit
		c.held.prune(mv.snap.Nodes)
	}
	if mv == nil { // the store is closed (shutdown): an empty mesh
		mv = &meshView{at: now, snap: &policy.Snapshot{Tranches: map[string]model.Tranche{}, Users: map[string]model.User{}, Nodes: map[string]model.Node{}, Now: now},
			dyn: map[string]nodeState{}}
	}
	mv.seq, mv.dynGen = seq, gen
	c.meshCur = mv
	return mv
}

// nodeActive is Snapshot.Active for one node, from two rows instead of a
// decode of every table.
func nodeActive(r store.Reader, n *model.Node, now time.Time) bool {
	u, ok := store.Get(r, db.Users, n.OwnerUserID)
	return ok && policy.NodeActive(n, &u, now)
}
