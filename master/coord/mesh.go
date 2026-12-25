// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strings"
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
	seq    uint64 // store state it was decoded at (Store.Watch)
	dynGen uint64 // live-state generation it was copied at (or just after)
	// at is when it was built. until is the first instant after at when
	// the passing of time alone changes what it holds (zero: never): the
	// view serves any now in [at, until).
	at, until time.Time
	// expiry is the first instant after at when time alone changes what
	// policy allows (Snapshot.NextExpiry; zero: none). New maps go out then.
	expiry time.Time

	rows     mapRows           // what snap and relays were made from
	snap     *policy.Snapshot  // Now is at; its answers hold until `until`
	peers    []*model.Node     // the nodes that can be peers (all but relays), by id
	kemHash  map[string][]byte // their ML-KEM keys' hashes (api.KEMHash)
	relays   []model.Relay
	tombs    []db.TombstoneRow // of deleted nodes, still in force at `at`
	dyn      map[string]nodeState
	versions map[string]clientVersion    // what the versions in dyn say, each worked out once
	observed map[string][]netip.AddrPort // node id -> where peers confirm it
	revoked  []string                    // revokedSerials, for every map and config
	// vis is who each node is a peer of, and with what grants, as asked for
	// so far: what the policy says of the snapshot, which no live state
	// changes. The views of one snapshot share it (mesh), and the next
	// snapshot takes over the answers that its rows leave as they were
	// (follow).
	vis *visCache

	// Which maps the store's changes show in, for Coordinator.mapStands.
	// gen numbers the snapshots; allGen is the newest whose change may show
	// in any map. Since then, touched has for a node the newest whose change
	// may show in the node's own map, and moved the newest that has the node
	// observed at other addresses, which shows in the maps that hold it.
	// Neither is written to once the view is made.
	gen, allGen    uint64
	touched, moved map[string]uint64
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
// exactly as long as what they read. For a pair of nodes that is their two
// rows, the tranches, users, groups, rules, pinholes and routes, and the
// clock, whose passing alone changes no answer before the view's until
// (policy.Snapshot.NextExpiry). A snapshot in which any but the nodes' rows
// differ, or that is made after until, starts with an empty cache; one in
// which only some nodes' rows differ starts with the answers for the pairs
// of the others (meshView.follow). Nothing else is carried from one
// snapshot to another (round 11: the rules were evaluated for every pair of
// nodes each time any node's address changed; round 12: and at each commit,
// a renewed certificate's too).
type visCache struct {
	mu sync.Mutex
	m  map[string][]visEntry // node id -> its peers, by id
}

func (vc *visCache) get(id string) ([]visEntry, bool) {
	vc.mu.Lock()
	defer vc.mu.Unlock()
	v, ok := vc.m[id]
	return v, ok
}

func findEntry(list []visEntry, id string) (int, bool) {
	return slices.BinarySearchFunc(list, id, func(e visEntry, id string) int { return strings.Compare(e.id, id) })
}

// visible returns self's peers in the order of mv.peers.
func (mv *meshView) visible(self *model.Node) []visEntry {
	if v, ok := mv.vis.get(self.ID); ok {
		return v
	}
	// Outside the lock: two syncs of one node don't run at once, and two
	// answers for one node would be the same answer.
	v := mv.computeVisible(self)
	mv.vis.mu.Lock()
	mv.vis.m[self.ID] = v
	mv.vis.mu.Unlock()
	return v
}

func (mv *meshView) computeVisible(self *model.Node) []visEntry {
	out := []visEntry{}
	for _, other := range mv.peers {
		if e, ok := mv.entry(self, other); ok {
			out = append(out, e)
		}
	}
	return out
}

// entry asks the rules what other is to self. ok is false if it is no peer
// of self's: not visible at all, no keys, no address, no name.
func (mv *meshView) entry(self, other *model.Node) (e visEntry, ok bool) {
	if other.ID == self.ID {
		return e, false
	}
	snap := mv.snap
	e = visEntry{id: other.ID, out: snap.Grants(self, other), in: snap.Grants(other, self),
		// An exit node and the nodes that may use it are peers whatever
		// the rules say about connections between them: the exit carries
		// their internet traffic, and its own address stays as closed to
		// them as the rules have it.
		useExit: snap.MayUseExit(self, other), serveExit: snap.MayUseExit(other, self)}
	return e, !e.out.Empty() || !e.in.Empty() || e.useExit || e.serveExit
}

// mayTalk reports whether either of two nodes may open connections to the
// other: from what is known of a's peers, if anybody asked for them yet.
func (mv *meshView) mayTalk(a, b *model.Node) bool {
	if list, ok := mv.vis.get(a.ID); ok {
		i, found := findEntry(list, b.ID)
		return found && (!list[i].out.Empty() || !list[i].in.Empty())
	}
	return !mv.snap.Grants(a, b).Empty() || !mv.snap.Grants(b, a).Empty()
}

// holdsAt reports whether the view answers for now.
func (mv *meshView) holdsAt(now time.Time) bool {
	return !now.Before(mv.at) && (mv.until.IsZero() || now.Before(mv.until))
}

// newMeshView makes a view from a consistent read of the store, with
// nothing taken over from another (nextMeshView).
func (c *Coordinator) newMeshView(r store.Reader, now time.Time) *meshView {
	return c.nextMeshView(r, now, nil)
}

// nextMeshView is newMeshView, with what the view before it (old; nil: none)
// worked out from rows that still stand taken over instead of worked out
// again.
func (c *Coordinator) nextMeshView(r store.Reader, now time.Time, old *meshView) *meshView {
	c.meshBuilds.Add(1)
	mv := &meshView{at: now, rows: readMapRows(r), vis: &visCache{m: map[string][]visEntry{}}}
	mv.setLive(c.dynSnapshot())
	mv.snap = mv.rows.snapshot(now)
	mv.relays = values(mv.rows.relays)
	mv.kemHash = make(map[string][]byte, len(mv.rows.nodes))
	for _, n := range mv.rows.nodes {
		if mv.snap.IsRelay(n) { // relays are never peers (docs/relay.md)
			continue
		}
		mv.peers = append(mv.peers, n)
		mv.kemHash[n.ID] = old.kemHashOf(n)
	}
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
	for _, tb := range store.Rows(r, db.Tombstones) {
		if now.Before(tb.Until) {
			mv.tombs = append(mv.tombs, *tb)
			sooner(tb.Until)
		}
	}
	mv.follow(old)
	mv.observed = mv.observedIndex()
	mv.followObserved(old)
	return mv
}

// setLive gives the view the nodes' live state, before anything is made
// from it.
func (mv *meshView) setLive(dyn map[string]nodeState) {
	mv.dyn, mv.versions = dyn, map[string]clientVersion{}
	for _, ds := range dyn {
		if _, ok := mv.versions[ds.Version]; !ok {
			mv.versions[ds.Version] = readVersion(ds.Version)
		}
	}
}

// kemHashOf returns the hash of n's ML-KEM key: from the view (nil: none)
// if it has the node with that key, which a node keeps for good.
func (mv *meshView) kemHashOf(n *model.Node) []byte {
	if mv != nil {
		if was, ok := mv.snap.Nodes[n.ID]; ok && mv.kemHash[n.ID] != nil && bytes.Equal(was.MLKEMStatic, n.MLKEMStatic) {
			return mv.kemHash[n.ID]
		}
	}
	return api.KEMHash(n.MLKEMStatic)
}

// follow takes over from old, the view before this one, the answers of the
// rules that still hold, and works out which maps the change from old to
// this view shows in. What it can't tell apart it leaves to be worked out
// again: an empty cache, and allGen, which has every map built anew.
//
// It compares what the two views were made from, never what somebody said
// had changed.
func (mv *meshView) follow(old *meshView) {
	if old == nil {
		mv.gen = 1
		mv.allGen = mv.gen
		return
	}
	mv.gen = old.gen + 1
	mv.allGen = mv.gen
	// The clock first: past old's until, or before its at, its answers are
	// of another time.
	if !old.holdsAt(mv.at) || !mv.rows.sameRules(&old.rows) {
		return
	}
	changed, ok := changedNodes(old.rows.nodes, mv.rows.nodes)
	if !ok {
		return
	}
	touched, moved := old.touched, old.moved
	if len(changed) == 0 {
		mv.vis = old.vis // not one row the rules read says anything else
	} else {
		var in map[string]bool
		mv.vis, in = old.vis.revised(mv, changed)
		touched, moved = cloned(touched), cloned(moved)
		for id := range in {
			touched[id] = mv.gen
		}
	}
	if !mv.rows.sameElsewhere(&old.rows) || !slices.Equal(mv.revoked, old.revoked) {
		return
	}
	for _, id := range changed {
		// Of what a map holds, two things come from nodes that are not in
		// it: the relays, and which DNS records stand under the name of a
		// node its own may not reach (customDNS).
		if old.isRelay(id) || mv.isRelay(id) || old.namesRecord(id) || mv.namesRecord(id) {
			return
		}
	}
	mv.allGen, mv.touched, mv.moved = old.allGen, touched, moved
}

func cloned(m map[string]uint64) map[string]uint64 {
	if m == nil {
		return map[string]uint64{}
	}
	return maps.Clone(m)
}

// followObserved is follow for where nodes are observed: a node that is no
// observer any more, or has become one, changes what is known of nodes that
// it talks to, in the maps of others that may not know it.
func (mv *meshView) followObserved(old *meshView) {
	if mv.allGen == mv.gen || mv.vis == old.vis {
		return // every map is built again, or no node's standing changed
	}
	for id, addrs := range mv.observed {
		if !slices.Equal(addrs, old.observed[id]) {
			mv.moved[id] = mv.gen
		}
	}
	for id := range old.observed {
		if _, ok := mv.observed[id]; !ok {
			mv.moved[id] = mv.gen
		}
	}
}

func (mv *meshView) isRelay(id string) bool {
	n, ok := mv.snap.Nodes[id]
	return ok && mv.snap.IsRelay(&n)
}

// namesRecord reports whether an operator's DNS record stands at or under
// the node's name.
func (mv *meshView) namesRecord(id string) bool {
	n, ok := mv.snap.Nodes[id]
	if !ok || len(mv.snap.DNSRecords) == 0 {
		return false
	}
	name := "." + n.Name + "." + mv.snap.Tranches[n.TrancheID].Name + "."
	return slices.ContainsFunc(mv.snap.DNSRecords, func(r model.DNSRecord) bool { return strings.Contains("."+r.Name, name) })
}

// maxRevised is up to how many changed nodes the peers of all the others
// are revised for: more (an import, a restore) and they are worked out
// anew.
const maxRevised = 32

// changedNodes lists the ids of the nodes that two views' rows (by id) tell
// apart as far as maps and the rules go: added, removed, or saying
// something else (sameInMaps). ok is false if they are more than
// maxRevised.
func changedNodes(was, is []*model.Node) (ids []string, ok bool) {
	for len(was) > 0 || len(is) > 0 {
		var order int
		switch {
		case len(was) == 0:
			order = 1
		case len(is) == 0:
			order = -1
		case was[0] == is[0]: // the same row
			was, is = was[1:], is[1:]
			continue
		default:
			order = cmp.Compare(was[0].ID, is[0].ID)
		}
		switch {
		case order < 0:
			ids, was = append(ids, was[0].ID), was[1:]
		case order > 0:
			ids, is = append(ids, is[0].ID), is[1:]
		default:
			if !sameInMaps(was[0], is[0]) {
				ids = append(ids, is[0].ID)
			}
			was, is = was[1:], is[1:]
		}
		if len(ids) > maxRevised {
			return nil, false
		}
	}
	return ids, true
}

// revised returns the cache for mv, whose rows differ from those vc was
// filled for in the nodes changed and in nothing else the rules read: the
// peers of every other node without the changed ones, and with them as they
// are now. in names the nodes whose own maps the change may show in: the
// changed ones, those whose peers they are or were, and those whose peers
// nobody had asked for (another sync may be building such a map right now,
// from the view before).
func (vc *visCache) revised(mv *meshView, changed []string) (next *visCache, in map[string]bool) {
	vc.mu.Lock()
	known := maps.Clone(vc.m)
	vc.mu.Unlock()
	next, in = &visCache{m: make(map[string][]visEntry, len(known))}, map[string]bool{}
	now := make([]*model.Node, len(changed)) // nil: deleted, or a relay
	for i, id := range changed {
		in[id] = true
		if n, ok := mv.snap.Nodes[id]; ok && !mv.snap.IsRelay(&n) {
			now[i] = &n
		}
	}
	for _, self := range mv.peers {
		if in[self.ID] {
			continue // asked again when its map is built
		}
		list, ok := known[self.ID]
		if !ok {
			in[self.ID] = true
			continue
		}
		mine := false // list is a copy
		for i, id := range changed {
			at, was := findEntry(list, id)
			var e visEntry
			is := false
			if now[i] != nil {
				e, is = mv.entry(self, now[i])
			}
			if !was && !is {
				continue
			}
			in[self.ID] = true
			if !mine {
				list, mine = slices.Clone(list), true
			}
			switch {
			case was && is:
				list[at] = e
			case was:
				list = slices.Delete(list, at, at+1)
			default:
				list = slices.Insert(list, at, e)
			}
		}
		next.m[self.ID] = list
	}
	return next, in
}

// mesh returns the view for the current store and live state, building it
// if the one at hand is for an earlier state or another time.
//
// It reads the store (Store.Watch, and Store.View to build): never call it
// inside a store view or update, where taking the store's read lock again
// can deadlock with a commit (finding #92).
func (c *Coordinator) mesh() *meshView { return c.viewOf(true) }

// storeView is mesh for a caller that asks only about the store
// (mapStands): what it holds of the live state may be from before.
func (c *Coordinator) storeView() *meshView { return c.viewOf(false) }

func (c *Coordinator) viewOf(live bool) *meshView {
	// One build at a time: the syncs a change wakes all want the same view.
	// The clock and the two counters are read under the lock too, so each
	// caller's are no older than those of the one before it: read outside,
	// callers arriving out of order would each find the view made for a
	// later moment than theirs, and build again.
	c.meshMu.Lock()
	defer c.meshMu.Unlock()
	now := c.Now().UTC()
	// Read before building: what lands in between is in the view, or makes
	// the next caller build again.
	seq, _ := c.Store.Watch()
	c.dynMu.Lock()
	gen := c.dynGen
	c.dynMu.Unlock()
	old := c.meshCur
	if old != nil && old.seq == seq && (old.dynGen == gen || !live) && old.holdsAt(now) {
		return old
	}
	if old != nil && old.seq == seq && old.holdsAt(now) {
		// Only the live state changed, and the view at hand still answers
		// for the store at this sequence and for this moment: the next view
		// is that one with the live state of now. Nothing of the store is
		// read again, so what it holds of the store, and what was worked
		// out from that alone (vis), is the same as a whole, never part
		// one snapshot and part another.
		mv := *old
		mv.setLive(c.dynSnapshot())
		mv.observed = mv.observedIndex()
		mv.dynGen = gen
		c.meshCur = &mv
		return &mv
	}
	var mv *meshView
	c.Store.View(func(v *store.View) error {
		mv = c.nextMeshView(v, now, old)
		// The sequence of what this read shows: it can't move in here.
		mv.seq, _ = c.Store.Watch()
		return nil
	})
	if mv != nil && (old == nil || old.seq != mv.seq) {
		c.sent.prune(mv.snap.Nodes) // nodes go only with a commit
		c.held.prune(mv.snap.Nodes)
		c.whole.prune(mv.snap.Nodes)
		c.keyChanges.prune(mv.snap.Nodes)
	}
	if mv == nil { // the store is closed (shutdown): an empty mesh
		mv = &meshView{at: now, seq: seq, snap: new(mapRows).snapshot(now), dyn: map[string]nodeState{}, vis: &visCache{m: map[string][]visEntry{}}}
		mv.follow(old)
	}
	mv.dynGen = gen
	c.meshCur = mv
	return mv
}

// nodeActive is Snapshot.Active for one node, from two rows instead of a
// decode of every table.
func nodeActive(r store.Reader, n *model.Node, now time.Time) bool {
	u, ok := store.Get(r, db.Users, n.OwnerUserID)
	return ok && policy.NodeActive(n, &u, now)
}
