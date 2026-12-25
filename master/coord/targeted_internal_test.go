// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// mapStands says yes only when nothing a map is built from has moved: what
// the store's snapshots since say of every map, of the node and of each of
// its peers, and the live state of the node and of each of its peers.
func TestMapStands(t *testing.T) {
	now := time.Now()
	c := bareCoordinator(now)
	touch := func(ids ...string) {
		c.dynMu.Lock()
		c.touchLocked(ids...)
		c.dynMu.Unlock()
	}
	touch("early") // before the map was built
	_, _, mark, _, _ := func() (uint64, uint64, uint64, <-chan struct{}, <-chan struct{}) {
		c.dynMu.Lock()
		defer c.dynMu.Unlock()
		return 0, c.dynVersion, c.dynMark, nil, c.dynChanged
	}()
	last := sentMap{version: 7, gen: 40, mark: mark, peers: map[string]struct{}{"peer": {}, "early": {}}}
	// The view the map was built from, and one of nine snapshots later,
	// whose changes were all in other maps.
	same := &meshView{gen: 40, allGen: 31}
	later := func(touched, moved string) *meshView {
		return &meshView{gen: 49, allGen: 31, touched: map[string]uint64{"self": 40, "stranger": 48, "peer": 48, touched: 45},
			moved: map[string]uint64{"early": 40, "stranger": 48, moved: 45}}
	}
	for what, mv := range map[string]*meshView{"the view it was built from": same, "a later view that shows nothing new to it": later("", "")} {
		if !c.mapStands("self", &last, mv) {
			t.Errorf("%s: the map doesn't stand", what)
		}
	}
	for what, f := range map[string]func(*sentMap) *meshView{
		"a commit that may show in any map":  func(*sentMap) *meshView { return &meshView{gen: 41, allGen: 41} },
		"a commit that shows in its own map": func(*sentMap) *meshView { return later("self", "") },
		"a commit that shows of a peer":      func(*sentMap) *meshView { return later("", "peer") },
		"no record of what it was from":      func(m *sentMap) *meshView { m.gen = 0; return same },
		"no record, and the first view":      func(m *sentMap) *meshView { m.gen = 0; return &meshView{} },
		"a view before the map's":            func(*sentMap) *meshView { return &meshView{gen: 39, allGen: 31} },
	} {
		m := last
		if c.mapStands("self", &m, f(&m)) {
			t.Errorf("%s: the map stands", what)
		}
	}
	touch("stranger")
	if !c.mapStands("self", &last, same) || !c.mapStands("self", &last, later("", "")) {
		t.Error("a change of a node that is not in the map: the map doesn't stand")
	}
	for _, id := range []string{"peer", "self"} {
		cc := bareCoordinator(now)
		cc.dynMark = mark
		cc.dynMu.Lock()
		cc.touchLocked(id)
		cc.dynMu.Unlock()
		if cc.mapStands("self", &last, same) {
			t.Errorf("a change of %s: the map stands", id)
		}
	}
	c.dynMu.Lock()
	c.touchAllLocked()
	c.dynMu.Unlock()
	if c.mapStands("self", &last, same) {
		t.Error("a change that may show in every map: the map stands")
	}
}

// What a sync confirms is the map it compared, not whatever is on record: of
// two syncs of one node that overlap, the older may be done only after the
// newer has put another map there.
func TestConfirmIsOfTheMapCompared(t *testing.T) {
	var s sentMaps
	s.put("node", sentMap{version: 8, gen: 40, mark: 5})
	s.confirm("node", 7, 49, 9)
	if sm, _ := s.get("node"); sm.gen != 40 || sm.mark != 5 {
		t.Errorf("version 7 was compared, and version 8 counts as compared with snapshot %d, mark %d", sm.gen, sm.mark)
	}
	s.confirm("node", 8, 49, 9)
	if sm, _ := s.get("node"); sm.version != 8 || sm.gen != 49 || sm.mark != 9 {
		t.Errorf("version 8 was compared, and the record says %d, snapshot %d, mark %d", sm.version, sm.gen, sm.mark)
	}
	s.confirm("gone", 8, 49, 9)
	if _, ok := s.get("gone"); ok {
		t.Error("a map nobody was sent is on record")
	}
}

// A node's report shows in the maps that hold the node, and in those that
// hold a peer it sees at another address than before.
func TestUpdateStateTouchesWhatItShowsIn(t *testing.T) {
	now := time.Now()
	c := bareCoordinator(now)
	ap := netip.MustParseAddrPort
	obs := func(peer, addr string) api.ObservedEndpoint { return api.ObservedEndpoint{Peer: peer, Addr: ap(addr)} }
	touchedSince := func(mark uint64) []string {
		c.dynMu.Lock()
		defer c.dynMu.Unlock()
		var ids []string
		for id, m := range c.dynTouched {
			if m > mark {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		return ids
	}
	st := nodeState{WGPort: 1, Observed: []api.ObservedEndpoint{obs("a", "192.0.2.1:1"), obs("b", "192.0.2.2:1")}}
	c.updateState("n", "owner", st, false)
	if got := touchedSince(0); !slices.Equal(got, []string{"a", "b", "n"}) {
		t.Fatalf("a first report touched %v", got)
	}
	mark := c.dynMark
	c.updateState("n", "owner", st, false) // the same again
	if got := touchedSince(mark); len(got) != 0 {
		t.Fatalf("the same report again touched %v", got)
	}
	st.WGPort = 2 // its own state alone
	c.updateState("n", "owner", st, false)
	if got := touchedSince(mark); !slices.Equal(got, []string{"n"}) {
		t.Fatalf("a change of the node's own port touched %v", got)
	}
	mark = c.dynMark
	st.Observed = []api.ObservedEndpoint{obs("a", "192.0.2.1:1"), obs("b", "192.0.2.9:1"), obs("c", "192.0.2.3:1")}
	c.updateState("n", "owner", st, false)
	if got := touchedSince(mark); !slices.Equal(got, []string{"b", "c", "n"}) {
		t.Fatalf("another address for b, and c seen for the first time, touched %v", got)
	}
	mark = c.dynMark
	st.Observed = st.Observed[:1] // b and c no longer seen
	c.updateState("n", "owner", st, false)
	if got := touchedSince(mark); !slices.Equal(got, []string{"b", "c", "n"}) {
		t.Fatalf("b and c no longer seen touched %v", got)
	}
	// A quarantined node's report is in no other map, and in its own.
	mark = c.dynMark
	ver := c.dynVersion
	st.WGPort = 3
	c.updateState("n", "owner", st, true)
	if got := touchedSince(mark); !slices.Equal(got, []string{"n"}) || c.dynVersion != ver {
		t.Fatalf("a quiet report touched %v, version moved by %d", got, c.dynVersion-ver)
	}
}

// A map may be built from a view while the next one is made. The next one
// then can't know who the node's peers were, and so can't say that the map
// stands: here it lacks what a commit in between took away.
func TestAMapFromTheViewBeforeIsBuiltAgain(t *testing.T) {
	w := newBenchMesh(t, 4, 2)
	c, self, peer := w.c, w.nodes[0].ID, w.nodes[2]
	before := c.mesh()
	_, _, mark, _, _ := c.versions()
	peer.OwnerUserID = w.nodes[1].OwnerUserID
	w.put(t, peer)
	after := c.mesh()
	m, _, err := c.buildNetMap(before, self, 1, c.Now())
	if err != nil {
		t.Fatal(err)
	}
	last := sentMap{version: 1, gen: before.gen, mark: mark, peers: map[string]struct{}{}}
	for _, p := range m.Peers {
		last.peers[p.NodeID] = struct{}{}
	}
	if _, ok := last.peers[peer.ID]; !ok || after.gen == before.gen || after.allGen > before.gen {
		t.Fatal("the test shows nothing")
	}
	if c.mapStands(self, &last, after) {
		t.Error("the map with another user's node in it is said to stand")
	}
}

// What changes of one node is built for the nodes it shows in: its peers,
// and not the peers of its peers. (Not so a quarantine: the certificates it
// revokes are in every map.)
func TestACommitBuildsOnlyTheMapsItShowsIn(t *testing.T) {
	w := newBenchMesh(t, 20, 4) // node i is user i%4's
	c := w.c
	// Every node may use node 1 (those of its tranche and of more trusted
	// ones): what one user's nodes have to do with another's.
	if err := c.Store.Update(viewActor, "test", func(tx *store.Tx) error {
		p := policy.Default()
		p.Rules = append(p.Rules, policy.Rule{From: "*", To: "node:" + w.nodes[1].ID, Ports: []model.PortRange{{Proto: "tcp", From: 443, To: 443}}})
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: p})
	}); err != nil {
		t.Fatal(err)
	}
	w.wakeAll(t)
	n := w.nodes[12]
	n.ExitUsers = []string{n.OwnerUserID}
	w.put(t, n)
	for i, nd := range w.nodes {
		before := c.mapBuilds.Load()
		c.wake(t, nd.ID)
		built := c.mapBuilds.Load() != before
		if shows := i%4 == 0 || i == 1; built != shows {
			t.Errorf("node %d's map was built again: %v, want %v", i, built, shows)
		}
	}
}

// The same with syncs that are woken while commits go on, as they are in
// the master: whichever view a map was built from, once it is quiet a map
// that is said to stand is the one the node would be sent.
func TestMapsThatStandAfterSyncsRanBesideCommits(t *testing.T) {
	const syncs = 4
	w := newBenchMesh(t, 24, 3)
	c := w.c
	for round := range 40 {
		var quiet atomic.Bool
		var wg sync.WaitGroup
		for g := range syncs {
			wg.Go(func() {
				for i := g; ; i += syncs {
					last := quiet.Load() // one more after the last commit
					c.wake(t, w.nodes[i%len(w.nodes)].ID)
					if last {
						return
					}
				}
			})
		}
		for i := range 6 {
			n := &w.nodes[(round*7+i*5)%len(w.nodes)]
			switch (round + i) % 4 {
			case 0: // no map shows it
				n.LastCredentialID = db.NewID()
			case 1:
				n.OwnerUserID = w.nodes[(round+i)%3].OwnerUserID
			case 2:
				n.RestrictScope = [2]string{"", "node:" + w.nodes[i].ID}[round%2]
			case 3:
				n.ExitUsers = [2][]string{nil, {w.nodes[i%3].OwnerUserID}}[round/2%2]
			}
			w.put(t, *n)
		}
		quiet.Store(true)
		wg.Wait()
		for _, nd := range w.nodes {
			last, ok := c.sent.get(nd.ID)
			if !ok || !c.mapStands(nd.ID, &last, c.storeView()) {
				continue
			}
			m, plan, err := c.buildNetMap(c.mesh(), nd.ID, 1, c.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			if mapDigest(m, plan) != last.digest {
				t.Fatalf("round %d: a map that is an old one is said to stand", round)
			}
		}
	}
}
