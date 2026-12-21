// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"net/netip"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// mapStands says yes only when nothing a map is built from has moved: the
// store's sequence, the time span of the view, and the live state of the
// node and of each of its peers.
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
	last := sentMap{version: 7, based: true, seq: 40, mark: mark, at: now.Add(-time.Minute), until: now.Add(time.Hour),
		peers: map[string]struct{}{"peer": {}, "early": {}}}
	if !c.mapStands("self", &last, 40, now) {
		t.Fatal("a map built from the current state doesn't stand")
	}
	for what, f := range map[string]func(*sentMap) (uint64, time.Time){
		"another store sequence":        func(*sentMap) (uint64, time.Time) { return 41, now },
		"no record of what it was from": func(m *sentMap) (uint64, time.Time) { m.based = false; return 40, now },
		"the view's time is over":       func(*sentMap) (uint64, time.Time) { return 40, now.Add(time.Hour) },
		"a time before the view":        func(*sentMap) (uint64, time.Time) { return 40, now.Add(-2 * time.Minute) },
	} {
		m := last
		if seq, at := f(&m); c.mapStands("self", &m, seq, at) {
			t.Errorf("%s: the map stands", what)
		}
	}
	touch("stranger")
	if !c.mapStands("self", &last, 40, now) {
		t.Error("a change of a node that is not in the map: the map doesn't stand")
	}
	for _, id := range []string{"peer", "self"} {
		cc := bareCoordinator(now)
		cc.dynMark = mark
		cc.dynMu.Lock()
		cc.touchLocked(id)
		cc.dynMu.Unlock()
		if cc.mapStands("self", &last, 40, now) {
			t.Errorf("a change of %s: the map stands", id)
		}
	}
	c.dynMu.Lock()
	c.touchAllLocked()
	c.dynMu.Unlock()
	if c.mapStands("self", &last, 40, now) {
		t.Error("a change that may show in every map: the map stands")
	}
	// A view without an end holds for any later time.
	open := sentMap{based: true, seq: 1, at: now}
	if cc := bareCoordinator(now); !cc.mapStands("self", &open, 1, now.Add(1000*time.Hour)) {
		t.Error("a view with no end: the map doesn't stand")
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
