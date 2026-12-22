// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bytes"
	"crypto/sha256"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core/api"
)

// maxPins bounds the peers whose keys are remembered. A full store makes
// room only by forgetting a peer that has been in no map for pinKeep: a
// map with thousands of new node ids must not be a way to make the node
// forget the keys of the peers it has (a peer in the map is seen with
// every map). When there is no such peer, a new one is taken without being
// remembered, as it would be on first sight anyway. A peer of the map at
// hand is never the one forgotten, however long it was away: it would come
// back with whatever keys that map shows.
const (
	maxPins = 4096
	pinKeep = 90 * 24 * time.Hour
)

// pinStore remembers the keys each peer was first seen with, by node id
// (state.State.Pins).
//
// The coordinator never changes a node's keys: the store refuses a change
// under the same id, and a node that enrolls again gets a new one. So a
// signed map that shows a known id with other keys is not something the
// coordinator does in order. One that is compromised, or whoever holds its
// identity key, could otherwise swap a peer's keys for its own, also by
// leaving the peer out of one map and bringing it back with new keys in
// the next, and sit between the two nodes with nothing on either to notice
// (round 11). A node id it has not shown before is not covered: that takes
// peers checking what the coordinator tells each of them.
type pinStore struct {
	mu      sync.Mutex
	pins    map[string]state.PeerPin
	refused map[string]string // node id -> name, of the peers left out of the last map
	dirty   bool
}

func newPinStore(saved map[string]state.PeerPin) *pinStore {
	p := &pinStore{pins: map[string]state.PeerPin{}}
	for id, pin := range saved {
		p.pins[id] = pin
	}
	return p
}

// filter returns m without the peers whose keys are not the ones their
// node id was first seen with, and those peers' names; m itself is not
// changed. A peer seen for the first time is remembered as it is.
func (p *pinStore) filter(m *api.NetMap, now time.Time) (*api.NetMap, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	refused := map[string]string{}
	var here map[string]bool // the map's node ids, made when room is needed
	for i := range m.Peers {
		peer := &m.Peers[i]
		if peer.NodeID == "" || len(peer.WGPublicKey) == 0 {
			continue
		}
		wg := sha256.Sum256(peer.WGPublicKey)
		var kem []byte
		if len(peer.MLKEMStatic) != 0 {
			h := sha256.Sum256(peer.MLKEMStatic)
			kem = h[:]
		}
		pin, known := p.pins[peer.NodeID]
		learned := false
		switch {
		case !known:
			if len(p.pins) >= maxPins {
				if here == nil {
					here = make(map[string]bool, len(m.Peers))
					for j := range m.Peers {
						here[m.Peers[j].NodeID] = true
					}
				}
				if !p.forgetStaleLocked(now, here) {
					continue
				}
			}
			pin, learned = state.PeerPin{WG: wg[:], KEM: kem}, true
		case !bytes.Equal(pin.WG, wg[:]) || (pin.KEM != nil && kem != nil && !bytes.Equal(pin.KEM, kem)):
			name := peer.Name
			if name == "" {
				name = peer.NodeID
			}
			refused[peer.NodeID] = name
			continue
		case pin.KEM == nil && kem != nil:
			pin.KEM, learned = kem, true
		}
		// (When it was last seen is kept to the hour: the state is not
		// written again for that alone with every map.)
		if learned || now.Sub(pin.Seen) > time.Hour {
			pin.Seen = now
			p.pins[peer.NodeID], p.dirty = pin, true
		}
	}
	p.refused = refused
	if len(refused) == 0 {
		return m, nil
	}
	out := *m
	out.Peers = slices.DeleteFunc(slices.Clone(m.Peers), func(peer api.Peer) bool { return refused[peer.NodeID] != "" })
	// Nothing is admitted from it either, by its id or by its addresses.
	gone := map[string]bool{}
	for _, peer := range m.Peers {
		if refused[peer.NodeID] != "" {
			gone[peer.MeshIP4.String()], gone[peer.MeshIP6.String()] = true, true
		}
	}
	out.Inbound = nil
	for _, r := range m.Inbound {
		if refused[r.Peer] != "" {
			continue
		}
		r.Sources = slices.DeleteFunc(slices.Clone(r.Sources), func(s netip.Prefix) bool { return s.IsSingleIP() && gone[s.Addr().String()] })
		if len(r.Sources) > 0 {
			out.Inbound = append(out.Inbound, r)
		}
	}
	names := make([]string, 0, len(refused))
	for _, n := range refused {
		names = append(names, n)
	}
	sort.Strings(names)
	return &out, names
}

// forgetStaleLocked forgets the peer that was in a map longest ago, if
// that is more than pinKeep ago and it is not in here, the map being taken,
// and reports whether it did.
func (p *pinStore) forgetStaleLocked(now time.Time, here map[string]bool) bool {
	oldest, at := "", now.Add(-pinKeep)
	for id, pin := range p.pins {
		if pin.Seen.Before(at) && !here[id] {
			oldest, at = id, pin.Seen
		}
	}
	if oldest == "" {
		return false
	}
	delete(p.pins, oldest)
	p.dirty = true
	return true
}

// changed lists the node ids of the peers the last map was taken without,
// sorted: what the node reports to the coordinator.
func (p *pinStore) changed() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	ids := make([]string, 0, len(p.refused))
	for id := range p.refused {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// names lists the names of those peers, sorted, for status.
func (p *pinStore) names() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.refused))
	for _, n := range p.refused {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// snapshot returns the pins for saving, and whether they changed since the
// last snapshot.
func (p *pinStore) snapshot() (map[string]state.PeerPin, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]state.PeerPin, len(p.pins))
	for id, pin := range p.pins {
		out[id] = pin
	}
	dirty := p.dirty
	p.dirty = false
	return out, dirty
}

// clear forgets everything: the node is leaving this network.
func (p *pinStore) clear() {
	p.mu.Lock()
	p.pins, p.refused, p.dirty = map[string]state.PeerPin{}, nil, true
	p.mu.Unlock()
}

// pinned is m as this node takes it: without the peers whose keys changed
// under their node id (pinStore.filter). They are logged when the set of
// them changes, shown in status, and reported to the coordinator with the
// next sync.
func (s *session) pinned(m *api.NetMap) *api.NetMap {
	before := s.d.pins.names()
	out, refused := s.d.pins.filter(m, time.Now())
	if len(refused) > 0 && !slices.Equal(before, refused) {
		s.d.log.Error("a peer's keys are not the ones its node id had before: the coordinator never changes a node's keys, so the peer is left out (if this is unexpected, the coordinator may be compromised)", "peers", refused)
	}
	return out
}
