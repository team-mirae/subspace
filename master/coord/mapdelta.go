// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

// heldMaps keeps the maps nodes were sent, as they were signed, for the
// clients that take the next one as what changed in the one they hold
// (api.SyncCapMapDelta). A map is resent for every change of any peer's
// address and at half its lease, and all but a few hundred bytes of it are
// what the node has already: 130 kB with 100 peers, of which 5 kB, most of
// that the signature, say anything new.
//
// A node has at most two here: the one it holds, as its last request said,
// and the last one sent since. Which of the two it holds is known only when
// it asks again, by the hash in its request: a map sent to a laptop that had
// just gone to sleep never arrived, and the next one is then made from the
// one before it.
//
// They are in memory only. What is not here (a restart, no room) costs
// bytes and nothing else: the node's next map goes out whole.
type heldMaps struct {
	mu    sync.Mutex
	m     map[string]nodeMaps
	bytes int // of all payloads
	max   int // the most bytes to keep (0: maxHeldMaps)
}

// nodeMaps are one node's maps; either may be missing (nil).
type nodeMaps struct {
	held *heldMap // the one it said it holds
	sent *heldMap // the last one sent since
}

func (n nodeMaps) size() (bytes int) {
	for _, m := range []*heldMap{n.held, n.sent} {
		if m != nil {
			bytes += len(m.payload)
		}
	}
	return bytes
}

// last is when the newer of the two was sent.
func (n nodeMaps) last() time.Time {
	if n.sent != nil {
		return n.sent.sent
	}
	return n.held.sent
}

type heldMap struct {
	hash    [sha256.Size]byte // of payload (api.MapHash)
	payload []byte
	// peers are the node ids of the map's peers: a node that holds the map
	// holds their ML-KEM keys. Shared with sentMap.peers; read only.
	peers map[string]struct{}
	sent  time.Time
}

// maxHeldMaps bounds the memory the maps take: a map is about 1 kB per peer,
// so this is 700 nodes that have 100 peers each.
const maxHeldMaps = 64 << 20

// named returns the map a node says it holds (api.SyncRequest.MapHash), if
// it is here, and forgets the node's other ones: it doesn't hold them.
func (h *heldMaps) named(nodeID string, hash []byte) *heldMap {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := h.m[nodeID]
	var held *heldMap
	for _, m := range []*heldMap{n.held, n.sent} {
		if m != nil && bytes.Equal(m.hash[:], hash) {
			held = m
		}
	}
	h.setLocked(nodeID, nodeMaps{held: held})
	return held
}

// keep adds a map that is about to be sent to a node, in place of one sent
// since the node last said what it holds. (Two syncs of a node can both come
// here after that: a newer one ends the one before it, which may be about to
// answer. The newer map stays then, whichever comes first.) Without room
// for it, the maps of nodes that were sent nothing for a lease go first
// (they are away, or gone); if that is not enough, the map isn't kept.
func (h *heldMaps) keep(nodeID string, m heldMap) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if n := h.m[nodeID]; n.sent != nil {
		if n.sent.sent.After(m.sent) {
			return
		}
		h.setLocked(nodeID, nodeMaps{held: n.held})
	}
	most := h.max
	if most == 0 {
		most = maxHeldMaps
	}
	if h.bytes+len(m.payload) > most {
		for id, n := range h.m {
			if m.sent.Sub(n.last()) >= api.NetMapLeaseValid {
				h.setLocked(id, nodeMaps{})
			}
		}
		if h.bytes+len(m.payload) > most {
			return
		}
	}
	h.setLocked(nodeID, nodeMaps{held: h.m[nodeID].held, sent: &m})
}

// prune forgets the maps of nodes that are no longer in nodes.
func (h *heldMaps) prune(nodes map[string]model.Node) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id := range h.m {
		if _, ok := nodes[id]; !ok {
			h.setLocked(id, nodeMaps{})
		}
	}
}

// setLocked makes n all there is here of a node, and counts it.
func (h *heldMaps) setLocked(nodeID string, n nodeMaps) {
	h.bytes += n.size() - h.m[nodeID].size()
	if n == (nodeMaps{}) {
		delete(h.m, nodeID)
		return
	}
	if h.m == nil {
		h.m = map[string]nodeMaps{}
	}
	h.m[nodeID] = n
}

// hasKey reports whether the node that made a sync request holds the ML-KEM
// key of peer, so that its map may name the key by hash (fillKEM). It does
// for the peers of the map it holds: the one last sent to it (last, if it
// holds that), or the one it named (base).
//
// A node may also hold a map there is no record of here: this coordinator
// has restarted, or the last map it sent never arrived. Every peer's key
// used to go out again then, to every node after each restart: three
// quarters of a map. But a node that holds a map holds the keys of that
// map's peers, and which peers those are is a good guess: the ones it has
// now, but for those that enrolled lately. A wrong guess (the peer was not
// one of this node's then) costs the node one more request: it takes no map
// with a key missing, and asks for all of them (api.SyncRequest.NeedKEM).
func hasKey(req *api.SyncRequest, last *sentMap, holds bool, base *heldMap, peer model.Node, now time.Time) bool {
	switch {
	case holds:
		_, ok := last.peers[peer.ID]
		return ok
	case base != nil:
		_, ok := base.peers[peer.ID]
		return ok
	}
	return (req.KnownVersion != 0 || len(req.MapHash) != 0) && now.Sub(peer.CreatedAt) >= api.NetMapLeaseValid
}

// changesIn returns sm as what changed in base, the map the node holds, or
// nil if it goes whole: base is none that is here (nil), or hardly any of sm
// is in it.
func changesIn(base *heldMap, sm api.SignedNetMap) []byte {
	if base != nil {
		if d := sm.Delta(base.payload); len(d)-len(sm.Sig) < len(sm.Payload)*3/4 {
			return d
		}
	}
	return nil
}

// writeMap answers a sync with a signed map: as delta, or whole if that is
// nil (changesIn). Only a whole one is compressed (writeLargeJSON): what is
// left of a change is mostly signature and hashes.
func writeMap(w http.ResponseWriter, r *http.Request, sm api.SignedNetMap, delta []byte) {
	if delta == nil {
		writeLargeJSON(w, r, sm)
		return
	}
	w.Header().Set("Content-Type", api.ContentTypeMapDelta)
	w.WriteHeader(http.StatusOK)
	w.Write(delta)
}
