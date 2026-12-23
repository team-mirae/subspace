// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"slices"
	"strings"
	"sync"

	"github.com/team-mirae/subspace/core/model"
)

// maxKeyChanges is how many peers one log line about changed keys names.
const maxKeyChanges = 16

// keyChanges is what nodes report of peers they left out of their maps
// because those peers' keys are not the ones they first saw under the same
// node ids (api.SyncRequest.KeyChanges), and what the log says of it.
type keyChanges struct {
	mu sync.Mutex
	m  map[string]keyChange // by the reporting node's id; only while there is something in it
}

type keyChange struct {
	now    []string // the peers in the node's last report, sorted
	logged []string // those the log names (none: it says nothing of this node, or that it is over)
}

// report records the peers a node now reports.
func (k *keyChanges) report(nodeID string, peers []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	e := k.m[nodeID]
	e.now = peers
	k.setLocked(nodeID, e)
}

func (k *keyChanges) setLocked(nodeID string, e keyChange) {
	if len(e.now)+len(e.logged) == 0 {
		delete(k.m, nodeID)
		return
	}
	if k.m == nil {
		k.m = map[string]keyChange{}
	}
	k.m[nodeID] = e
}

// prune forgets the nodes that are no longer in nodes.
func (k *keyChanges) prune(nodes map[string]model.Node) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for id := range k.m {
		if _, ok := nodes[id]; !ok {
			delete(k.m, id)
		}
	}
}

// logKeyChanges logs what a node reports of its peers' keys, if the log
// doesn't say it yet. This coordinator never changes a node's keys: either
// its store was changed behind it, or the node is being sent maps this
// coordinator didn't make.
//
// It is an alarm, and the node chooses when to raise it: the log has one for
// each node an hour. Every sync comes here, also one whose report is as it
// was, so what changed within the hour is logged when the hour is over. That
// the node reports none any more is said at once: only an alarm that was
// logged can end.
func (c *Coordinator) logKeyChanges(nodeID string) {
	k := &c.keyChanges
	k.mu.Lock()
	defer k.mu.Unlock()
	e, ok := k.m[nodeID]
	if !ok || slices.Equal(e.now, e.logged) {
		return
	}
	if len(e.now) == 0 {
		c.Log.Info("a node no longer reports peers whose keys changed", "node", nodeID)
	} else {
		if ok, _ := c.take(limitWarn, "keys "+nodeID); !ok {
			return
		}
		c.Log.Error("a node reports peers whose keys are not the ones it first saw under their node ids, and has left them out; a node's keys never change here, so check the store and this host", "node", nodeID, "peers", e.now)
	}
	e.logged = e.now
	k.setLocked(nodeID, e)
}

// peersAmong returns those of ids that are peers of a node, each once,
// sorted, at most maxKeyChanges: in the map it was last sent, or by the
// rules of now (after a restart there is no record of that map). A node
// left nobody else out of a map, so nothing else it names is logged.
func (c *Coordinator) peersAmong(nodeID string, ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	sent, _ := c.sent.get(nodeID)
	mv := c.storeView()
	var now []visEntry
	if self, ok := mv.snap.Nodes[nodeID]; ok {
		now = mv.visible(&self)
	}
	var out []string
	for _, id := range ids {
		_, was := sent.peers[id]
		if !was {
			_, was = findEntry(now, id)
		}
		if was {
			out = append(out, strings.Clone(id)) // not the whole request with it
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), maxKeyChanges)]
}
