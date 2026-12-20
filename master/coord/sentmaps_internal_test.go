// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"testing"

	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// What a deleted node was last sent is forgotten once a commit takes the
// node away; what the other nodes were sent is kept.
func TestSentMapsForgetDeletedNodes(t *testing.T) {
	w := newBenchMesh(t, 3, 1)
	c := w.c
	for _, n := range w.nodes {
		c.sent.put(n.ID, sentMap{version: 1})
	}
	c.mesh()
	for _, n := range w.nodes {
		if _, ok := c.sent.get(n.ID); !ok {
			t.Fatalf("%s: the map sent to a node that exists was forgotten", n.Name)
		}
	}
	gone := w.nodes[0]
	if err := c.Store.Update(store.Actor{Host: "host:test"}, "node.delete", func(tx *store.Tx) error {
		return store.Delete(tx, db.Nodes, gone.ID)
	}); err != nil {
		t.Fatal(err)
	}
	c.mesh()
	if _, ok := c.sent.get(gone.ID); ok {
		t.Fatal("the map sent to a deleted node is still kept")
	}
	for _, n := range w.nodes[1:] {
		if _, ok := c.sent.get(n.ID); !ok {
			t.Fatalf("%s: the map sent to a node that exists was forgotten", n.Name)
		}
	}
}
