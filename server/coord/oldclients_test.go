// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"slices"
	"testing"

	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// OldClients names the nodes whose last reported client is a release
// before v0.5.8 (what -withhold-from-old-clients waits for, finding #37);
// development builds and unknown versions count as current.
func TestOldClients(t *testing.T) {
	w := setup(t)
	versions := map[string]string{"a": "v0.5.7", "b": "v0.5.8", "c": "v0.5.13", "d": "dev", "e": "", "f": "v0.4.2"}
	for name, v := range versions {
		n := w.enroll(name, "core")
		if err := w.c.Store.Update(host, "test.version", func(tx *store.Tx) error {
			row, _ := store.Get(tx, db.Nodes, n.result.NodeID)
			row.ClientVersion = v
			return store.Put(tx, db.Nodes, row)
		}); err != nil {
			t.Fatal(err)
		}
	}
	if got := w.c.OldClients(); !slices.Equal(got, []string{"a", "f"}) {
		t.Fatalf("old clients %v, want [a f]", got)
	}
}
