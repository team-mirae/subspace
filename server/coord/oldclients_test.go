// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/hostctl"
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

	// hyperspace status names them. Run with no server (on the store
	// directly) it can't know the server's flags, and says so: it used to
	// say the flag was off whatever the service ran with.
	status := func(out hostctl.Response) string {
		t.Helper()
		if out.Error != "" {
			t.Fatal(out.Error)
		}
		for _, l := range strings.Split(out.Output, "\n") {
			if strings.Contains(l, "-withhold-from-old-clients") {
				return l
			}
		}
		return ""
	}
	req := hostctl.Request{Cmd: "status", Caller: "test"}
	if l := status(hostctl.Execute(w.c, req)); !strings.Contains(l, "is off; 2 nodes") || !strings.Contains(l, "a, f") {
		t.Fatalf("status, served, flag off: %q", l)
	}
	if l := status(hostctl.ExecuteOffline(w.c, req)); !strings.Contains(l, "unknown, no server is running") || strings.Contains(l, "is off") || !strings.Contains(l, "a, f") {
		t.Fatalf("status with no server: %q", l)
	}
	w.c.WithholdFromOldClients = true
	if l := status(hostctl.Execute(w.c, req)); l != "" {
		t.Fatalf("status, served, flag on: %q", l)
	}
}
