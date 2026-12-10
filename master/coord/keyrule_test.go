// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"net/http"
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// The hardware-key rule reaches what a touch approved earlier: an
// SSH touch window opened with a key that would no longer sign its owner
// in (they became an admin, and the rule is enforced) covers nothing, and
// neither does an approval made with it that was not yet redeemed.
func TestSSHTouchEndsUnderHardwareKeyRule(t *testing.T) {
	r := newTouchRig(t)
	w := r.w
	setMode := func(mode string) {
		t.Helper()
		if err := w.c.Store.Update(host, "config.set", func(tx *store.Tx) error {
			c, _ := store.Get(tx, db.Config, db.ConfigID)
			c.HardwareKeys = mode
			return store.Put(tx, db.Config, c)
		}); err != nil {
			t.Fatal(err)
		}
	}
	setRole := func(role string) {
		t.Helper()
		if err := w.c.Store.Update(host, "user.role", func(tx *store.Tx) error {
			u, _ := store.Get(tx, db.Users, w.alice.ID)
			u.Roles = []string{role}
			return store.Put(tx, db.Users, u)
		}); err != nil {
			t.Fatal(err)
		}
	}
	// A user's passkey under the enforced rule: nothing changes for them.
	setMode(db.HardwareKeysEnforce)
	tok := r.touch("web1", "alice")
	r.want(tok, "web1", "alice", http.StatusOK)
	// Made an admin: the key (no hardware key) signs them in no more, and
	// the window it opened is over.
	setRole(model.RoleAdmin)
	r.want(tok, "web1", "alice", http.StatusPreconditionRequired)
	// Not enforced: an admin's passkey counts, and its touch covers the
	// login again for as long as the rule stays off.
	setMode(db.HardwareKeysWarn)
	tok = r.touch("web1", "alice")
	r.want(tok, "web1", "alice", http.StatusOK)
	code, resp := r.ask(api.SSHCertRequest{Target: "web2", Principal: "alice"})
	if code != http.StatusPreconditionRequired {
		t.Fatalf("ask: %d", code)
	}
	r.approve(resp.Approval)
	setMode(db.HardwareKeysEnforce)
	r.want(tok, "web1", "alice", http.StatusPreconditionRequired)
	if code, resp := r.ask(api.SSHCertRequest{Target: "web2", Principal: "alice", Approval: resp.Approval}); code == http.StatusOK || resp.Certificate != "" {
		t.Fatalf("an approval made with an admin's passkey was redeemed after the rule was enforced: %d", code)
	}
}
