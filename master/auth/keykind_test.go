// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"net/netip"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/identity"
	"github.com/team-mirae/subspace/master/store"
)

// The hardware-key rule by role, key kind and setting: under "enforce" a
// superadmin uses hardware keys only, and an admin too unless passkeys are
// allowed for admins; users may use either. Under "warn", and on a store
// that has no setting yet, the rule says who falls short and refuses
// nobody. Whether the server has attestation roots plays no part (it used
// to be the switch): a key is what it was recorded as when it registered.
func TestKeyKindAtSignIn(t *testing.T) {
	st, _, err := store.Open(t.TempDir(), db.Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	host := store.Actor{Host: "host:test"}
	d := validate.Deployment{ControlHost: "control.example.test", RPID: "control.example.test", MeshDomain: "mesh.example.test",
		GateDomain: "gate.example.test", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	// As a store from before the setting: a config row without it.
	if err := st.Update(host, "init", func(tx *store.Tx) error {
		return store.Insert(tx, db.Config, db.ConfigRow{ID: db.ConfigID, Deployment: d})
	}); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: st, WA: &webauthn.Config{}}
	user := func(role string) model.User {
		return model.User{ID: role, Username: role, Status: model.UserActive, Roles: []string{role}}
	}
	const hw, pk, unknown = string(identity.HardwareKey), string(identity.Passkey), "" // unknown: registered when nothing was checked
	cases := []struct {
		role  string
		kind  string
		admPK bool
		short bool // falls short of what the role asks for
	}{
		{model.RoleSuperadmin, hw, false, false},
		{model.RoleSuperadmin, pk, true, true},
		{model.RoleSuperadmin, unknown, false, true},
		{model.RoleAdmin, hw, false, false},
		{model.RoleAdmin, pk, false, true},
		{model.RoleAdmin, unknown, false, true},
		{model.RoleAdmin, pk, true, false},
		{model.RoleUser, pk, false, false},
		{model.RoleUser, unknown, false, false},
		{model.RoleUser, hw, false, false},
	}
	for _, mode := range []string{"", db.HardwareKeysWarn, db.HardwareKeysEnforce} {
		if mode != "" {
			if err := st.Update(host, "config.set", func(tx *store.Tx) error {
				c, _ := store.Get(tx, db.Config, db.ConfigID)
				c.HardwareKeys = mode
				return store.Put(tx, db.Config, c)
			}); err != nil {
				t.Fatal(err)
			}
		}
		for _, c := range cases {
			s.KeyRules.AdminPasskeys = c.admPK
			st.View(func(v *store.View) error {
				short, refused := s.keyRule(v, user(c.role), c.kind)
				if short != c.short || refused != (c.short && mode == db.HardwareKeysEnforce) {
					t.Errorf("hardware_keys %q, %s with a %q key (admin passkeys %v): short %v, refused %v", mode, c.role, c.kind, c.admPK, short, refused)
				}
				return nil
			})
		}
	}
}
