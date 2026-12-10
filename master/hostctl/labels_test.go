// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"net/netip"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

func TestKeyLabels(t *testing.T) {
	s, _, err := store.Open(t.TempDir(), db.Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	host := store.Actor{Host: "test"}
	d := validate.Deployment{ControlHost: "hyperspace.teammirae.dev", RPID: "hyperspace.teammirae.dev", MeshDomain: "subspace.teammirae.dev",
		GateDomain: "midway.teammirae.dev", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	admin, err := db.Init(s, host, d, "admin", db.HardwareKeysWarn)
	if err != nil {
		t.Fatal(err)
	}
	key := func(id, nick, status string) model.Credential {
		return model.Credential{ID: id, UserID: admin.ID, RPID: d.RPID, CredentialID: []byte(id), COSEAlg: model.COSEAlgES256,
			PublicKey: []byte{1}, Nickname: nick, Status: status}
	}
	if err := s.Update(host, "test", func(tx *store.Tx) error {
		for _, c := range []model.Credential{
			key("aaaaaaaaaa", "blue", model.CredentialActive),
			key("bbbbbbbbbb", "", model.CredentialActive),
			key("cccccccccc", "old", model.CredentialRemoved),
			key("dddddddddd", "", model.CredentialRemoved),
		} {
			if err := store.Insert(tx, db.Credentials, c); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var m keyLabelMap
	s.View(func(v *store.View) error { m = keyLabels(v); return nil })
	for id, want := range map[string]string{
		"":           "-",
		"aaaaaaaaaa": "blue",
		"bbbbbbbbbb": "key-bbbbbb",
		"cccccccccc": "(removed) old",
		"dddddddddd": "(removed) key-dddddd",
		"eeeeeeeeee": "(removed) key-eeeeee", // no row at all
	} {
		if got := m.of(id); got != want {
			t.Errorf("of(%q) = %q, want %q", id, got, want)
		}
	}
}
