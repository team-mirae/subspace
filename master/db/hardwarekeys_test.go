// SPDX-License-Identifier: BSD-2-Clause

package db

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/store"
)

// legacyStore is a store as master init wrote it before the hardware_keys
// setting existed: a config row without it. It is closed and opened again,
// so the row is read back from disk as an old store's would be.
func legacyStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	s, _, err := store.Open(dir, Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(hostActor, "init", func(tx *store.Tx) error {
		if err := store.Insert(tx, Config, ConfigRow{ID: ConfigID, Deployment: spec()}); err != nil {
			return err
		}
		return store.Insert(tx, Users, model.User{ID: NewID(), Username: "admin", Status: model.UserActive,
			Roles: []string{model.RoleSuperadmin}, CreatedAt: tx.Now()})
	}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, _, err = store.Open(dir, Schema, store.Options{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func hardwareKeysOf(s *store.Store) (mode string) {
	s.View(func(v *store.View) error { mode = HardwareKeys(v); return nil })
	return mode
}

// A store from before the setting reads as "not recorded", which enforces
// nothing; master serve records it once, as the rule stood: enforced only
// where the server ran with attestation roots (an upgrade never
// starts refusing the keys superadmins already sign in with).
func TestHardwareKeysOnAnOlderStore(t *testing.T) {
	// The row an old store holds has no such field, and a new one writes
	// none while the setting is unset.
	b, err := json.Marshal(ConfigRow{ID: ConfigID, Deployment: spec()})
	if err != nil || strings.Contains(string(b), "hardware_keys") {
		t.Fatalf("an unset setting is written out: %s, %v", b, err)
	}

	for _, c := range []struct {
		hadRoots bool
		want     string
	}{{false, HardwareKeysWarn}, {true, HardwareKeysEnforce}} {
		s := legacyStore(t)
		if got := hardwareKeysOf(s); got != "" {
			t.Fatalf("an older store reads as %q", got)
		}
		seq := s.Seq()
		mode, migrated, err := MigrateHardwareKeys(s, hostActor, c.hadRoots)
		if err != nil || !migrated || mode != c.want || hardwareKeysOf(s) != c.want {
			t.Fatalf("attestation roots %v: recorded %q (migrated %v, stored %q), %v; want %q", c.hadRoots, mode, migrated, hardwareKeysOf(s), err, c.want)
		}
		if s.Seq() != seq+1 {
			t.Fatal("recording the setting is not one commit")
		}
		// Recorded once: a later start changes nothing, whatever the
		// server is given then (filling in the roots file must not turn
		// enforcement on by itself).
		mode, migrated, err = MigrateHardwareKeys(s, hostActor, !c.hadRoots)
		if err != nil || migrated || mode != c.want || s.Seq() != seq+1 {
			t.Fatalf("second start: %q, migrated %v, %v", mode, migrated, err)
		}
	}
}

// A new network's setting is written by init and is one of the two values;
// once recorded it can be changed, not dropped.
func TestHardwareKeysSetting(t *testing.T) {
	f := newFixture(t) // Init with HardwareKeysWarn
	if got := hardwareKeysOf(f.s); got != HardwareKeysWarn {
		t.Fatalf("after init: %q", got)
	}
	set := func(mode string) func(tx *store.Tx) error {
		return func(tx *store.Tx) error {
			c, _ := store.Get(tx, Config, ConfigID)
			c.HardwareKeys = mode
			return store.Put(tx, Config, c)
		}
	}
	f.mustUpdate(t, set(HardwareKeysEnforce))
	if got := hardwareKeysOf(f.s); got != HardwareKeysEnforce {
		t.Fatalf("after set: %q", got)
	}
	f.mustFail(t, "an unknown value", "want enforce or warn", set("off"))
	f.mustFail(t, "unsetting", "can't be unset", set(""))
	f.mustFail(t, "a writer that drops it", "can't be unset", func(tx *store.Tx) error {
		return store.Put(tx, Config, ConfigRow{ID: ConfigID, Deployment: spec()})
	})

	s, _, err := store.Open(t.TempDir(), Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, bad := range []string{"", "off", "on"} {
		if _, err := Init(s, hostActor, spec(), "admin", bad); err == nil {
			t.Fatalf("init accepted hardware_keys %q", bad)
		}
	}
	if _, err := Init(s, hostActor, spec(), "admin", HardwareKeysEnforce); err != nil || hardwareKeysOf(s) != HardwareKeysEnforce {
		t.Fatalf("init with enforce: %q, %v", hardwareKeysOf(s), err)
	}
}
