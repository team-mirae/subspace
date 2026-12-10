// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// `master repair` on a store whose last log record was damaged after it
// was written: a start refuses it, the command without the flag only
// reports, and with the flag the store opens again with the loss recorded.
func TestRepairDamagedStore(t *testing.T) {
	live := t.TempDir()
	who := store.Actor{Host: "host:test"}
	s, _, err := store.Open(live, db.Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	admin, err := db.Init(s, who, validate.Deployment{ControlHost: "c.example.com", RPID: "example.com", MeshDomain: "mesh.internal",
		GateDomain: "gate.example.org", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/16")}}, "alice", db.HardwareKeysWarn)
	if err != nil {
		t.Fatal(err)
	}
	admin.DisplayName = "changed"
	if err := s.Update(who, "user.edit", func(tx *store.Tx) error { return store.Put(tx, db.Users, admin) }); err != nil {
		t.Fatal(err)
	}
	// The files as a power cut would leave them, then one bit of the last
	// log record flipped.
	data := t.TempDir()
	for _, f := range []string{"log", "snapshot", "journal"} {
		b, err := os.ReadFile(filepath.Join(live, f))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if f == "log" {
			b[len(b)-10] ^= 0x01
		}
		if err := os.WriteFile(filepath.Join(data, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	var out bytes.Buffer
	if err := repair(data, false, who, &out); !errors.Is(err, store.ErrLostCommits) {
		t.Fatalf("without the flag: %v (%s)", err, out.String())
	}
	if err := repair(data, true, who, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"failed its checksum", "Given up: commit(s) ", store.LossAction} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if err := repair(data, false, who, &out); err != nil || !strings.Contains(out.String(), "nothing to repair") {
		t.Fatalf("after the repair: %v (%s)", err, out.String())
	}
	// The change of the lost commit is not there; the audit log has both
	// its row and the row of the decision.
	s, _, err = store.Open(data, db.Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.View(func(v *store.View) error {
		if u, _ := store.Get(v, db.Users, admin.ID); u.DisplayName == "changed" {
			t.Error("the damaged commit was applied")
		}
		return nil
	})
	rows, err := store.ListJournal(s, store.Audit)
	if err != nil || len(rows) < 2 || rows[len(rows)-1].Action != store.LossAction || rows[len(rows)-2].Action != "user.edit" {
		t.Fatalf("audit: %v %+v", err, rows)
	}
}
