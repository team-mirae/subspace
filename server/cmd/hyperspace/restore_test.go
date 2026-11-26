// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/server/ca"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

var testHost = store.Actor{Host: "host:test"}

// backupAt opens a store whose clock reads at, commits users, and returns
// its backup.
func backupAt(t *testing.T, at time.Time, users ...string) ([]byte, store.BackupInfo) {
	t.Helper()
	s, _, err := store.Open(t.TempDir(), db.Schema, store.Options{Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d := validate.Deployment{ControlHost: "hyperspace.teammirae.dev", RPID: "hyperspace.teammirae.dev", MeshDomain: "subspace.teammirae.dev",
		GateDomain: "zeropoint.teammirae.dev", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	if _, err := db.Init(s, testHost, d, "admin"); err != nil {
		t.Fatal(err)
	}
	for _, name := range users {
		if err := s.Update(testHost, "user.add", func(tx *store.Tx) error {
			return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: name, Status: model.UserActive, Roles: []string{model.RoleMember}, CreatedAt: tx.Now()})
		}); err != nil {
			t.Fatal(err)
		}
	}
	data, info, err := s.Backup()
	if err != nil {
		t.Fatal(err)
	}
	return data, info
}

// Finding #69: restore accepted any backup the KEK opens, and showed
// nothing of its age. Someone who can write to the backup bucket (and has
// no KEK) could put an older backup under the newest name; restoring it
// brings back revoked nodes, suspended users and removed keys.
func TestRestoreRefusesABackupOlderThanTheReference(t *testing.T) {
	kek, _ := ca.NewKEK(make([]byte, 32))
	oldAt := time.Date(2026, 11, 20, 3, 0, 5, 250e6, time.UTC)
	newAt := time.Date(2026, 11, 26, 3, 5, 11, 900e6, time.UTC)
	oldData, oldInfo := backupAt(t, oldAt)
	newData, newInfo := backupAt(t, newAt, "alice", "bob")
	oldFile := kek.SealBackup(oldData, oldInfo.Seq, oldInfo.Time)
	newFile := kek.SealBackup(newData, newInfo.Seq, newInfo.Time)
	// The names `hyperspace backup` gives them.
	name := func(i store.BackupInfo) string {
		return fmt.Sprintf("hyperspace-%s-seq%d.ssbk", i.Time.UTC().Format("20060102T150405Z"), i.Seq)
	}
	oldName, newName := name(oldInfo), name(newInfo)

	open := func(blob []byte, ref string, allow bool) (string, store.BackupInfo, error) {
		var out bytes.Buffer
		_, info, err := openBackup(kek, blob, ref, allow, &out)
		return out.String(), info, err
	}

	// No reference: it restores as before, but now says what it is.
	out, info, err := open(newFile, "", false)
	if err != nil || info.Seq != newInfo.Seq || !strings.Contains(out, fmt.Sprintf("store seq %d, snapshot taken 2026-11-26T03:05:11Z", newInfo.Seq)) || !strings.Contains(out, "No -newer-than") {
		t.Fatalf("no reference: %v\n%s", err, out)
	}
	// The newest backup against its own name (as listed in the bucket).
	if out, _, err := open(newFile, "/backups/"+newName, false); err != nil || !strings.Contains(out, "Not older") {
		t.Fatalf("newest backup, its own name as the reference: %v\n%s", err, out)
	}
	// The attack: the old backup's bytes, stored under the newest name.
	out, _, err = open(oldFile, newName, false)
	if err == nil || !strings.Contains(err.Error(), "older than the reference") || !strings.Contains(err.Error(), "-allow-older") {
		t.Fatalf("an older backup passed for the newest: %v\n%s", err, out)
	}
	if !strings.Contains(out, "snapshot taken 2026-11-20T03:00:05Z") {
		t.Fatalf("the refusal doesn't show the backup's real age:\n%s", out)
	}
	// Deliberately restoring the older one.
	if out, info, err := open(oldFile, newName, true); err != nil || info.Seq != oldInfo.Seq || !strings.Contains(out, "OLDER") {
		t.Fatalf("-allow-older: %v\n%s", err, out)
	}
	// Other forms of reference.
	for ref, older := range map[string]bool{
		"2026-11-26":                      false, // the day it was taken
		"2026-11-26T03:05:11Z":            false,
		"2026-11-26T03:07:00Z":            true,
		"2026-11-27":                      true,
		fmt.Sprint("seq:", newInfo.Seq):   false,
		fmt.Sprint("seq:", newInfo.Seq+1): true,
		oldName:                           false,
	} {
		if _, _, err := open(newFile, ref, false); (err != nil) != older {
			t.Errorf("-newer-than %s: %v, want refused: %v", ref, err, older)
		}
	}
	// Two backups a moment apart (the daily one, and one made by hand):
	// the time can't tell them apart, the sequence does.
	nearData, nearInfo := backupAt(t, newAt.Add(50*time.Millisecond), "alice", "bob", "carol")
	nearFile := kek.SealBackup(nearData, nearInfo.Seq, nearInfo.Time)
	if nearInfo.Seq <= newInfo.Seq || name(nearInfo)[:len("hyperspace-20261126T030511Z")] != newName[:len("hyperspace-20261126T030511Z")] {
		t.Fatalf("test bug: want a later backup in the same second: %s then %s", newName, name(nearInfo))
	}
	if _, _, err := open(newFile, name(nearInfo), false); err == nil {
		t.Error("the earlier of two backups taken in the same second passed for the later one")
	}
	if _, _, err := open(nearFile, newName, false); err != nil {
		t.Errorf("the later of two backups taken in the same second: %v", err)
	}
	// After a restore from an older backup the sequence starts again
	// lower: a later backup with a lower sequence is still the newer one.
	laterData, laterInfo := backupAt(t, newAt.Add(96*time.Hour))
	if laterInfo.Seq >= newInfo.Seq {
		t.Fatalf("test bug: want a later backup with a lower sequence, got %d after %d", laterInfo.Seq, newInfo.Seq)
	}
	if _, _, err := open(kek.SealBackup(laterData, laterInfo.Seq, laterInfo.Time), newName, false); err != nil {
		t.Errorf("a later backup with a lower sequence (the store was restored in between): %v", err)
	}
	if _, _, err := open(newFile, name(laterInfo), false); err == nil {
		t.Error("an earlier backup with a higher sequence passed for the later one")
	}
	for _, bad := range []string{"yesterday", "seq:x", "hyperspace-latest.ssbk", "26/11/2026"} {
		if _, _, err := open(newFile, bad, false); err == nil || !strings.Contains(err.Error(), "-newer-than") {
			t.Errorf("-newer-than %q: %v", bad, err)
		}
	}
	if _, _, err := open(newFile, "", true); err == nil {
		t.Error("-allow-older without a reference was accepted")
	}
}

// Backups made by v0.5.7 and earlier have no header. They still restore,
// their age comes from the snapshot inside (sealed all the same), and the
// reference check applies to them too.
func TestRestoreOldFormatBackup(t *testing.T) {
	kek, _ := ca.NewKEK(make([]byte, 32))
	at := time.Date(2026, 11, 20, 3, 0, 5, 800e6, time.UTC)
	data, info := backupAt(t, at, "alice")
	old := append([]byte("SSBK1\n"), kek.Seal("backup", data)...)

	var out bytes.Buffer
	// v0.5.7 named the file after the moment the command finished: later
	// than the snapshot, here by a second.
	plain, got, err := openBackup(kek, old, "hyperspace-20261120T030006Z-seq"+fmt.Sprint(info.Seq)+".ssbk", false, &out)
	if err != nil || got != info || !strings.Contains(out.String(), "(format 1)") {
		t.Fatalf("old backup against its own name: %v %+v\n%s", err, got, out.String())
	}
	if _, _, err := openBackup(kek, old, "2026-11-26", false, &out); err == nil {
		t.Fatal("an old-format backup older than the reference was accepted")
	}
	// And it restores into a store that opens, with its journal.
	dir := filepath.Join(t.TempDir(), "restored")
	seq, err := store.RestoreSnapshot(dir, db.Schema, plain)
	if err != nil || seq != info.Seq {
		t.Fatalf("restore: seq %d, %v", seq, err)
	}
	s, rep, err := store.Open(dir, db.Schema, store.Options{})
	if err != nil || rep.Seq != info.Seq {
		t.Fatalf("restored store: %+v %v", rep, err)
	}
	defer s.Close()
	var users []model.User
	s.View(func(v *store.View) error { users = store.List(v, db.Users); return nil })
	if audit, _ := store.ListJournal(s, store.Audit); len(users) != 2 || uint64(len(audit)) != info.Seq {
		t.Fatalf("restored: %d users, %d audit rows for seq %d", len(users), len(audit), info.Seq)
	}
}

// A header that the KEK opens but that doesn't match the snapshot inside
// can only come from a bug; it is refused rather than believed.
func TestRestoreRefusesAHeaderThatDisagreesWithItsContent(t *testing.T) {
	kek, _ := ca.NewKEK(make([]byte, 32))
	data, info := backupAt(t, time.Date(2026, 11, 20, 3, 0, 5, 0, time.UTC))
	var out bytes.Buffer
	if _, _, err := openBackup(kek, kek.SealBackup(data, info.Seq+1000, info.Time), "", false, &out); err == nil || !strings.Contains(err.Error(), "does not describe") {
		t.Fatalf("a header with another sequence than its content: %v", err)
	}
	if _, _, err := openBackup(kek, kek.SealBackup(data, info.Seq, info.Time.Add(time.Hour)), "", false, &out); err == nil {
		t.Fatal("a header with another time than its content was accepted")
	}
}
