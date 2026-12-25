// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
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
	d := validate.Deployment{ControlHost: "master.example.com", RPID: "master.example.com", MeshDomain: "subspace.example.com",
		GateDomain: "midway.example.com", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	if _, err := db.Init(s, testHost, d, "admin", db.HardwareKeysWarn); err != nil {
		t.Fatal(err)
	}
	for _, name := range users {
		if err := s.Update(testHost, "user.add", func(tx *store.Tx) error {
			return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: name, Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: tx.Now()})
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
	// The names `master backup` gives them.
	name := func(i store.BackupInfo) string {
		return fmt.Sprintf("master-%s-seq%d.ssbk", i.Time.UTC().Format("20060102T150405Z"), i.Seq)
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
	if out, _, err := open(newFile, "/backups/"+newName, false); err != nil || !strings.Contains(out, "Not older") || strings.Contains(out, "WARNING") {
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
	if nearInfo.Seq <= newInfo.Seq || name(nearInfo)[:len("master-20261126T030511Z")] != newName[:len("master-20261126T030511Z")] {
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
	// (Or it is from a copy of the store that still runs, which can't be told
	// apart: the operator hears of it.)
	if out, _, err := open(kek.SealBackup(laterData, laterInfo.Seq, laterInfo.Time), newName, false); err != nil || !strings.Contains(out, "LOWER than the reference's") {
		t.Errorf("a later backup with a lower sequence (the store was restored in between): %v\n%s", err, out)
	}
	if _, _, err := open(newFile, name(laterInfo), false); err == nil {
		t.Error("an earlier backup with a higher sequence passed for the later one")
	}
	for _, bad := range []string{"yesterday", "seq:x", "master-latest.ssbk", "26/11/2026"} {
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
	plain, got, err := openBackup(kek, old, "master-20261120T030006Z-seq"+fmt.Sprint(info.Seq)+".ssbk", false, &out)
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

// A tranche from before its name was reserved can't be written any more (every
// rule for the row is checked at each write). A backup with one in it is
// restored all the same.
func TestRestoreTrancheNameReservedSince(t *testing.T) {
	tmp := t.TempDir()
	env, live, dir, file := filepath.Join(tmp, "env"), filepath.Join(tmp, "live"), filepath.Join(tmp, "restored"), filepath.Join(tmp, "backup")
	if err := os.WriteFile(env, []byte("MASTER_KEK_FILE="+filepath.Join(tmp, "kek")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdInit([]string{"-data", live, "-env", env, "-control-host", "master.example.com", "-mesh-domain", "subspace.example.com",
		"-gate-domain", "midway.example.com", "-mesh-cidr", "10.96.0.0/12", "-admin", "admin", "-hardware-keys", "warn"}); err != nil {
		t.Fatal(err)
	}
	if err := cmdHost([]string{"tranche", "add", "cellar", "-level", "1", "-data", live, "-env", env}); err != nil {
		t.Fatal(err)
	}
	c, s, _, _, err := open(live, env)
	if err != nil {
		t.Fatal(err)
	}
	data, info, err := s.Backup()
	s.Close()
	if err != nil {
		t.Fatal(err)
	}
	// The snapshot is the first frame: "SSR1", the length, a checksum of
	// these eight bytes and one of the payload.
	n := binary.LittleEndian.Uint32(data[4:])
	payload := bytes.Replace(data[16:16+n], []byte(`"name":"cellar"`), []byte(`"name":"master"`), 1)
	table := crc32.MakeTable(crc32.Castagnoli)
	frame := binary.LittleEndian.AppendUint32([]byte("SSR1"), uint32(len(payload)))
	frame = binary.LittleEndian.AppendUint32(frame, crc32.Checksum(frame, table))
	frame = binary.LittleEndian.AppendUint32(frame, crc32.Checksum(payload, table))
	old := slices.Concat(frame, payload, data[16+n:])
	if err := os.WriteFile(file, c.KEK.SealBackup(old, info.Seq, info.Time), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdRestore([]string{file, "-data", dir, "-env", env}); err != nil {
		t.Fatal(err)
	}
	_, s, _, _, err = open(dir, env)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.View(func(v *store.View) error {
		if _, ok := db.RestoredAt(v); !ok {
			t.Error("the restore isn't recorded")
		}
		return nil
	})
	// What the restore says of the tranche: no node can be enrolled into it.
	if err := s.Update(testHost, "enroll", func(tx *store.Tx) error {
		tr := store.Filter(tx, db.Tranches, func(t *model.Tranche) bool { return t.Name == "master" })
		if len(tr) != 1 {
			return fmt.Errorf("%d tranches named master", len(tr))
		}
		_, err := coord.AllocIP4(tx, tr[0])
		return err
	}); !errors.Is(err, store.ErrConstraint) {
		t.Errorf("an address in a tranche that can't be written: %v", err)
	}
}

// A restore that is cut short leaves nothing that a server would open, at
// whatever point: a store without the record of the restore keeps out the
// nodes that renewed since the backup, and keeps its sessions.
func TestRestoreCutShort(t *testing.T) {
	tmp := t.TempDir()
	env, live, file := filepath.Join(tmp, "env"), filepath.Join(tmp, "live"), filepath.Join(tmp, "backup")
	if err := os.WriteFile(env, []byte("MASTER_KEK_FILE="+filepath.Join(tmp, "kek")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdInit([]string{"-data", live, "-env", env, "-control-host", "master.example.com", "-mesh-domain", "subspace.example.com",
		"-gate-domain", "midway.example.com", "-mesh-cidr", "10.96.0.0/12", "-admin", "admin", "-hardware-keys", "warn"}); err != nil {
		t.Fatal(err)
	}
	c, s, _, _, err := open(live, env)
	if err != nil {
		t.Fatal(err)
	}
	data, info, err := s.Backup()
	s.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, c.KEK.SealBackup(data, info.Seq, info.Time), 0o600); err != nil {
		t.Fatal(err)
	}
	// opens says why a server would not open dir, or whether the restore is
	// recorded there.
	opens := func(dir string) (recorded bool, err error) {
		_, s, _, _, err := open(dir, env)
		if err != nil {
			return false, err
		}
		defer s.Close()
		s.View(func(v *store.View) error { _, recorded = store.Get(v, db.Restores, db.RestoreID); return nil })
		return recorded, nil
	}

	dir, cut := filepath.Join(tmp, "restored"), filepath.Join(tmp, "cut")
	testHookRestored = func() {
		if err := os.CopyFS(cut, os.DirFS(dir)); err != nil {
			t.Error(err)
		}
	}
	defer func() { testHookRestored = nil }()
	restore := func(dir string) error { return cmdRestore([]string{file, "-data", dir, "-env", env}) }
	if err := restore(dir); err != nil {
		t.Fatal(err)
	}
	if err := restore(cut); err == nil || !strings.Contains(err.Error(), "cut short") {
		t.Errorf("a restore on top of one that was cut short: %v", err)
	}
	if _, err := opens(cut); err == nil || !strings.Contains(err.Error(), "cut short") {
		t.Errorf("cut short before the restore was recorded, and a server opens it, or doesn't say why not: %v", err)
	}
	if err := repair(cut, false, testHost, new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "cut short") {
		t.Errorf("master repair on a restore that was cut short: %v", err)
	}
	if err := cmdInit([]string{"-data", cut, "-env", env, "-control-host", "master.example.com", "-mesh-domain", "subspace.example.com",
		"-gate-domain", "midway.example.com", "-mesh-cidr", "10.96.0.0/12", "-admin", "admin", "-hardware-keys", "warn"}); err == nil || !strings.Contains(err.Error(), "cut short") {
		t.Errorf("master init beside a restore that was cut short: %v", err)
	}
	if os.Geteuid() != 0 { // root's, 0700: not for the service's user to read
		work := filepath.Join(cut, restoringDir)
		os.Chmod(work, 0)
		if _, err := opens(cut); err == nil || !strings.Contains(err.Error(), "cut short") {
			t.Errorf("a server that can't read what is left of the restore: %v", err)
		}
		os.Chmod(work, 0o700)
	}
	if left, err := os.ReadDir(cut); err != nil || len(left) != 1 {
		t.Errorf("a server that didn't open it left something there: %v %v", left, err)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for n := range files {
		part := filepath.Join(tmp, fmt.Sprint("part", n))
		if err := os.Mkdir(part, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range files[:n] {
			b, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err == nil {
				err = os.WriteFile(filepath.Join(part, f.Name()), b, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if _, err := opens(part); err == nil {
			t.Errorf("cut short with %v moved, and a server opens it", files[:n])
		}
	}
	// They are moved in this order: with something in the way of the log, the
	// snapshot stays where it is.
	work, data2 := filepath.Join(tmp, "work"), filepath.Join(tmp, "data")
	if err := errors.Join(os.CopyFS(work, os.DirFS(dir)), os.MkdirAll(filepath.Join(data2, "log", "x"), 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := endRestore(work, data2); err == nil {
		t.Error("the log was moved over a directory")
	}
	if _, err := os.Stat(filepath.Join(work, "snapshot")); err != nil {
		t.Errorf("the snapshot went before the log: %v", err)
	}
	if recorded, err := opens(dir); err != nil || !recorded {
		t.Errorf("a finished restore: recorded %v, %v", recorded, err)
	}
	if err := restore(dir); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("a restore over a store: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, restoringDir), 0o700); err != nil { // its removal was lost in a power cut
		t.Fatal(err)
	}
	if err := restore(dir); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("a restore over a store with an empty %s in it: %v", restoringDir, err)
	}
	if _, err := opens(dir); err != nil {
		t.Errorf("the refused restores did something to the store: %v", err)
	}
	begun := filepath.Join(tmp, "begun")
	if err := os.MkdirAll(filepath.Join(begun, restoringDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := restore(begun); err == nil || !strings.Contains(err.Error(), "still running") {
		t.Errorf("a restore beside one that has just begun: %v", err)
	}
	if os.Geteuid() != 0 { // somebody who may not look is not told to empty the directory
		os.Chmod(dir, 0)
		if err := repair(dir, false, testHost, new(bytes.Buffer)); !errors.Is(err, os.ErrPermission) {
			t.Errorf("master repair on a store that the caller may not read: %v", err)
		}
		os.Chmod(dir, 0o700)
	}
}
