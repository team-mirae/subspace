// SPDX-License-Identifier: BSD-2-Clause

package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Save makes the new contents durable before they replace the old ones,
// and the replacement durable before it returns (finding #113): the
// temporary file is synced, renamed, and then the directory is synced.
func TestSaveSyncsBeforeAndAfterRename(t *testing.T) {
	dir := t.TempDir()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	var steps []string
	oldSync, oldRename := syncFile, rename
	t.Cleanup(func() { syncFile, rename = oldSync, oldRename })
	syncFile = func(f *os.File) error {
		fi, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if fi.IsDir() {
			steps = append(steps, "sync dir "+f.Name())
		} else {
			// What is synced is the whole new state, not an empty file.
			b, err := os.ReadFile(f.Name())
			if err != nil || !json.Valid(b) || !bytes.Contains(b, []byte(`"wg_private"`)) {
				t.Errorf("synced before the contents were written: %q (%v)", b, err)
			}
			steps = append(steps, "sync file "+filepath.Base(f.Name()))
		}
		return oldSync(f)
	}
	rename = func(from, to string) error {
		steps = append(steps, "rename "+filepath.Base(from)+" "+filepath.Base(to))
		return oldRename(from, to)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	want := []string{"sync file state.json.tmp", "rename state.json.tmp state.json", "sync dir " + dir}
	if !slices.Equal(steps, want) {
		t.Fatalf("steps %q, want %q", steps, want)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json.tmp")); !os.IsNotExist(err) {
		t.Fatalf("temporary file left behind: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "state.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", fi, err)
	}
}

// A sync that fails leaves the previous state file in place.
func TestSaveKeepsOldFileWhenSyncFails(t *testing.T) {
	dir := t.TempDir()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Name = "before"
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	oldSync := syncFile
	t.Cleanup(func() { syncFile = oldSync })
	syncFile = func(*os.File) error { return errors.New("input/output error") }
	s.Name = "after"
	if err := s.Save(); err == nil {
		t.Fatal("a failed sync was not reported")
	}
	syncFile = oldSync
	got, err := Load(dir)
	if err != nil || got.Name != "before" {
		t.Fatalf("state after a failed save: %+v, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json.tmp")); !os.IsNotExist(err) {
		t.Fatalf("temporary file left behind: %v", err)
	}
}

// A temporary file a crashed process left, whatever its mode, doesn't get
// in the way and doesn't lend its mode to the keys.
func TestSaveOverLeftoverTemp(t *testing.T) {
	dir := t.TempDir()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json.tmp"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "state.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", fi, err)
	}
	if _, err := Load(dir); err != nil {
		t.Fatal(err)
	}
}

// The ML-KEM key cache is saved and loaded; a state file from a client
// before v0.5.8 has none and still loads, as does one with fields a newer
// client added.
func TestKEMKeysAndOlderFiles(t *testing.T) {
	dir := t.TempDir()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Server, s.Enrolled, s.NodeID = "https://hyperspace.example", true, "node-1"
	s.KEMKeys = map[string][]byte{"node-2": {1, 2, 3}, "node-3": bytes.Repeat([]byte{7}, 1184)}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.KEMKeys) != 2 || !bytes.Equal(got.KEMKeys["node-2"], []byte{1, 2, 3}) || len(got.KEMKeys["node-3"]) != 1184 {
		t.Fatalf("key cache after a round trip: %d entries", len(got.KEMKeys))
	}
	if !bytes.Equal(got.WGPrivate, s.WGPrivate) || !bytes.Equal(got.KEMKey, s.KEMKey) || !bytes.Equal(got.IdentityKey, s.IdentityKey) {
		t.Fatal("keys changed in a round trip")
	}

	// As v0.5.7 wrote it: no kem_keys. Rewrite the file without the field.
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "kem_keys")
	fields["from_a_newer_client"] = json.RawMessage(`{"x":1}`)
	old, _ := json.Marshal(fields)
	if err := os.WriteFile(filepath.Join(dir, "state.json"), old, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = Load(dir)
	if err != nil {
		t.Fatalf("older state file: %v", err)
	}
	if got.KEMKeys != nil || !got.Enrolled || got.NodeID != "node-1" || !bytes.Equal(got.WGPrivate, s.WGPrivate) {
		t.Fatalf("older state file loaded as %+v", got)
	}
	if _, err := got.Identity(); err != nil {
		t.Fatal(err)
	}

	// Logging out discards the cache with the enrollment.
	got.KEMKeys = map[string][]byte{"node-2": {1}}
	if err := got.Reset(); err != nil {
		t.Fatal(err)
	}
	if got.KEMKeys != nil || got.Enrolled || got.Server != "https://hyperspace.example" {
		t.Fatalf("after Reset: %+v", got)
	}
}

// A state file from the old network (ML-KEM-768 seed, no keyx key) loads as
// a fresh, unenrolled state, so moving a device over is `subspace up`.
func TestOldNetworkStateStartsOver(t *testing.T) {
	dir := t.TempDir()
	old := `{"server":"https://old.example","wg_private":"` + strings.Repeat("A", 43) + `=","mlkem_seed":"AAAA","node_id":"n1","fqdn":"n1.core.example"}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.NodeID != "" || s.FQDN != "" || s.Server != "" || len(s.KEMKey) == 0 {
		t.Fatalf("old state kept: node %q fqdn %q server %q, kem key %d bytes", s.NodeID, s.FQDN, s.Server, len(s.KEMKey))
	}
	if _, err := s.Static(); err != nil {
		t.Fatalf("fresh keyx key: %v", err)
	}
}
