// SPDX-License-Identifier: BSD-2-Clause

package state

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveLoadModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "relay")
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	u := Usage{Day: "2026-11-20", Bytes: 42, CapReachedTotal: 3}
	if err := Save(dir, UsageFile, u); err != nil {
		t.Fatal(err)
	}
	var got Usage
	if err := Load(dir, UsageFile, &got); err != nil || got != u {
		t.Fatalf("load %+v %v", got, err)
	}
	if err := Load(dir, ConfigFile, &Config{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	di, _ := os.Stat(dir)
	fi, _ := os.Stat(filepath.Join(dir, UsageFile))
	if di.Mode().Perm() != 0o700 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("modes dir %v file %v", di.Mode().Perm(), fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("leftover temporary files: %v", ents)
	}
}
