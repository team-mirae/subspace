// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A host command that root runs with the server down continues as the
// owner of the store directory, not as root in a directory that user
// controls.
func TestHostCommandAsRootRunsAsStoreOwner(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs a store directory owned by someone other than root")
	}
	dir := t.TempDir()
	fi, _ := os.Stat(dir)
	wantGID := int(fi.Sys().(*syscall.Stat_t).Gid)
	uid, gid, drop, err := storeOwner(0, dir)
	if err != nil || !drop || uid != os.Geteuid() || gid != wantGID {
		t.Fatalf("root, store owned by uid %d: uid %d gid %d drop %v err %v", os.Geteuid(), uid, gid, drop, err)
	}
	// Not root: nothing to change.
	if _, _, drop, err := storeOwner(os.Geteuid(), dir); drop || err != nil {
		t.Fatalf("not root: drop %v, err %v", drop, err)
	}
	// A store "directory" that is a link, or missing, is refused.
	link := filepath.Join(t.TempDir(), "data")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := storeOwner(0, link); err == nil {
		t.Fatal("a symbolic link as the store directory was accepted")
	}
	if _, _, _, err := storeOwner(0, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing store directory was accepted")
	}
	// A store directory root owns: stays root.
	if _, _, drop, err := storeOwner(0, "/"); drop || err != nil {
		t.Fatalf("root-owned directory: drop %v, err %v", drop, err)
	}
}
