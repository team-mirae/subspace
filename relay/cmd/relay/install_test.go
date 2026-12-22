// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The state directory is handed over whole, links as links; one that is not
// there is an error.
func TestChownTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no owners")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "state", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"state/identity", "state/sub/file"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Links that lead out of the directory, to a file, a directory and
	// nothing: none is followed (following the last would be an error).
	for name, to := range map[string]string{"file": "/dev/null", "dir": "/", "none": filepath.Join(dir, "none")} {
		if err := os.Symlink(to, filepath.Join(dir, "state", "link-"+name)); err != nil {
			t.Fatal(err)
		}
	}
	// To the owner they have: all an account that is not root may do.
	if err := chownTree(filepath.Join(dir, "state"), os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if err := chownTree(filepath.Join(dir, "none"), os.Getuid(), os.Getgid()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a directory that is not there: %v", err)
	}
}
