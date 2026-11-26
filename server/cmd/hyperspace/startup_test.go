// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/server/ca"
)

// Finding #86: a KEK file with the wrong owner or mode was a line in the
// log, and the .env file's owner and mode were never checked. serve now
// refuses to start on either.
func TestServeRefusesWrongHostFilePermissions(t *testing.T) {
	dir := t.TempDir()
	kek, env := filepath.Join(dir, "kek"), filepath.Join(dir, ".env")
	if err := ca.GenerateKEKFile(kek); err != nil { // mode 0400, ours
		t.Fatal(err)
	}
	if err := os.WriteFile(env, []byte("HYPERSPACE_KEK_FILE="+kek+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkHostFiles(env); err != nil {
		t.Fatalf("a 0400 KEK and a 0644 .env, both ours: %v", err)
	}
	// As cmdServe: with wrong permissions it returns before opening
	// anything (the data directory doesn't even exist).
	serve := func() error {
		return cmdServe([]string{"-data", filepath.Join(dir, "no-such-store"), "-env", env, "-dev", "127.0.0.1:1"})
	}
	for _, c := range []struct {
		file string
		mode os.FileMode
		want string
	}{
		{kek, 0o440, "KEK file"},
		{kek, 0o444, "KEK file"},
		{kek, 0o600, "KEK file"},
		{env, 0o664, "group or others may write"},
		{env, 0o666, "group or others may write"},
	} {
		good := map[string]os.FileMode{kek: 0o400, env: 0o644}[c.file]
		os.Chmod(c.file, c.mode)
		err := serve()
		if err == nil || !strings.Contains(err.Error(), "refusing to start") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s with mode %04o: serve returned %v, want a refusal naming %q", filepath.Base(c.file), c.mode, err, c.want)
		}
		os.Chmod(c.file, good)
	}
	// With the permissions right it gets past the check (and then fails
	// on the store, which was never initialized).
	if err := serve(); err == nil || strings.Contains(err.Error(), "refusing to start") {
		t.Fatalf("with correct permissions: %v", err)
	}
	// A missing .env means defaults; a missing KEK is an error either way.
	os.Remove(env)
	if _, err := os.Stat("/etc/hyperspace/kek"); err != nil { // not on a coordinator host
		if err := checkHostFiles(env); err == nil || !strings.Contains(err.Error(), "KEK") {
			t.Fatalf("no .env, so the default KEK path, which isn't there: %v", err)
		}
	}
}
