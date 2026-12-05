// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/server/ca"
)

// install runs OS tools from the system directories, never through PATH.
func TestInstallToolsIgnorePATH(t *testing.T) {
	sys, mine := t.TempDir(), t.TempDir()
	for _, d := range []string{sys, mine} {
		if err := os.WriteFile(filepath.Join(d, "systemctl"), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := toolDirs
	toolDirs = []string{sys}
	defer func() { toolDirs = old }()
	t.Setenv("PATH", mine)
	if got := systemTool("systemctl"); got != filepath.Join(sys, "systemctl") {
		t.Fatalf("systemctl resolved to %s", got)
	}
	if got := systemTool("useradd"); got != filepath.Join(sys, "useradd") {
		t.Fatalf("a missing tool resolved to %s", got)
	}
}

// The binary (and the units) are written through a new file, created
// exclusively, synced and renamed into place; a link at the target is
// replaced, not followed.
func TestInstallReplacesFilesSafely(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep"), 0o644)
	target := filepath.Join(dir, "hyperspace")
	if err := os.Symlink(victim, target); err != nil {
		t.Fatal(err)
	}
	// A planted file with the name the old code used is left alone.
	planted := filepath.Join(dir, "hyperspace.new")
	os.Symlink(victim, planted)
	if err := replaceFile(target, strings.NewReader("new binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("written through a link: %q", b)
	}
	fi, err := os.Lstat(target)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o755 {
		t.Fatalf("target: %v %v", fi.Mode(), err)
	}
	if b, _ := os.ReadFile(target); string(b) != "new binary" {
		t.Fatalf("target holds %q", b)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 2 {
		t.Fatalf("left behind: %v", ents)
	}
}

// The backup unit runs in the server's sandbox.
func TestBackupUnitIsSandboxed(t *testing.T) {
	for _, line := range []string{"NoNewPrivileges=true", "ProtectSystem=strict", "ProtectHome=true", "PrivateTmp=true",
		"ReadWritePaths=/var/lib/hyperspace", "ReadOnlyPaths=/etc/hyperspace", "CapabilityBoundingSet=\n", "LimitCORE=0", "User=hyperspace"} {
		if !strings.Contains(backupServiceText, line) {
			t.Errorf("backup unit lacks %q", strings.TrimSpace(line))
		}
	}
}

// Where .env, the KEK and the backup upload hook sit matters as much as
// the files: a directory someone else may write to, or an upload hook
// they may change, is refused at start.
func TestHostFileChecksCoverDirectoriesAndUploadHook(t *testing.T) {
	base := t.TempDir()
	etc := filepath.Join(base, "etc")
	os.Mkdir(etc, 0o750)
	kek, env := filepath.Join(etc, "kek"), filepath.Join(etc, ".env")
	if err := ca.GenerateKEKFile(kek); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env, []byte("HYPERSPACE_KEK_FILE="+kek+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkHostFiles(env); err != nil {
		t.Fatalf("all in order: %v", err)
	}
	hook := filepath.Join(etc, backupUpload)
	os.WriteFile(hook, []byte("#!/bin/sh\n"), 0o755)
	if err := checkHostFiles(env); err != nil {
		t.Fatalf("a 0755 upload hook: %v", err)
	}
	for _, c := range []struct {
		path string
		mode os.FileMode
		good os.FileMode
	}{
		{etc, 0o770, 0o750},
		{etc, 0o757, 0o750},
		{hook, 0o775, 0o755},
		{hook, 0o757, 0o755},
	} {
		os.Chmod(c.path, c.mode)
		err := checkHostFiles(env)
		os.Chmod(c.path, c.good)
		if err == nil || !strings.Contains(err.Error(), "refusing to start") || !strings.Contains(err.Error(), "group or others may write") {
			t.Errorf("%s with mode %04o: %v, want a refusal", filepath.Base(c.path), c.mode, err)
		}
	}
	// The hook as a link is refused too.
	os.Remove(hook)
	os.Symlink("/bin/sh", hook)
	if err := checkHostFiles(env); err == nil {
		t.Error("an upload hook that is a link was accepted")
	}
	os.Remove(hook)
	// A KEK elsewhere, in a directory others may write to.
	other := filepath.Join(base, "other")
	os.Mkdir(other, 0o700)
	kek2 := filepath.Join(other, "kek")
	if err := ca.GenerateKEKFile(kek2); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(env, []byte("HYPERSPACE_KEK_FILE="+kek2+"\n"), 0o644)
	if err := checkHostFiles(env); err != nil {
		t.Fatalf("KEK in a private directory: %v", err)
	}
	os.Chmod(other, 0o777)
	defer os.Chmod(other, 0o700)
	if err := checkHostFiles(env); err == nil || !strings.Contains(err.Error(), "KEK file") {
		t.Fatalf("KEK in a directory anyone may write to: %v", err)
	}
}
