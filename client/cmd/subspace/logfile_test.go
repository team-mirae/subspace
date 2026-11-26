// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// keepStderr keeps the tests' own stderr where it is: the log's file is
// recorded instead of being put on descriptor 2.
func keepStderr(t *testing.T) *[]string {
	t.Helper()
	var redirected []string
	old := redirectStderr
	t.Cleanup(func() { redirectStderr = old })
	redirectStderr = func(f *os.File) error {
		redirected = append(redirected, f.Name())
		return nil
	}
	return &redirected
}

// The daemon's log file is not for everyone to read, even if the service
// manager made it so, and it doesn't grow without bound (finding #126).
func TestLogFileIsPrivateAndRotated(t *testing.T) {
	redirected := keepStderr(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "subspace.log")
	// As launchd leaves it: world-readable, with earlier lines in it.
	if err := os.WriteFile(path, []byte("earlier line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(path, 0o644)
	l, err := openLog(path, 400)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != logMode {
		t.Fatalf("log file mode %v, want %v", fi.Mode().Perm(), os.FileMode(logMode))
	}
	if len(*redirected) != 1 || (*redirected)[0] != path {
		t.Fatalf("stderr was pointed at %q", *redirected)
	}
	log := slog.New(slog.NewTextHandler(l, nil))
	for i := range 20 {
		log.Info("a line of the daemon's log", "n", i)
	}
	cur, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("no rotated file: %v", err)
	}
	if len(cur) > 400 || len(old) > 400+200 {
		t.Fatalf("sizes after rotation: current %d, previous %d (limit 400)", len(cur), len(old))
	}
	for _, p := range []string{path, path + ".1"} {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != logMode {
			t.Fatalf("%s: mode %v", p, fi.Mode().Perm())
		}
	}
	// The newest line is in the current file, the one before the last
	// rotation ends the previous one, and no line was cut in two.
	if !strings.Contains(string(cur), "n=19") || strings.Contains(string(old), "n=19") {
		t.Fatalf("current file:\n%s", cur)
	}
	for _, b := range [][]byte{cur, old} {
		if len(b) == 0 || b[len(b)-1] != '\n' {
			t.Fatalf("a file ends in the middle of a line: %q", b)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("files kept: %v", entries)
	}
	// Each rotation moved stderr along to the new file.
	if n := len(*redirected); n < 3 {
		t.Fatalf("stderr followed %d files", n)
	}

	// A link where the log should be is not followed.
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("precious\n"), 0o600)
	link := filepath.Join(dir, "linked.log")
	os.Symlink(victim, link)
	if _, err := openLog(link, 400); err == nil {
		t.Fatal("the log was opened through a link")
	}
	if b, _ := os.ReadFile(victim); string(b) != "precious\n" {
		t.Fatalf("the link's target was written: %q", b)
	}
}

// One write larger than the limit still goes out whole.
func TestLogFileLargeWrite(t *testing.T) {
	keepStderr(t)
	path := filepath.Join(t.TempDir(), "subspace.log")
	l, err := openLog(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("x", 500) + "\n"
	for i := range 3 {
		if n, err := fmt.Fprint(l, big); err != nil || n != len(big) {
			t.Fatalf("write %d: %d bytes, %v", i, n, err)
		}
	}
	if b, _ := os.ReadFile(path); string(b) != big {
		t.Fatalf("current file holds %d bytes", len(b))
	}
	if b, _ := os.ReadFile(path + ".1"); string(b) != big {
		t.Fatalf("previous file holds %d bytes", len(b))
	}
}
