// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Finding #123: every backup is a new file, and nothing removed the old
// ones, so the daily backup filled the volume the store commits to. The
// command now keeps the newest ones and leaves other files alone.
func TestBackupKeepsTheNewest(t *testing.T) {
	c, _ := relayWorld(t)
	dir := t.TempDir()
	old := []string{
		"master-20260101T000000Z-seq1.ssbk", "master-20260102T000000Z-seq2.ssbk",
		"master-20260103T000000Z-seq3.ssbk", "master-20260104T000000Z-seq4.ssbk",
	}
	for _, n := range append(slices.Clone(old), "notes.txt", "other.ssbk") {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list := func() []string {
		ents, _ := os.ReadDir(dir)
		var out []string
		for _, e := range ents {
			out = append(out, e.Name())
		}
		return out
	}

	// 0 keeps everything.
	mustRun(t, c, "backup", "-dir", dir, "-keep", "0")
	if got := list(); len(got) != 7 {
		t.Fatalf("-keep 0 left %v, want the six files and the new backup", got)
	}
	out := mustRun(t, c, "backup", "-dir", dir, "-keep", "3")
	got := list()
	var backups []string
	for _, n := range got {
		if strings.HasPrefix(n, "master-") {
			backups = append(backups, n)
		}
	}
	if len(backups) != 3 {
		t.Fatalf("-keep 3 left %d backups: %v", len(backups), backups)
	}
	// The new backup and the two newest older ones stay; the oldest go.
	if slices.Contains(got, old[0]) || slices.Contains(got, old[1]) || !slices.Contains(got, old[2]) || !slices.Contains(got, old[3]) {
		t.Fatalf("-keep 3 didn't keep the newest: %v", got)
	}
	if !slices.Contains(got, "notes.txt") || !slices.Contains(got, "other.ssbk") {
		t.Fatalf("files that aren't this command's backups were removed: %v", got)
	}
	// The output is one line, the new file's path: the backup unit hands
	// all of it to the upload hook as a path.
	if lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n"); len(lines) != 1 || !strings.HasPrefix(filepath.Base(lines[0]), "master-") {
		t.Fatalf("backup printed %q, want the new file's path alone", out)
	}
	if _, err := run(t, c, "backup", "-dir", dir, "-keep", "-1"); err == nil {
		t.Fatal("-keep -1 accepted")
	}
}

// A backup that can't be written leaves nothing under a backup's name, and
// one that would leave the store without room isn't begun.
func TestBackupThatCannotBeWritten(t *testing.T) {
	c, _ := relayWorld(t)
	dir := t.TempDir()
	first := strings.TrimSpace(mustRun(t, c, "backup", "-dir", dir))
	fi, err := os.Stat(first)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	files := func() []string {
		names, _ := filepath.Glob(filepath.Join(dir, "*"))
		hidden, _ := filepath.Glob(filepath.Join(dir, ".*"))
		return append(names, hidden...)
	}

	old := freeSpace
	t.Cleanup(func() { freeSpace = old })
	size := uint64(fi.Size())
	freeSpace = func(string) (uint64, error) { return size + size/2, nil } // for the file, and not for the store
	if out, err := run(t, c, "backup", "-dir", dir); err == nil || !strings.Contains(err.Error(), "no room") || out != "" {
		t.Errorf("a backup that leaves the store no room: %q, %v", out, err)
	}
	freeSpace = old
	if got := files(); len(got) != 1 || got[0] != first {
		t.Errorf("a refused backup left %v", got)
	}
	// 0 blocks free of 10 is a full disk, of 0 a file system that doesn't say.
	if n, err := spaceLeft(syscall.Statfs_t{Bsize: 4096, Blocks: 10}); n != 0 || err != nil {
		t.Errorf("a full disk: %d bytes free, %v", n, err)
	}
	if n, err := spaceLeft(syscall.Statfs_t{Bsize: 4096}); err == nil {
		t.Errorf("a file system without a size: %d bytes free", n)
	}

	// What backups that were killed left of their files goes a day later.
	old1, young := filepath.Join(dir, ".tmp-master-20260101T000000Z-seq1.ssbk-1"), filepath.Join(dir, ".tmp-master-20260101T000000Z-seq1.ssbk-2")
	for _, p := range []string{old1, young} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	yesterday := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(old1, yesterday, yesterday); err != nil {
		t.Fatal(err)
	}
	mustRun(t, c, "backup", "-dir", dir, "-keep", "0")
	if got := files(); slices.Contains(got, old1) || !slices.Contains(got, young) || !slices.Contains(got, first) {
		t.Errorf("after a day: %v; want yesterday's leftover gone, the one from now and the backup kept", got)
	}
}
