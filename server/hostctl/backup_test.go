// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Finding #123: every backup is a new file, and nothing removed the old
// ones, so the daily backup filled the volume the store commits to. The
// command now keeps the newest ones and leaves other files alone.
func TestBackupKeepsTheNewest(t *testing.T) {
	c, _ := relayWorld(t)
	dir := t.TempDir()
	old := []string{
		"hyperspace-20260101T000000Z-seq1.ssbk", "hyperspace-20260102T000000Z-seq2.ssbk",
		"hyperspace-20260103T000000Z-seq3.ssbk", "hyperspace-20260104T000000Z-seq4.ssbk",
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
		if strings.HasPrefix(n, "hyperspace-") {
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
	if lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n"); len(lines) != 1 || !strings.HasPrefix(filepath.Base(lines[0]), "hyperspace-") {
		t.Fatalf("backup printed %q, want the new file's path alone", out)
	}
	if _, err := run(t, c, "backup", "-dir", dir, "-keep", "-1"); err == nil {
		t.Fatal("-keep -1 accepted")
	}
}
