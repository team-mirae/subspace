// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/team-mirae/subspace/server/ratelimit"
)

// The node addresses saved at one start are read back at the next; a
// missing or damaged file is an empty reserve, not a failed start.
func TestNodeAddrsFile(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	path := filepath.Join(t.TempDir(), nodeAddrsName)
	if got := loadNodeAddrs(path, log); got != nil {
		t.Fatalf("no file: %+v", got)
	}
	seen := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	want := []ratelimit.NodeAddr{{Addr: "192.0.2.10", Node: "n1", Seen: seen}, {Addr: "2001:db8:1::/64", Seen: seen}}
	if err := saveNodeAddrs(path, want); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
	got := loadNodeAddrs(path, log)
	if len(got) != 2 || got[0] != want[0] || got[1].Addr != want[1].Addr || !got[1].Seen.Equal(seen) {
		t.Fatalf("read back %+v", got)
	}
	os.WriteFile(path, []byte("[{"), 0o600)
	if got := loadNodeAddrs(path, log); got != nil {
		t.Fatalf("damaged file: %+v", got)
	}
}
