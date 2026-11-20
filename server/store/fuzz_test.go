// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// FuzzReplay replays a log of arbitrary bytes (the in-memory part of Open, with
// no file I/O, so it runs fast). It must never panic, and the offset it
// reports as well formed must re-parse cleanly. Committing after recovery
// is covered by TestTornTailAtEveryOffset.
func FuzzReplay(f *testing.F) {
	dir := f.TempDir()
	s, _, _ := Open(dir, testSchema, Options{})
	for _, id := range []string{"a", "b"} {
		s.Update(host, "seed", func(tx *Tx) error { return Put(tx, parents, parent{ID: id, Name: id}) })
	}
	seed, _ := os.ReadFile(filepath.Join(dir, walName))
	s.wal.close()
	s.lock.Close()
	f.Add(seed)
	f.Add(seed[:len(seed)-3])
	f.Add([]byte("SSR1garbage"))
	f.Fuzz(func(t *testing.T, log []byte) {
		replay := func(b []byte) (*OpenReport, int64, error) {
			st := &Store{schema: testSchema, tables: map[string]map[string][]byte{}}
			for name := range testSchema.tables {
				st.tables[name] = map[string][]byte{}
			}
			return st.replay(nil, b)
		}
		rep, end, err := replay(log)
		if err != nil {
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("unexpected error kind: %v", err)
			}
			return
		}
		if end > int64(len(log)) || rep.TornTail != (end < int64(len(log))) {
			t.Fatalf("inconsistent report %+v end %d len %d", rep, end, len(log))
		}
		// The well-formed prefix replays to the same state with no tail.
		rep2, end2, err := replay(log[:end])
		if err != nil || rep2.TornTail || end2 != end || rep2.Seq != rep.Seq {
			t.Fatalf("prefix does not replay cleanly: %+v %v", rep2, err)
		}
	})
}
