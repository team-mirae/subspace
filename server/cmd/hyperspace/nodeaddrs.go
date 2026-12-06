// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/team-mirae/subspace/server/ratelimit"
)

// nodeAddrsName is the file in the data directory that keeps the addresses
// nodes connected from (ratelimit.Listener.NodeAddrs) across restarts. The
// pending slots kept for node addresses were empty after every restart,
// which is exactly when every node reconnects (round-8 #209). It holds
// public addresses and node ids only, and nothing in it is trusted beyond
// that reserve: a lost or damaged file means an empty reserve, as before.
const nodeAddrsName = "node-addrs.json"

// nodeAddrsEvery is how often the addresses are saved while serving (and
// once more at shutdown).
const nodeAddrsEvery = time.Minute

// maxNodeAddrsFile bounds what is read back.
const maxNodeAddrsFile = 4 << 20

// loadNodeAddrs reads the addresses saved by saveNodeAddrs; none if the
// file is missing or unreadable (said in the log).
func loadNodeAddrs(path string, log *slog.Logger) []ratelimit.NodeAddr {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		log.Warn("node addresses not restored", "file", path, "err", err)
		return nil
	}
	defer f.Close()
	var addrs []ratelimit.NodeAddr
	if err := json.NewDecoder(io.LimitReader(f, maxNodeAddrsFile)).Decode(&addrs); err != nil {
		log.Warn("node addresses not restored", "file", path, "err", err)
		return nil
	}
	return addrs
}

// saveNodeAddrs writes addrs to path (mode 0600, through a temporary file
// and a rename).
func saveNodeAddrs(path string, addrs []ratelimit.NodeAddr) error {
	b, err := json.Marshal(addrs)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+nodeAddrsName+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// keepNodeAddrs saves l's node addresses to path every nodeAddrsEvery
// until ctx ends.
func keepNodeAddrs(ctx context.Context, l *ratelimit.Listener, path string, log *slog.Logger) {
	t := time.NewTicker(nodeAddrsEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := saveNodeAddrs(path, l.NodeAddrs()); err != nil {
			log.Warn("node addresses not saved", "file", path, "err", err)
		}
	}
}
