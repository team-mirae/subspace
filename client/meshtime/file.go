// SPDX-License-Identifier: BSD-2-Clause

package meshtime

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FileName is the file in the daemon's state directory that holds the time
// a run ended with.
const FileName = "meshtime"

// Load takes the time the last run saved in dir: until the master's first
// answer, Now is no earlier than that time and what has passed since the
// call. A file that is not there or holds no time a clock shows is ignored.
func (c *Clock) Load(dir string) {
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		return
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
	if err != nil || t.Before(earliest) || !t.Before(latest) {
		return
	}
	c.resumed.Store(&reading{sys: c.now(), mesh: t})
}

// Save writes the time to dir for the next run, if it is not just the
// system's.
func (c *Clock) Save(dir string) error {
	if c.at.Load() == nil && c.resumed.Load() == nil {
		return nil
	}
	p := filepath.Join(dir, FileName)
	tmp := p + ".tmp"
	os.Remove(tmp)
	if err := os.WriteFile(tmp, []byte(c.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}
