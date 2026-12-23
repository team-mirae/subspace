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
//
// The file counts once and is removed: a time that was wrong is gone after
// one run, also if that run is killed.
func (c *Clock) Load(dir string) {
	p := filepath.Join(dir, FileName)
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	os.Remove(p)
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
	if err != nil || t.Before(earliest) || !t.Before(latest) {
		return
	}
	c.resumed.Store(&reading{sys: c.now(), mesh: t})
}

// Save writes the time to dir for the next run if the master told it in this
// one. It writes neither the system's, which may be right by then and was not
// here, nor the last run's, which nobody has confirmed since.
func (c *Clock) Save(dir string) error {
	r := c.at.Load()
	if r == nil {
		return nil
	}
	p := filepath.Join(dir, FileName)
	tmp := p + ".tmp"
	os.Remove(tmp)
	if err := os.WriteFile(tmp, []byte(r.later(c.now()).UTC().Format(time.RFC3339Nano)+"\n"), 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}
