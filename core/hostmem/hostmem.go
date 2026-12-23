// SPDX-License-Identifier: BSD-2-Clause

// Package hostmem tells a server how much memory it may use.
package hostmem

import (
	"bytes"
	"os"
	"path"
	"strconv"
	"strings"
)

// Total is the smaller of the host's memory and the limit of the control
// group the process runs in (cgroup v2: a unit's MemoryMax, a container's
// limit), in bytes; 0 where neither can be told (not Linux).
func Total() uint64 { return total(os.ReadFile) }

// total is Total, with read to read files.
func total(read func(string) ([]byte, error)) uint64 {
	least := uint64(0)
	take := func(s string, unit uint64) {
		if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil && n > 0 && n < 1<<50 && (least == 0 || n*unit < least) {
			least = n * unit
		}
	}
	if b, err := read("/proc/meminfo"); err == nil {
		for line := range bytes.Lines(b) {
			if v, ok := strings.CutPrefix(string(line), "MemTotal:"); ok {
				take(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 1<<10)
			}
		}
	}
	if b, err := read("/proc/self/cgroup"); err == nil {
		for line := range bytes.Lines(b) {
			if p, ok := strings.CutPrefix(strings.TrimSpace(string(line)), "0::"); ok {
				if b, err := read(path.Join("/sys/fs/cgroup", p, "memory.max")); err == nil {
					take(string(b), 1) // "max" is no number, and no limit
				}
			}
		}
	}
	return least
}
