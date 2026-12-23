// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"log/slog"
	"os"
	"runtime/debug"

	"github.com/team-mirae/subspace/core/hostmem"
)

// limitMemory gives the Go runtime a soft limit of three quarters of the
// memory the server may use: its unit's MemoryMax, or the host's memory
// where that is less or there is no unit. Without one the collector waits
// until the heap is twice what was last in use, which after a burst of
// requests can be more than there is; with it the collector works harder
// as the limit nears, and the kernel has no reason to end the process. The
// quarter is for what the runtime doesn't count (the sockets' buffers,
// mostly). A limit the operator set in GOMEMLIMIT stands.
func limitMemory(log *slog.Logger) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	if n := softLimit(hostmem.Total()); n > 0 {
		debug.SetMemoryLimit(n)
		log.Info("memory limit", "soft_mb", n>>20)
	}
}

// softLimit is the runtime's limit for a server that may use total bytes; 0
// is none, where total isn't known (0).
func softLimit(total uint64) int64 { return int64(total / 4 * 3) }
