// SPDX-License-Identifier: BSD-2-Clause

package coord

import "time"

// Hooks for the package's external tests.

// MeshView returns the shared view's identity: equal values are the same
// view.
func (c *Coordinator) MeshView() any { return c.mesh() }

// Counts returns how many views were decoded and maps built so far.
func (c *Coordinator) Counts() (views, maps uint64) { return c.meshBuilds.Load(), c.mapBuilds.Load() }

// FailSSHRecords makes the commits of SSH issuance records fail with err
// (nil: commit again), as a store that can't write does.
func (c *Coordinator) FailSSHRecords(err error) { c.sshRecordErr = err }

// SetBodyReadTimeout changes how long a request body may take to arrive and
// returns a function that puts the old value back.
func SetBodyReadTimeout(d time.Duration) (restore func()) {
	old := bodyReadTimeout
	bodyReadTimeout = d
	return func() { bodyReadTimeout = old }
}
