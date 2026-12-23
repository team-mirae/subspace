// SPDX-License-Identifier: BSD-2-Clause

package coord

import "time"

// Hooks for the package's external tests.

// MaxCertsPerNode is the bound on the certificates on record for a node.
const MaxCertsPerNode = maxCertsPerNode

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

// SetPublishHook runs f in PublishRelease after the source is verified and
// before it is copied; it returns a function that removes it.
func SetPublishHook(f func()) (restore func()) {
	testHookPublishVerified = f
	return func() { testHookPublishVerified = nil }
}

// SetHookApproved sets a function to run between an approval's
// verification and the commit it is for.
func SetHookApproved(fn func()) { testHookApproved = fn }

// MakeDeltas makes the missing deltas to the release on offer, as
// RunReleaseDeltas does.
func (c *Coordinator) MakeDeltas() { c.makeDeltas() }

// SpendSSHCertsOf uses up what is left of the SSH certificates the nodes
// of owner may be issued together, and returns how many that was.
func (c *Coordinator) SpendSSHCertsOf(owner string) int { return c.spend(limitSSHCertOwner, owner) }

// SpendHostCertsOf is the same for SSH host certificates.
func (c *Coordinator) SpendHostCertsOf(owner string) int { return c.spend(limitHostCertOwner, owner) }

func (c *Coordinator) spend(class limitClass, key string) int {
	n := 0
	for {
		if ok, _ := c.take(class, key); !ok {
			return n
		}
		n++
	}
}
