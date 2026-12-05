// SPDX-License-Identifier: BSD-2-Clause

package coord

// RelayConfigBuilds returns how many relay configurations were computed.
func (c *Coordinator) RelayConfigBuilds() uint64 { return c.relayCfgs.builds.Load() }
