// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux

package hostenv

// ClockSynchronized reports whether the system clock is disciplined by a
// time daemon. Only Linux (where the coordinator runs) is asked; elsewhere
// it is not known.
func ClockSynchronized() (synced, known bool) { return false, false }
