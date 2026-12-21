// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux

package datapath

// systemClockChanges: only Linux has tables with a lease.
func systemClockChanges(<-chan struct{}) <-chan struct{} { return nil }
