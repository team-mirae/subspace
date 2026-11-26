// SPDX-License-Identifier: BSD-2-Clause

//go:build !darwin && !linux

package daemon

// netEvents: no way to be told on this system; the caller looks on a timer.
func netEvents(<-chan struct{}) <-chan struct{} { return nil }
