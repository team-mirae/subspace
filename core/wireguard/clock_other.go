// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux && !darwin

package wireguard

import "time"

// readSleepTotal: no boot clock is read on this system, so Elapsed takes
// the wall clock as it is.
func readSleepTotal() (time.Duration, bool) { return 0, false }
