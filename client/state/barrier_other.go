// SPDX-License-Identifier: BSD-2-Clause

//go:build !darwin

package state

import "os"

// writeBarrier: fsync(2) is the only order there is to ask for.
func writeBarrier(f *os.File) error { return f.Sync() }
