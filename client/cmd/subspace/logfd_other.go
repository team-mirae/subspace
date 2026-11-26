// SPDX-License-Identifier: BSD-2-Clause

//go:build !darwin && !linux

package main

import "os"

// dupOnStderr: no descriptor to redirect on this platform; the log itself
// is written to the file all the same.
func dupOnStderr(*os.File) error { return nil }
