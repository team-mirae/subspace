// SPDX-License-Identifier: BSD-2-Clause

//go:build !unix

package oshook

import "os"

// noFollow: no such open flag on this platform.
const noFollow = 0

// rootOnlyDir: no owner to tell here, so no further link is followed.
var rootOnlyDir = func(string) bool { return false }

// fileID: no file id on this platform; size and time have to do.
func fileID(os.FileInfo) uint64 { return 0 }
