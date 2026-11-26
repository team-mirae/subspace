// SPDX-License-Identifier: BSD-2-Clause

//go:build !unix

package oshook

import "os"

// noFollow: no such open flag on this platform.
const noFollow = 0

// fileID: no file id on this platform; size and time have to do.
func fileID(os.FileInfo) uint64 { return 0 }
