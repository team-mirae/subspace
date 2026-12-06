// SPDX-License-Identifier: BSD-2-Clause

//go:build !unix

package main

import "os"

// noFollow: no such open flag on this platform.
const noFollow = 0

// fileOwner: no owner to compare on this platform.
func fileOwner(os.FileInfo) (int, bool) { return 0, false }

// fileGroup: no group to compare on this platform.
func fileGroup(os.FileInfo) (int, bool) { return 0, false }
