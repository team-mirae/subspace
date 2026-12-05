// SPDX-License-Identifier: BSD-2-Clause

//go:build !unix

package sshd

import "os"

// systemSupported: no setup-host drop-in to keep here.
const systemSupported = false

const noFollow = 0

func fileOwner(os.FileInfo) int { return -1 }
