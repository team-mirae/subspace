// SPDX-License-Identifier: BSD-2-Clause

//go:build !unix

package scripttest

import "os"

func ownedByRoot(os.FileInfo) bool { return false }
