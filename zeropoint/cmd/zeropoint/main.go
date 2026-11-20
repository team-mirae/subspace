// SPDX-License-Identifier: BSD-2-Clause

// Command zeropoint is the inbound gate (docs/spec.md).
package main

import (
	"fmt"
	"os"

	"github.com/team-mirae/subspace/core"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Println("zeropoint", core.Version)
		return
	}
	fmt.Fprintln(os.Stderr, "zeropoint: inbound gate: not implemented yet")
	os.Exit(2)
}
