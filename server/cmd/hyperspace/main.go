// SPDX-License-Identifier: BSD-2-Clause

// Command hyperspace is the coordinator CLI and control server (docs/spec.md).
package main

import (
	"fmt"
	"os"

	"github.com/team-mirae/subspace/core"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Println("hyperspace", core.Version)
		return
	}
	fmt.Fprintln(os.Stderr, "hyperspace: coordinator CLI and control server: not implemented yet")
	os.Exit(2)
}
