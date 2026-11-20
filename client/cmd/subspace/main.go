// SPDX-License-Identifier: BSD-2-Clause

// Command subspace is the client daemon and CLI (docs/spec.md).
package main

import (
	"fmt"
	"os"

	"github.com/team-mirae/subspace/core"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Println("subspace", core.Version)
		return
	}
	fmt.Fprintln(os.Stderr, "subspace: client daemon and CLI: not implemented yet")
	os.Exit(2)
}
