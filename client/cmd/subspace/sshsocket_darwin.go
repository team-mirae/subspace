// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"os/exec"

	"github.com/team-mirae/subspace/client/oshook"
)

// sshSocketListener describes, if Remote Login is on, why sshd's
// ListenAddress does not decide where it can be reached: launchd listens for
// it on every address and starts sshd per connection.
func sshSocketListener() string {
	if exec.Command(oshook.SystemTool("launchctl"), "print", "system/com.openssh.sshd").Run() != nil {
		return ""
	}
	return "macOS starts sshd (Remote Login) from launchd, which listens on every address and ignores sshd's ListenAddress: --mesh-only does not keep sshd off other networks here. Block its port outside the mesh with a firewall, or turn Remote Login off."
}
