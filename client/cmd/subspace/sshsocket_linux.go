// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"fmt"
	"os/exec"

	"github.com/team-mirae/subspace/client/oshook"
)

// sshSocketListener describes, if sshd is socket-activated, why its
// ListenAddress does not decide where it can be reached: systemd's socket
// unit listens on addresses of its own (Ubuntu 22.10 and later, by
// default).
func sshSocketListener() string {
	for _, unit := range []string{"ssh.socket", "sshd.socket"} {
		if exec.Command(oshook.SystemTool("systemctl"), "is-active", "--quiet", unit).Run() == nil {
			return fmt.Sprintf("sshd is started by systemd's %[1]s, which listens on the addresses in its own configuration, not on sshd's ListenAddress: --mesh-only has not taken effect yet. Where the distribution derives the socket's addresses from sshd's configuration (Ubuntu), run systemctl daemon-reload, then systemctl restart %[1]s; otherwise give %[1]s the mesh address in a drop-in. Then check with ss -tln that sshd's port is bound to the mesh address only.", unit)
		}
	}
	return ""
}
