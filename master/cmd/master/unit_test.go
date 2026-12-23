// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"strings"
	"testing"
)

func unitLines(text string) map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(text, "\n") {
		m[l] = true
	}
	return m
}

// master.service keeps the server in the sandbox the relay runs in, less
// what the server itself needs: the read-only adjtimex call behind the
// clock warning (so no ProtectClock, whose filter refuses it), the control
// socket (AF_UNIX) and its store directory.
func TestServerUnitSandbox(t *testing.T) {
	unit := unitLines(unitText)
	for _, want := range []string{
		"User=master",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
		"NoNewPrivileges=true",
		"LimitCORE=0",
		"MemoryMax=75%",
		"UMask=0077",
		"PrivateDevices=yes",
		"ProtectKernelTunables=yes",
		"ProtectKernelModules=yes",
		"ProtectKernelLogs=yes",
		"ProtectControlGroups=yes",
		"ProtectHostname=yes",
		"ProtectProc=invisible",
		"RestrictNamespaces=yes",
		"RestrictRealtime=yes",
		"RestrictSUIDSGID=yes",
		"LockPersonality=yes",
		"MemoryDenyWriteExecute=yes",
		"RemoveIPC=yes",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
		"SystemCallArchitectures=native",
		"SystemCallFilter=@system-service adjtimex",
		"SystemCallErrorNumber=EPERM",
		"ProtectSystem=strict",
		"ReadWritePaths=/var/lib/master",
		"ReadOnlyPaths=/etc/master",
	} {
		if !unit[want] {
			t.Errorf("master.service has no line %q", want)
		}
	}
	for l := range unit {
		if strings.HasPrefix(l, "ProtectClock=") || strings.HasPrefix(l, "PrivateUsers=") || strings.HasPrefix(l, "PrivateNetwork=") {
			t.Errorf("master.service has %q: the server reads the clock's state, tells callers of its socket apart by uid and serves the network", l)
		}
	}
}

// The backup unit runs a shell and the upload hook (the AWS CLI on AWS, with
// the instance role): it keeps the store's sandbox but none of the limits
// that an interpreter or a call to the metadata service would trip over.
func TestBackupUnitRunsTheUploadHook(t *testing.T) {
	for l := range unitLines(backupServiceText) {
		for _, p := range []string{"MemoryDenyWriteExecute=", "SystemCallFilter=", "RestrictAddressFamilies=", "IPAddressDeny=", "PrivateNetwork="} {
			if strings.HasPrefix(l, p) {
				t.Errorf("master-backup.service has %q", l)
			}
		}
	}
	if !unitLines(backupServiceText)["ReadWritePaths=/var/lib/master"] {
		t.Error("master-backup.service can't write the backup directory")
	}
}
