// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
)

const (
	binPath      = "/usr/local/bin/subspace"
	systemdUnit  = "/etc/systemd/system/subspace.service"
	launchdPlist = "/Library/LaunchDaemons/dev.teammirae.subspace.plist"
	launchdLabel = "dev.teammirae.subspace"
)

const unitText = `[Unit]
Description=subspace mesh VPN daemon
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/subspace daemon
Restart=always
RestartSec=2
# Drop to the capabilities the datapath needs once running as root.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
LimitCORE=0
ProtectHome=true
ProtectSystem=full
# systemd creates /var/lib/subspace (0700) before start.
StateDirectory=subspace
StateDirectoryMode=0700
ReadWritePaths=/run /var/run

[Install]
WantedBy=multi-user.target
`

const plistText = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.teammirae.subspace</string>
  <key>ProgramArguments</key><array><string>/usr/local/bin/subspace</string><string>daemon</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/subspace.log</string>
  <key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
</dict>
</plist>
`

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %v: %s", name, args, err, out)
	}
	return nil
}

func cmdInstall([]string) error {
	if os.Geteuid() != 0 {
		return errors.New("install needs root (sudo subspace install)")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self != binPath {
		b, err := os.ReadFile(self)
		if err != nil {
			return err
		}
		if err := os.WriteFile(binPath+".new", b, 0o755); err != nil {
			return err
		}
		if err := os.Rename(binPath+".new", binPath); err != nil {
			return err
		}
	}
	switch runtime.GOOS {
	case "linux":
		if exec.Command("getent", "group", "subspace").Run() != nil {
			run("groupadd", "--system", "subspace")
		}
		if err := os.WriteFile(systemdUnit, []byte(unitText), 0o644); err != nil {
			return err
		}
		if err := run("systemctl", "daemon-reload"); err != nil {
			return err
		}
		if err := run("systemctl", "enable", "--now", "subspace"); err != nil {
			return err
		}
		fmt.Println("Installed and started subspace.service. Add users to the 'subspace' group to use the CLI without sudo.")
	case "darwin":
		if err := os.WriteFile(launchdPlist, []byte(plistText), 0o644); err != nil {
			return err
		}
		run("/bin/launchctl", "bootout", "system/"+launchdLabel)
		if err := run("/bin/launchctl", "bootstrap", "system", launchdPlist); err != nil {
			return err
		}
		fmt.Println("Installed and started the subspace launchd daemon. Admin users can use the CLI without sudo.")
	default:
		return errors.New("install is not supported on " + runtime.GOOS)
	}
	return nil
}

func cmdUninstall([]string) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall needs root")
	}
	switch runtime.GOOS {
	case "linux":
		run("systemctl", "disable", "--now", "subspace")
		os.Remove(systemdUnit)
		run("systemctl", "daemon-reload")
	case "darwin":
		run("/bin/launchctl", "bootout", "system/"+launchdLabel)
		os.Remove(launchdPlist)
	}
	os.Remove("/var/run/subspace.sock")
	fmt.Println("Removed the service (interface, routes and filter go with the daemon). State and the binary are kept; delete /var/lib/subspace (Linux) or /var/db/subspace (macOS) to discard the node's keys.")
	return nil
}
