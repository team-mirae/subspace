// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/oshook"
	"github.com/team-mirae/subspace/client/state"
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
# /etc/resolv.conf: the direct DNS method (hosts without systemd-resolved);
# "-" because it may not exist.
# /etc/ssh: the system sshd's drop-in, user CA and host certificate that
# subspace ssh setup-host wrote, kept bound to the node's current name and
# tranche (or emptied when they can't be).
ReadWritePaths=/run /var/run -/etc/resolv.conf -/etc/ssh

[Install]
WantedBy=multi-user.target
`

// macLog is the daemon's log file on macOS. launchd opens it as the
// daemon's stderr (so that what a daemon that can't even start says is
// kept), and the daemon is told its path with -log: it takes the file out
// of everyone's reach but root's and the CLI group's, and rotates it
// (logfile.go). launchd alone made it world-readable and let it grow for
// good (finding #126).
const macLog = "/var/log/subspace.log"

const plistText = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.teammirae.subspace</string>
  <key>ProgramArguments</key><array><string>/usr/local/bin/subspace</string><string>daemon</string><string>-log</string><string>` + macLog + `</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>` + macLog + `</string>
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

func cmdInstall(args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("install needs root (sudo subspace install)")
	}
	if len(args) == 1 && args[0] == "--refresh-unit" { // used by subspace update
		changed, err := refreshUnit()
		if changed {
			fmt.Println("refreshed")
		}
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self != binPath {
		f, err := os.Open(self)
		if err != nil {
			return err
		}
		err = replaceWith(binPath, f, 0o755) // synced before it replaces the old one (#76)
		f.Close()
		if err != nil {
			return err
		}
	}
	switch runtime.GOOS {
	case "linux":
		systemctl := oshook.SystemTool("systemctl")
		if exec.Command(oshook.SystemTool("getent"), "group", "subspace").Run() != nil {
			run(oshook.SystemTool("groupadd"), "--system", "subspace")
		}
		if err := os.WriteFile(systemdUnit, []byte(unitText), 0o644); err != nil {
			return err
		}
		if err := run(systemctl, "daemon-reload"); err != nil {
			return err
		}
		if err := run(systemctl, "enable", "--now", "subspace"); err != nil {
			return err
		}
		fmt.Println("Installed and started subspace.service. Add users to the 'subspace' group to use the CLI without sudo.")
	case "darwin":
		if err := os.WriteFile(launchdPlist, []byte(plistText), 0o644); err != nil {
			return err
		}
		if err := reloadLaunchd(); err != nil {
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
	// What the node made the host trust goes with the service: asked of
	// the daemon while it still runs, or from the record trust install kept.
	cleanHostTrust(daemonRoot(daemon.DefaultSocket))
	switch runtime.GOOS {
	case "linux":
		systemctl := oshook.SystemTool("systemctl")
		run(systemctl, "disable", "--now", "subspace")
		os.Remove(systemdUnit)
		run(systemctl, "daemon-reload")
	case "darwin":
		run("/bin/launchctl", "bootout", "system/"+launchdLabel)
		os.Remove(launchdPlist)
	}
	os.Remove("/var/run/subspace.sock")
	// A daemon that stopped cleanly has put the system's DNS back itself.
	// One that was already dead (it crashed, or was killed) has not, and
	// with the service gone no later start will: do it here (finding #110).
	if err := oshook.RestoreDNS(state.DefaultDir()); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the system's DNS settings may still point at subspace:", clean(err.Error()))
	}
	fmt.Println("Removed the service (interface, routes and filter go with the daemon). State and the binary are kept; delete /var/lib/subspace (Linux) or /var/db/subspace (macOS) to discard the node's keys.")
	return nil
}

// refreshUnit rewrites the systemd unit if it differs from this binary's,
// so an update also brings unit fixes. It reports whether it changed it
// (the service then needs a real restart to apply the new sandbox).
func refreshUnit() (bool, error) {
	if runtime.GOOS != "linux" {
		return false, nil
	}
	cur, err := os.ReadFile(systemdUnit)
	if err != nil {
		return false, nil // not installed as a unit (container, manual)
	}
	if string(cur) == unitText {
		return false, nil
	}
	if err := os.WriteFile(systemdUnit, []byte(unitText), 0o644); err != nil {
		return false, err
	}
	return true, run(oshook.SystemTool("systemctl"), "daemon-reload")
}

// unitOutdated describes an installed unit that differs from this
// binary's ("" if current or not installed).
func unitOutdated() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	cur, err := os.ReadFile(systemdUnit)
	if err != nil || string(cur) == unitText {
		return ""
	}
	return "the installed service unit is older than this version: sudo subspace install (or the next sudo subspace update) refreshes it"
}

// reloadLaunchd replaces the running daemon with the one the plist names.
// bootout returns before the old job has exited, and a bootstrap while it is
// still going fails with "5: Input/output error" and leaves no daemon at all,
// so wait for the old job to be gone and retry the bootstrap a few times.
func reloadLaunchd() error {
	run("/bin/launchctl", "bootout", "system/"+launchdLabel)
	for i := 0; i < 50 && exec.Command("/bin/launchctl", "print", "system/"+launchdLabel).Run() == nil; i++ {
		time.Sleep(200 * time.Millisecond)
	}
	var err error
	for i := 0; i < 5; i++ {
		if err = run("/bin/launchctl", "bootstrap", "system", launchdPlist); err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("%w (the daemon is not running: retry with sudo launchctl bootstrap system %s)", err, launchdPlist)
}
