// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
# Once the daemon has stopped, whatever stopped it: take away the kernel
# interface, its nftables table and the DNS settings a daemon that was
# killed leaves (a clean stop takes them itself); the unreachable routes
# beneath the mesh ranges stay. "-": a failure here neither fails the unit
# nor holds up the restart.
ExecStopPost=-/usr/local/bin/subspace service-stopped
Restart=always
RestartSec=2
# Exit status 3: another daemon answers on the socket (one run by hand).
# Not started again until someone starts it, once that one has stopped.
RestartPreventExitStatus=3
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

// installFS is how writableBy sees the file system (tests replace it).
var installFS = struct {
	lstat, stat  func(string) (os.FileInfo, error)
	evalSymlinks func(string) (string, error)
}{os.Lstat, os.Stat, filepath.EvalSymlinks}

// writableBy says why someone other than root could replace the file at
// path, or a directory on the way to it: the service runs that file as
// root, so whoever can replace it gets root without a password. On Intel
// Macs with Homebrew, /usr/local/bin belongs to the admin user who
// installed Homebrew (finding #90). A directory that isn't there yet is
// skipped (the install fails on it anyway); one that is a link is checked
// where it leads. Empty: only root can.
func writableBy(path string) string {
	check := func(p string, fi os.FileInfo) string {
		uid, ok := fileOwner(fi)
		if !ok {
			return "" // no owners on this platform
		}
		gid, _ := fileGroup(fi)
		switch perm := fi.Mode().Perm(); {
		case uid != 0:
			return fmt.Sprintf("%s belongs to uid %d, not root", p, uid)
		case perm&0o002 != 0:
			return fmt.Sprintf("%s can be written by every user", p)
		case perm&0o020 != 0 && gid != 0:
			return fmt.Sprintf("%s can be written by group %d", p, gid)
		}
		return ""
	}
	if fi, err := installFS.lstat(path); err == nil && fi.Mode().IsRegular() {
		if why := check(path, fi); why != "" {
			return why
		}
	}
	dir := filepath.Dir(path)
	if real, err := installFS.evalSymlinks(dir); err == nil {
		dir = real
	}
	for {
		if fi, err := installFS.stat(dir); err == nil {
			if why := check(dir, fi); why != "" {
				return why
			}
		}
		up := filepath.Dir(dir)
		if up == dir {
			return ""
		}
		dir = up
	}
}

// cliReach is what the install tells the operator about the CLI group: its
// members act for the node, with its owner's SSH rights (finding #90).
func cliReach(group string) string {
	return fmt.Sprintf("Members of %s can use the CLI without sudo. They act for this node: subspace ssh logs them in, with the node owner's SSH rights, wherever the mesh policy lets the owner in (a touch where the policy asks for one).", group)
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
	acceptWritable := false
	for _, a := range args {
		switch a {
		case "--accept-writable-bin-dir", "-accept-writable-bin-dir":
			acceptWritable = true
		default:
			return errors.New("usage: sudo subspace install [--accept-writable-bin-dir]")
		}
	}
	if why := writableBy(binPath); why != "" {
		if !acceptWritable {
			return fmt.Errorf("%s: whoever can write there can replace %s, which runs as root, and so become root without a password. Make it writable by root only, or install anyway with --accept-writable-bin-dir", why, binPath)
		}
		fmt.Fprintf(os.Stderr, "warning: %s: whoever can write there can replace %s, which runs as root (installing anyway: --accept-writable-bin-dir)\n", why, binPath)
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
		if err := run(systemctl, "enable", "subspace"); err != nil {
			return err
		}
		// restart, not enable --now: that leaves a daemon already running
		// as it was, on the old binary.
		if err := run(systemctl, "restart", "subspace"); err != nil {
			return err
		}
		waitDaemon(daemon.DefaultSocket, daemonStartWait)
		fmt.Println("Installed and started subspace.service.")
		fmt.Println(cliReach("the 'subspace' group"))
	case "darwin":
		if err := os.WriteFile(launchdPlist, []byte(plistText), 0o644); err != nil {
			return err
		}
		if err := reloadLaunchd(); err != nil {
			return err
		}
		waitDaemon(daemon.DefaultSocket, daemonStartWait)
		fmt.Println("Installed and started the subspace launchd daemon.")
		fmt.Println(cliReach("the admin group"))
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
	// A daemon that stopped cleanly has taken its interface and tables away
	// (but for the one that holds a node to its exit until a restart, which
	// goes here) and put the system's DNS back itself. One that was already
	// dead (it crashed, or was killed) has not, and with the service gone no
	// later start will: do it here (findings #110, #112). The unreachable
	// routes beneath the mesh ranges outlive every stop, so that a restart
	// leaks nothing; with subspace gone for good they go too (finding #111),
	// or mesh addresses would stay unreachable until the next reboot. Only
	// those beneath the ranges of the map the node kept: an unreachable
	// route elsewhere is someone else's, whatever its metric.
	if err := removeLeftovers(daemon.SavedMeshRanges(state.DefaultDir()), false); err != nil {
		fmt.Fprintln(os.Stderr, "warning:", clean(err.Error()))
	}
	fmt.Println(uninstalled(runtime.GOOS))
	return nil
}

// uninstalled is what uninstall says it did.
func uninstalled(goos string) string {
	gone := "Removed the service (its interface goes with the daemon)."
	if goos == "linux" {
		gone = "Removed the service, with its interface, its nftables table and the unreachable routes beneath the mesh ranges."
	}
	return gone + " State and the binary are kept; delete /var/lib/subspace (Linux) or /var/db/subspace (macOS) to discard the node's keys."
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
// daemonStartWait is how long install waits for the daemon it started to
// answer, so that a `subspace up` right after it does not find no daemon.
const daemonStartWait = 20 * time.Second

// waitDaemon returns once the daemon answers on socket, or warns when it
// still does not after wait.
func waitDaemon(socket string, wait time.Duration) {
	for end := time.Now().Add(wait); ; {
		_, err := daemon.CallTimeout(socket, daemon.Request{Cmd: "status"}, 2*time.Second)
		if err == nil || !errors.Is(err, daemon.ErrNoDaemon) {
			return
		}
		if time.Now().After(end) {
			fmt.Fprintf(os.Stderr, "warning: the daemon does not answer on %s yet (%v)\n", socket, err)
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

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
