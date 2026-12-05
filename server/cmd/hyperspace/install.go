// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

const unitText = `[Unit]
Description=hyperspace (subspace coordinator)
# Started after the clock is synchronized (where a unit such as
# chrony-wait.service orders itself before time-sync.target): the server
# judges sessions, certificates and leases by it, and checks it at start.
After=network-online.target time-sync.target
Wants=network-online.target time-sync.target

[Service]
User=hyperspace
Group=hyperspace
ExecStart=/usr/local/bin/hyperspace serve -data /var/lib/hyperspace -env /etc/hyperspace/.env
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitCORE=0
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/hyperspace
ReadOnlyPaths=/etc/hyperspace

[Install]
WantedBy=multi-user.target
`

// The backup unit runs with the server's sandbox: it reads the store and
// the KEK, writes only the backup directory, and passes the file to the
// upload hook (which reaches the network as the service user).
const backupServiceText = `[Unit]
Description=hyperspace encrypted backup (upload is configured in /etc/hyperspace/backup-upload)

[Service]
Type=oneshot
User=hyperspace
Group=hyperspace
ExecStart=/bin/sh -c 'f=$(/usr/local/bin/hyperspace backup -data /var/lib/hyperspace -env /etc/hyperspace/.env) && echo "backup: $f" && if [ -x /etc/hyperspace/backup-upload ]; then /etc/hyperspace/backup-upload "$f"; fi'
CapabilityBoundingSet=
NoNewPrivileges=true
LimitCORE=0
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/hyperspace
ReadOnlyPaths=/etc/hyperspace
`

const backupTimerText = `[Unit]
Description=daily hyperspace backup

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
`

// toolDirs are where install looks for the OS tools it runs as root: never
// PATH, which sudo may keep and whose directories may belong to someone
// else.
var toolDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// systemTool returns the path of an OS tool in toolDirs. One that isn't
// there still gets a path, so that running it says what is missing.
func systemTool(name string) string {
	for _, dir := range toolDirs {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return filepath.Join(toolDirs[0], name)
}

// replaceFile writes what src reads to target, with mode: through a new
// temporary file next to it (created, not opened if it exists), synced
// before it is renamed over target and the directory synced after.
func replaceFile(target string, src io.Reader, mode os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(target)+".new-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(tmp, src)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), target)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync() // best effort: not every file system syncs directories
		d.Close()
	}
	return nil
}

// serviceUser returns the hyperspace user's ids, creating the user first
// if there is none.
func serviceUser() (uid, gid int, err error) {
	u, err := user.Lookup("hyperspace")
	if err != nil {
		var unknown user.UnknownUserError
		if !errors.As(err, &unknown) {
			return 0, 0, err
		}
		if out, err := exec.Command(systemTool("useradd"), "--system", "--home-dir", "/var/lib/hyperspace", "--shell", "/sbin/nologin", "hyperspace").CombinedOutput(); err != nil {
			return 0, 0, fmt.Errorf("useradd: %v: %s", err, out)
		}
		if u, err = user.Lookup("hyperspace"); err != nil {
			return 0, 0, err
		}
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err := errors.Join(err1, err2); err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}

// ensureDir makes path a directory (not a link to one) with this owner
// and mode.
func ensureDir(path string, uid, gid int, mode os.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	if err := os.Lchown(path, uid, gid); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func cmdInstall(args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("install needs root")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self != "/usr/local/bin/hyperspace" {
		in, err := os.Open(self)
		if err != nil {
			return err
		}
		err = replaceFile("/usr/local/bin/hyperspace", in, 0o755)
		in.Close()
		if err != nil {
			return err
		}
	}
	uid, gid, err := serviceUser()
	if err != nil {
		return err
	}
	if err := ensureDir("/var/lib/hyperspace", uid, gid, 0o700); err != nil {
		return err
	}
	if err := ensureDir("/etc/hyperspace", 0, gid, 0o750); err != nil {
		return err
	}
	for path, text := range map[string]string{
		"/etc/systemd/system/hyperspace.service":        unitText,
		"/etc/systemd/system/hyperspace-backup.service": backupServiceText,
		"/etc/systemd/system/hyperspace-backup.timer":   backupTimerText,
	} {
		if err := replaceFile(path, strings.NewReader(text), 0o644); err != nil {
			return err
		}
	}
	if out, err := exec.Command(systemTool("systemctl"), "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("daemon-reload: %s", out)
	}
	fmt.Print(`Installed /usr/local/bin/hyperspace, the hyperspace user, hyperspace.service and a daily backup timer.

Next:
  hyperspace init -chown hyperspace -data /var/lib/hyperspace -env /etc/hyperspace/.env -admin <you> -mesh-cidr <cidr>
  systemctl enable --now hyperspace hyperspace-backup.timer
See docs/deploy-aws.md for the full runbook (KEK escrow, backups to S3, DNS).
`)
	return nil
}
