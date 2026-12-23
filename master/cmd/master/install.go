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

// serveCommand is how master.service starts the server: with the two
// files that say what a hardware key is (the operator fills them in,
// docs/operations.md "Hardware keys"). install creates both, empty of
// certificates and models, if they don't exist. deploy/next/install-master.sh
// writes the same command, plus its own flags, into a drop-in.
const serveCommand = "/usr/local/bin/master serve -data /var/lib/master -env /etc/master/.env" +
	" -attestation-roots " + attestationRootsFile + " -allowed-aaguids-file " + allowedAAGUIDsFile

const unitText = `[Unit]
Description=master (subspace coordinator)
# Started after the clock is synchronized (where a unit such as
# chrony-wait.service orders itself before time-sync.target): the server
# judges sessions, certificates and leases by it, and checks it at start.
After=network-online.target time-sync.target
Wants=network-online.target time-sync.target

[Service]
User=master
Group=master
ExecStart=` + serveCommand + `
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitCORE=0
# What the server may use of the host's memory. The Go runtime keeps itself
# to three quarters of it (limitMemory); past all of it the kernel ends this
# service, not another one of the host's.
MemoryMax=75%
# The rest of the sandbox is the relay's (relay install), but for two things
# the server does that the relay doesn't: it asks the kernel whether the
# clock is synchronized (adjtimex, read only), so that call is allowed and
# ProtectClock, which would refuse it, is left out (the capability set above
# already keeps the clock from being set); and it serves the control socket
# in its store directory (AF_UNIX).
UMask=0077
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service adjtimex
SystemCallErrorNumber=EPERM
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/master
ReadOnlyPaths=/etc/master

[Install]
WantedBy=multi-user.target
`

// What install writes where the operator's attestation roots and approved
// models go, when there is no such file yet. Neither holds a certificate
// or a model: which vendors and models a network accepts is its operator's
// choice.
const attestationRootsPlaceholder = `# Attestation root certificates of the security key vendors whose keys the
# superadmins and admins of this network sign in with (PEM).
# master serve reads this file at start (-attestation-roots).
#
# Append each vendor's FIDO attestation root certificate below, as the vendor
# publishes it (or as the FIDO Metadata Service lists it), each as one
# "BEGIN CERTIFICATE" ... "END CERTIFICATE" block. Lines outside those blocks
# are ignored. Check each certificate's fingerprint against the vendor's site.
#
# With no certificate here, no key can be recognised as a hardware key.
# After changing this file: systemctl restart master
# See docs/operations.md, "Hardware keys".
`

const allowedAAGUIDsPlaceholder = `# Authenticator models (AAGUIDs) that count as hardware keys for the
# superadmins and admins of this network: one per line, as a UUID.
# master serve reads this file at start (-allowed-aaguids-file).
#
# A key is a hardware key only if its attestation chains to a certificate in
# attestation-roots.pem, its model is listed here, and it is not
# backup-eligible (not a synced passkey). With no model here, no key is one.
# Each vendor publishes the AAGUIDs of its models. Example (not a real model):
#
# 00000000-0000-0000-0000-000000000000   # Example Key 5 NFC
#
# After changing this file: systemctl restart master
# See docs/operations.md, "Hardware keys".
`

// createIfAbsent writes text to path with this group and mode unless
// something is there already (a file the operator filled in is never
// touched; a link is not followed).
func createIfAbsent(path, text string, gid int, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if err == nil {
		err = f.Chown(0, gid)
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// The backup unit runs with the server's sandbox: it reads the store and
// the KEK, writes only the backup directory, and passes the file to the
// upload hook (which reaches the network as the service user).
const backupServiceText = `[Unit]
Description=master encrypted backup (upload is configured in /etc/master/backup-upload)

[Service]
Type=oneshot
User=master
Group=master
ExecStart=/bin/sh -c 'f=$(/usr/local/bin/master backup -data /var/lib/master -env /etc/master/.env) && echo "backup: $f" && if [ -x /etc/master/backup-upload ]; then /etc/master/backup-upload "$f"; fi'
CapabilityBoundingSet=
NoNewPrivileges=true
LimitCORE=0
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/master
ReadOnlyPaths=/etc/master
`

const backupTimerText = `[Unit]
Description=daily master backup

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

// serviceUser returns the master user's ids, creating the user first
// if there is none.
func serviceUser() (uid, gid int, err error) {
	u, err := user.Lookup("master")
	if err != nil {
		var unknown user.UnknownUserError
		if !errors.As(err, &unknown) {
			return 0, 0, err
		}
		if out, err := exec.Command(systemTool("useradd"), "--system", "--home-dir", "/var/lib/master", "--shell", "/sbin/nologin", "master").CombinedOutput(); err != nil {
			return 0, 0, fmt.Errorf("useradd: %v: %s", err, out)
		}
		if u, err = user.Lookup("master"); err != nil {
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
	if self != "/usr/local/bin/master" {
		in, err := os.Open(self)
		if err != nil {
			return err
		}
		err = replaceFile("/usr/local/bin/master", in, 0o755)
		in.Close()
		if err != nil {
			return err
		}
	}
	uid, gid, err := serviceUser()
	if err != nil {
		return err
	}
	if err := ensureDir("/var/lib/master", uid, gid, 0o700); err != nil {
		return err
	}
	if err := ensureDir("/etc/master", 0, gid, 0o750); err != nil {
		return err
	}
	// The unit names both files, so both exist before it can start.
	for path, text := range map[string]string{attestationRootsFile: attestationRootsPlaceholder, allowedAAGUIDsFile: allowedAAGUIDsPlaceholder} {
		if err := createIfAbsent(path, text, gid, 0o640); err != nil {
			return err
		}
	}
	for path, text := range map[string]string{
		"/etc/systemd/system/master.service":        unitText,
		"/etc/systemd/system/master-backup.service": backupServiceText,
		"/etc/systemd/system/master-backup.timer":   backupTimerText,
	} {
		if err := replaceFile(path, strings.NewReader(text), 0o644); err != nil {
			return err
		}
	}
	if out, err := exec.Command(systemTool("systemctl"), "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("daemon-reload: %s", out)
	}
	fmt.Print(`Installed /usr/local/bin/master, the master user, master.service and a daily backup timer.

Hardware keys: master.service starts the server with
  -attestation-roots ` + attestationRootsFile + `
  -allowed-aaguids-file ` + allowedAAGUIDsFile + `
Put your security key vendors' attestation root certificates in the first and the
approved models (AAGUIDs) in the second (existing files are kept), then restart master.
Until both are filled in, no key counts as a hardware key (docs/operations.md, Hardware keys).

Next, on a new host:
  master init -chown master -data /var/lib/master -env /etc/master/.env -admin <you> \
    -control-host <host> -mesh-domain <domain> -gate-domain <domain> -mesh-cidr <cidr>
  systemctl enable --now master master-backup.timer
See docs/deploy-next.md (scripts/deploy-next.sh does these steps on AWS).
`)
	return nil
}
