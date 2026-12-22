// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/team-mirae/subspace/relay/state"
)

const (
	unitPath = "/etc/systemd/system/relay.service"
	envDir   = "/etc/relay"
	envPath  = envDir + "/relay.env"
)

// unitFile runs relay serve as the unprivileged relay user. It may bind the
// TLS port below 1024 (CAP_NET_BIND_SERVICE) and write only its state.
func unitFile(bin, dir string) string {
	return `# Installed by "relay install" (docs/relay.md).
[Unit]
Description=subspace relay
Documentation=https://github.com/team-mirae/subspace/blob/main/docs/relay.md
After=network-online.target time-sync.target
Wants=network-online.target time-sync.target

[Service]
Type=simple
User=relay
Group=relay
EnvironmentFile=-` + envPath + `
Environment=RELAY_STATE=` + dir + `
ExecStart=` + bin + ` serve
Restart=always
RestartSec=2
TimeoutStopSec=20
UMask=0077
LimitNOFILE=65536
LimitCORE=0

NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ReadWritePaths=` + dir + `
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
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
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
`
}

const envFile = `# relay serve settings (docs/relay.md). Restart after editing:
#   systemctl restart relay
# Daily egress cap (1GB = 10^9 bytes; 0 refuses all relaying).
RELAY_DAILY_CAP=1GB
# The cap day's fixed UTC offset (the counter resets at 00:00 here).
RELAY_DAY_UTC_OFFSET=+09:00
RELAY_UDP=:41900
RELAY_TLS=:443
# On unless set to false; false is only for a network that still has
# nodes older than v0.5.8 (docs/relay.md):
# deliver over UDP only to addresses a node has confirmed it receives at
# (older nodes can't, and are served over their TLS connection only),
#RELAY_REQUIRE_BIND_CHECK=false
# and refuse the ticket bundle that names no relay, which only such
# nodes register with.
#RELAY_REFUSE_ANY_RELAY_TICKETS=false
`

func install(args []string) error {
	fset := flag.NewFlagSet("install", flag.ExitOnError)
	bin := fset.String("bin", "/usr/local/bin/relay", "where to install the binary")
	dir := fset.String("state", state.DefaultDir, "state directory")
	fset.Parse(args)
	if runtime.GOOS != "linux" {
		return errors.New("install is for Linux with systemd")
	}
	if os.Geteuid() != 0 {
		return errors.New("install must run as root")
	}
	u, err := user.Lookup("relay")
	if err != nil {
		return fmt.Errorf("no user relay (create it: useradd --system --home-dir %s --shell /sbin/nologin relay): %w", *dir, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)

	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if self != *bin {
		if err := copyFile(self, *bin, 0o755); err != nil {
			return fmt.Errorf("installing binary: %w", err)
		}
		fmt.Println("installed", *bin)
	}
	if err := os.MkdirAll(envDir, 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(envPath); errors.Is(err, fs.ErrNotExist) {
		if err := os.WriteFile(envPath, []byte(envFile), 0o644); err != nil {
			return err
		}
		fmt.Println("wrote", envPath)
	}
	if err := state.EnsureDir(*dir); err != nil {
		return err
	}
	// The state may have been created by "relay enroll" run as root.
	if err := chownTree(*dir, uid, gid); err != nil {
		return err
	}
	if err := os.WriteFile(unitPath, []byte(unitFile(*bin, *dir)), 0o644); err != nil {
		return err
	}
	fmt.Println("wrote", unitPath)
	for _, a := range [][]string{{"daemon-reload"}, {"enable", "relay.service"}} {
		if out, err := exec.Command("systemctl", a...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %v: %v: %s", a, err, out)
		}
	}
	if _, err := os.Stat(filepath.Join(*dir, state.IdentityFile)); err != nil {
		fmt.Printf("Not enrolled yet. Enroll, then start:\n  sudo -u relay %s enroll --state %s --server https://CONTROL_HOST --name NAME\n  systemctl start relay\n", *bin, *dir)
		return nil
	}
	if out, err := exec.Command("systemctl", "restart", "relay.service").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart: %v: %s", err, out)
	}
	fmt.Println("relay.service enabled and (re)started; check with: relay status")
	return nil
}

// chownTree gives dir and what is in it to uid and gid. An upgrade runs it
// as root over the state of a running relay, which owns that directory and
// can change it meanwhile: os.Root keeps every step inside dir, also when a
// directory on the way has become a link. A file that went away is skipped.
func chownTree(dir string, uid, gid int) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(p string, _ fs.DirEntry, err error) error {
		if err == nil {
			err = root.Lchown(p, uid, gid)
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	})
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
