// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/client/control"
	"github.com/team-mirae/subspace/core"
	"github.com/team-mirae/subspace/core/release"
)

// ReleaseInfo is what the daemon found for `subspace update`.
type ReleaseInfo struct {
	Running string          `json:"running"` // this daemon's version
	Offered string          `json:"offered"` // the coordinator's current release
	Signed  *release.Signed `json:"signed,omitempty"`
	Staged  string          `json:"staged,omitempty"` // verified binary, ready to install
}

// maxBinary bounds a release download.
const maxBinary = 256 << 20

// FetchRelease gets the current release from the coordinator, verifies it
// with the compiled-in keys and, unless checkOnly, downloads this
// platform's binary into the state directory and checks it against the
// signed manifest. Installing is the (root) CLI's job.
func (d *Daemon) FetchRelease(checkOnly bool) (*ReleaseInfo, error) {
	s, err := d.session()
	if err != nil {
		return nil, err
	}
	keys, err := release.Trusted()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var signed *release.Signed
	err = s.call(ctx, func(c *control.Client) (err error) {
		signed, err = c.Release(ctx)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("coordinator: %w", err)
	}
	m, err := release.Verify(*signed, keys)
	if err != nil {
		return nil, err
	}
	info := &ReleaseInfo{Running: core.Version, Offered: m.Version, Signed: signed}
	if checkOnly {
		return info, nil
	}
	// Compare the manifest being staged, not the one an earlier check saw:
	// the coordinator (or whoever answers for it) could offer a newer
	// release to the check and an older signed one here.
	if err := CheckUpgrade(core.Version, m.Version, true); err != nil {
		return nil, err
	}
	f, ok := m.Find("subspace", runtime.GOOS, runtime.GOARCH)
	if !ok {
		return nil, fmt.Errorf("release %s has no build for %s/%s", m.Version, runtime.GOOS, runtime.GOARCH)
	}
	dir := filepath.Join(d.cfg.StateDir, "update")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	dst := filepath.Join(dir, "subspace-"+m.Version)
	tmp := dst + ".part"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return nil, err
	}
	// (Not through call: what a first try wrote would stay in the file. The
	// manifest was just fetched with this certificate.)
	err = s.currentClient().DownloadRelease(ctx, m.Version, f.OS+"-"+f.Arch, f.Name, out, maxBinary)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		var in *os.File
		if in, err = os.Open(tmp); err == nil {
			err = f.Check(in)
			in.Close()
		}
	}
	if err != nil {
		os.Remove(tmp)
		return nil, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return nil, err
	}
	info.Staged = dst
	return info, nil
}

// CheckUpgrade refuses to install candidate over running if it is older
// (never downgrade), or the same version unless allowSame (a forced
// reinstall).
func CheckUpgrade(running, candidate string, allowSame bool) error {
	switch c := release.Compare(candidate, running); {
	case c < 0:
		return fmt.Errorf("release %s is older than the running %s; not downgrading", candidate, running)
	case c == 0 && !allowSame:
		return fmt.Errorf("release %s is the running version", candidate)
	}
	return nil
}

// Executable is the daemon's own binary path (what `subspace update`
// replaces and what Reexec runs).
func Executable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	// After the file is replaced, Linux reports the old inode's path with
	// this suffix.
	return strings.TrimSuffix(p, " (deleted)"), nil
}

// Reexec stops the tunnel cleanly (it stays "up" in the saved state) and
// replaces this process with the binary at its own path: same PID, so it
// works under launchd, systemd and as a container's PID 1 alike. Only the
// daemon's own path is ever executed, never one a caller names.
func (d *Daemon) Reexec() error {
	exe, err := Executable()
	if err != nil {
		return err
	}
	if fi, err := os.Stat(exe); err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
		return errors.New("the daemon's binary is missing or not executable")
	}
	go func() {
		time.Sleep(200 * time.Millisecond) // let the reply go out
		d.mu.Lock()
		d.stopLocked()
		d.st.Save()
		d.log.Info("re-executing", "binary", exe)
		os.Remove(d.cfg.Socket)
		err := syscall.Exec(exe, os.Args, os.Environ())
		// Only reached on failure: carry on with this binary.
		d.log.Error("re-exec failed; continuing with the running binary", "err", err)
		if l, lerr := listenSocket(d.cfg.Socket, cliGroup()); lerr == nil {
			go d.serve(l, false)
		}
		if d.st.Enrolled && d.st.Up {
			d.startLocked()
		}
		d.mu.Unlock()
	}()
	return nil
}
