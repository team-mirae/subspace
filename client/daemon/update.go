// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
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
	// DevUpdate: the daemon was started with -allow-dev-update, so a
	// running version that can't be placed among the releases may be
	// replaced by one (UpgradeOrder).
	DevUpdate bool `json:"dev_update,omitempty"`
	// Warnings about the offered manifest (release.Manifest.Freshness): an
	// expired one, an old-format one.
	Warnings []string `json:"warnings,omitempty"`
	// Sequence is the highest manifest sequence this node has been
	// offered, this manifest's included: the CLI, which checks the
	// manifest again before it installs, refuses a lower one too.
	Sequence uint64 `json:"sequence,omitempty"`
}

// releaseSeqFile holds the highest manifest sequence this node was offered.
func (d *Daemon) releaseSeqFile() string { return filepath.Join(d.cfg.StateDir, "release-sequence") }

// releaseFreshness checks m's expiry and sequence (release.Manifest.Freshness)
// against the highest sequence this node was offered before, and
// remembers m's if it is higher. seen is the highest after that.
func (d *Daemon) releaseFreshness(m *release.Manifest, now time.Time) (warnings []string, seen uint64, err error) {
	var last uint64
	if b, err := os.ReadFile(d.releaseSeqFile()); err == nil {
		last, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	warnings, err = m.Freshness(now, last)
	if err != nil {
		return nil, last, err
	}
	if m.Sequence > last {
		tmp := d.releaseSeqFile() + ".tmp"
		if os.WriteFile(tmp, []byte(strconv.FormatUint(m.Sequence, 10)+"\n"), 0o644) == nil {
			os.Rename(tmp, d.releaseSeqFile())
		}
	}
	return warnings, max(last, m.Sequence), nil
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
	warnings, seen, err := d.releaseFreshness(m, time.Now())
	if err != nil {
		return nil, err
	}
	info := &ReleaseInfo{Running: core.Version, Offered: m.Version, Signed: signed, DevUpdate: d.cfg.AllowDevUpdate, Warnings: warnings, Sequence: seen}
	if checkOnly {
		return info, nil
	}
	// Compare the manifest being staged, not the one an earlier check saw:
	// the coordinator (or whoever answers for it) could offer a newer
	// release to the check and an older signed one here.
	if err := CheckUpgrade(core.Version, m.Version, true, d.cfg.AllowDevUpdate); err != nil {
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

// UpgradeOrder places an offered release against the version that is
// running: 1 if it is newer, 0 if it is the same, -1 if it is older.
//
// A running version that can't be placed among the releases ("dev", a bare
// commit hash: release.ErrUnordered) is an error. It used to sort below
// every release, so such a build took any signed release for an upgrade,
// the oldest one too (finding #71). With devUpdate, which is the daemon's
// -allow-dev-update flag, such a build counts as older than every release
// instead: the operator said that replacing it is what is wanted. Nothing
// else can't be placed: what is offered must be a release.
func UpgradeOrder(running, offered string, devUpdate bool) (int, error) {
	if _, err := release.ParseVersion(offered); err != nil {
		return 0, fmt.Errorf("the offered version %q is not a release (vX.Y.Z): not updating", offered)
	}
	c, err := release.Order(offered, running)
	switch {
	case err == nil:
		return c, nil
	case devUpdate:
		return 1, nil
	}
	return 0, fmt.Errorf("this build's version is %q, which can't be placed among the releases, so there is no telling whether %s is an upgrade: not updating. "+
		"Install a release by hand, or start the daemon with -allow-dev-update to let a release replace this build (%w)", running, offered, release.ErrUnordered)
}

// CheckUpgrade refuses to install candidate over running if it is older
// (never downgrade), the same version unless allowSame (a forced
// reinstall), or if the two can't be ordered (UpgradeOrder, which says
// what devUpdate allows).
func CheckUpgrade(running, candidate string, allowSame, devUpdate bool) error {
	c, err := UpgradeOrder(running, candidate, devUpdate)
	switch {
	case err != nil:
		return err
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
