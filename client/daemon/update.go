// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
	// Delta is the size of the delta Staged was made with from this
	// daemon's own binary; 0 if the whole file was downloaded, or nothing
	// was (stageBinary).
	Delta int64 `json:"delta,omitempty"`
}

// releaseSeqFile holds the highest manifest sequence this node was offered.
func (d *Daemon) releaseSeqFile() string { return filepath.Join(d.cfg.StateDir, "release-sequence") }

// releaseFreshness checks m's expiry and sequence (release.Manifest.Freshness)
// against the highest sequence this node was offered before, and
// remembers m's if it is higher. seen is the highest after that. Without the
// record, a file that is damaged or can't be written, an update still works,
// but an older release would pass unnoticed: that is one of the warnings.
func (d *Daemon) releaseFreshness(m *release.Manifest, now time.Time) (warnings []string, seen uint64, err error) {
	d.relMu.Lock() // the record only grows, whoever asks at the same time
	defer d.relMu.Unlock()
	last, rerr := d.readReleaseSeq()
	warnings, err = m.Freshness(now, last)
	if err != nil {
		return nil, last, err
	}
	if rerr != nil {
		warnings = append(warnings, fmt.Sprintf("the record of the releases this node was offered before can't be read, so this one is not compared with them: %v", rerr))
	}
	if m.Sequence > last {
		if err := d.writeReleaseSeq(m.Sequence); err != nil {
			warnings = append(warnings, fmt.Sprintf("this node can't remember that it was offered %s, and won't notice when it is offered an older release: %v", m.Version, err))
		}
	}
	return warnings, max(last, m.Sequence), nil
}

// readReleaseSeq returns what releaseSeqFile holds; 0 if there is none yet.
func (d *Daemon) readReleaseSeq() (uint64, error) {
	b, err := os.ReadFile(d.releaseSeqFile())
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	seq, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", d.releaseSeqFile(), err)
	}
	return seq, nil
}

// writeReleaseSeq replaces releaseSeqFile; a crash leaves the old one or the
// whole new one.
func (d *Daemon) writeReleaseSeq(seq uint64) error {
	tmp := d.releaseSeqFile() + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(f, seq)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, d.releaseSeqFile())
	}
	return err
}

const (
	// maxBinary bounds a release download.
	maxBinary = 256 << 20
	// fetchTime bounds FetchRelease, which goes on without the caller: a
	// `subspace update` that is interrupted doesn't end it.
	fetchTime = 5 * time.Minute
)

// removeOldParts removes the unfinished downloads in dir that no daemon is
// writing any more: what one that was stopped in the middle left there.
func removeOldParts(dir string) {
	parts, _ := filepath.Glob(filepath.Join(dir, "*.part*"))
	for _, p := range parts {
		if fi, err := os.Lstat(p); err == nil && time.Since(fi.ModTime()) > 2*fetchTime {
			os.Remove(p)
		}
	}
}

// FetchRelease gets the current release from the coordinator, verifies it
// with the compiled-in keys and, unless checkOnly, puts this platform's
// binary into the state directory, checked against the signed manifest
// (stageBinary). Installing is the (root) CLI's job.
func (d *Daemon) FetchRelease(checkOnly bool) (*ReleaseInfo, error) {
	s, err := d.session()
	if err != nil {
		return nil, err
	}
	keys, err := release.Trusted()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), fetchTime)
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
	removeOldParts(dir)
	dst := filepath.Join(dir, "subspace-"+m.Version)
	have, _ := Executable()
	// (Not through call: what a first try wrote would stay in the file. The
	// manifest was just fetched with this certificate.)
	info.Delta, err = d.stageBinary(f, have, dst, func(from string, w io.Writer) ([]byte, error) {
		return s.currentClient().DownloadRelease(ctx, m.Version, f.OS+"-"+f.Arch, f.Name, from, w, min(f.Size+1, maxBinary))
	})
	if err != nil {
		return nil, err
	}
	info.Staged = dst
	return info, nil
}

// stageBinary puts the release binary f at dst, with as little downloaded as
// it can: nothing if it is there already (an update that didn't get to the
// end) or is the file at have, this daemon's own binary (a reinstall);
// otherwise a delta from that one, if the coordinator has it (its size is
// returned); otherwise the whole file, which is asked for once at most: a
// whole download that fails is not repeated here. However it came, what is
// at dst afterwards has been checked against f, which the release keys
// signed.
//
// get is control.Client.DownloadRelease for f.
func (d *Daemon) stageBinary(f release.File, have, dst string, get func(from string, w io.Writer) (delta []byte, err error)) (delta int64, err error) {
	check := func(p string) error {
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		return f.Check(in)
	}
	if check(dst) == nil {
		return 0, nil
	}
	// put writes the file with fill and moves it to dst if it is f. It is a
	// new file every time: another download of the same release may still be
	// going on (FetchRelease doesn't end with its caller), and what is at dst
	// has been written by one of them, which is done with it.
	put := func(fill func(io.Writer) error) error {
		out, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".part-*") // 0600
		if err != nil {
			return err
		}
		tmp := out.Name()
		err = fill(out)
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = check(tmp)
		}
		if err == nil {
			err = os.Rename(tmp, dst)
		}
		if err != nil {
			os.Remove(tmp)
		}
		return err
	}
	whole := func(w io.Writer) error {
		_, err := get("", w)
		return err
	}

	old, err := os.Open(have)
	if err != nil {
		return 0, put(whole)
	}
	defer old.Close()
	h := sha256.New()
	size, err := io.Copy(h, old)
	if err != nil {
		return 0, put(whole)
	}
	from := hex.EncodeToString(h.Sum(nil))
	if from == f.SHA256 && put(func(w io.Writer) error {
		_, err := io.Copy(w, io.NewSectionReader(old, 0, size))
		return err
	}) == nil {
		return 0, nil
	}
	isDelta := false // whether that is what the coordinator answered with
	err = put(func(w io.Writer) error {
		b, err := get(from, w)
		isDelta = b != nil
		if err != nil || !isDelta {
			return err
		}
		delta = int64(len(b))
		return release.ApplyDelta(w, old, size, b, f.Size)
	})
	// Whatever is wrong with a delta, the whole file doesn't depend on it.
	// Without one, what failed was the whole file, or it was refused.
	if err != nil && isDelta {
		d.log.Warn("the delta didn't make the release binary; downloading the whole file", "err", err)
		delta, err = 0, put(whole)
	}
	return delta, err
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
		d.pauseLocked()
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
