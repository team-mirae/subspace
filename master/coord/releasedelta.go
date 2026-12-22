// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/team-mirae/subspace/core/release"
)

// A node that updates has the binary of an earlier release, and most of the
// new one is in it. So the release on offer is kept with a delta to each of
// its binaries from the same one of every earlier release that is still here
// (releasesKept), and a node that says which binary it has is sent that delta
// in place of the whole file. The node checks what it makes of it against the
// signed manifest, as it does a whole file, and asks for the whole file when
// it isn't right: a delta decides nothing but how many bytes are sent.
//
// They are made after the release is on offer, by a goroutine of their own:
// half a second to two of one core each, which publishing doesn't wait for. A
// node that updates before its delta is there gets the whole file.

// deltaFile is where the delta to the release binary at p is kept, from the
// binary with the SHA-256 from.
func deltaFile(p, from string) string { return p + "." + from + ".delta" }

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// readDelta returns that delta, if there is one that is worth sending.
func readDelta(p, from string) ([]byte, error) {
	if !sha256RE.MatchString(from) {
		return nil, fs.ErrNotExist
	}
	b, err := os.ReadFile(deltaFile(p, from))
	if err == nil && len(b) == 0 { // the whole file is smaller (makeDelta)
		err = fs.ErrNotExist
	}
	return b, err
}

// wakeDeltas has RunReleaseDeltas look at the release on offer again.
func (c *Coordinator) wakeDeltas() {
	select {
	case c.relDeltas <- struct{}{}:
	default: // it is going to
	}
}

// RunReleaseDeltas makes the deltas to the release on offer that are
// missing, now and whenever another one is offered, until stop is closed.
func (c *Coordinator) RunReleaseDeltas(stop <-chan struct{}) {
	for {
		c.makeDeltas()
		select {
		case <-stop:
			return
		case <-c.relDeltas:
		}
	}
}

// makeDeltas makes the deltas to the release on offer that are missing.
func (c *Coordinator) makeDeltas() {
	if c.ReleaseDir == "" {
		return
	}
	_, m, err := c.CurrentRelease()
	if errors.Is(err, errNoRelease) {
		return
	}
	keys, kerr := c.releaseKeys()
	if err = errors.Join(err, kerr); err != nil {
		c.Log.Warn("no release deltas: the release on offer can't be read", "err", err)
		return
	}
	versions, _ := c.Releases()
	for _, v := range versions { // newest first: the ones most nodes have
		if release.Compare(v, m.Version) >= 0 {
			continue // no node goes back to an older release
		}
		signed, err := readSigned(filepath.Join(c.ReleaseDir, v))
		if err != nil {
			continue // removed meanwhile
		}
		old, err := release.Verify(signed, keys)
		if err != nil {
			c.Log.Warn("no deltas from a release that doesn't verify", "version", v, "err", err)
			continue
		}
		for _, f := range m.Files {
			from, ok := old.Find(releaseBinary, f.OS, f.Arch)
			if f.Name != releaseBinary || !ok || from.SHA256 == f.SHA256 {
				continue
			}
			start := time.Now()
			size, err := c.makeDelta(m, f, v, from)
			switch {
			case err != nil:
				c.Log.Warn("release delta not made", "from", v, "to", m.Version, "platform", f.OS+"-"+f.Arch, "err", err)
			case size >= 0:
				c.Log.Info("release delta made", "from", v, "to", m.Version, "platform", f.OS+"-"+f.Arch,
					"bytes", size, "took", time.Since(start).Round(time.Millisecond))
			}
		}
	}
}

// makeDelta makes the delta to f, of the release m on offer, from the same
// binary of an earlier release, and returns its size; -1 if it was there.
func (c *Coordinator) makeDelta(m *release.Manifest, f release.File, version string, from release.File) (int, error) {
	platform := f.OS + "-" + f.Arch
	p := filepath.Join(c.ReleaseDir, m.Version, platform, f.Name)
	dst := deltaFile(p, from.SHA256)
	if _, err := os.Stat(dst); err == nil {
		return -1, nil
	}
	read := func(p string, f release.File) ([]byte, error) {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		return b, f.Check(bytes.NewReader(b))
	}
	new, err := read(p, f)
	if err != nil {
		return 0, err
	}
	old, err := read(filepath.Join(c.ReleaseDir, version, platform, f.Name), from)
	if err != nil {
		return 0, err
	}
	delta := release.MakeDelta(old, new)
	// What a node would make of it.
	var made bytes.Buffer
	made.Grow(len(new))
	if err := release.ApplyDelta(&made, bytes.NewReader(old), int64(len(old)), delta, f.Size); err != nil {
		return 0, err
	}
	if err := f.Check(&made); err != nil {
		return 0, err
	}
	// Two binaries with little in common: an empty file says that this was
	// tried, and the whole file is sent.
	if gz, err := os.Stat(p + ".gz"); err == nil && int64(len(delta)) >= gz.Size() || len(delta) >= len(new) {
		delta = nil
	}

	tmp, err := os.CreateTemp(filepath.Dir(p), ".delta.tmp-")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name()) // gone if it was renamed
	_, err = tmp.Write(delta)
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	// Another release may be on offer by now, under the same version too: a
	// delta goes only next to the binary it is for.
	c.relFiles.Lock()
	defer c.relFiles.Unlock()
	if _, cur, err := c.CurrentRelease(); err != nil || cur != m {
		return 0, fmt.Errorf("the release on offer is no longer this %s", m.Version)
	}
	return len(delta), os.Rename(tmp.Name(), dst)
}
