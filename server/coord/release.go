// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/release"
)

// Release files: <ReleaseDir>/<version>/ holds manifest.json, its two
// signatures and <os>-<arch>/<name> binaries; <ReleaseDir>/current names
// the version nodes are offered. The coordinator only stores and serves
// them: it can't sign, and nodes verify everything themselves (spec §8).
const (
	manifestFile = "manifest.json"
	sigEdFile    = "manifest.sig.ed25519"
	sigMLFile    = "manifest.sig.mldsa65"
	currentFile  = "current"
)

var platformRE = regexp.MustCompile(`^[a-z0-9]+-[a-z0-9]+$`)

// releaseKeys returns the keys releases are checked against (tests may
// override them).
func (c *Coordinator) releaseKeys() (release.Keys, error) {
	if c.ReleaseKeys != nil {
		return *c.ReleaseKeys, nil
	}
	return release.Trusted()
}

func readSigned(dir string) (release.Signed, error) {
	var s release.Signed
	var err error
	if s.Manifest, err = os.ReadFile(filepath.Join(dir, manifestFile)); err != nil {
		return s, err
	}
	if s.Ed25519, err = os.ReadFile(filepath.Join(dir, sigEdFile)); err != nil {
		return s, err
	}
	s.MLDSA, err = os.ReadFile(filepath.Join(dir, sigMLFile))
	return s, err
}

// PublishRelease verifies a release directory (manifest, both signatures,
// every binary's size and hash) and, only if all of it checks out, copies
// it into ReleaseDir and makes it current.
func (c *Coordinator) PublishRelease(src string) (*release.Manifest, error) {
	if c.ReleaseDir == "" {
		return nil, errors.New("no release directory configured")
	}
	keys, err := c.releaseKeys()
	if err != nil {
		return nil, err
	}
	signed, err := readSigned(src)
	if err != nil {
		return nil, fmt.Errorf("read release: %w", err)
	}
	m, err := release.Verify(signed, keys)
	if err != nil {
		return nil, err
	}
	if len(m.Files) == 0 {
		return nil, errors.New("release lists no files")
	}
	for _, f := range m.Files {
		fh, err := os.Open(filepath.Join(src, f.OS+"-"+f.Arch, f.Name))
		if err != nil {
			return nil, err
		}
		err = f.Check(fh)
		fh.Close()
		if err != nil {
			return nil, err
		}
	}
	dst := filepath.Join(c.ReleaseDir, m.Version)
	tmp := dst + ".tmp"
	os.RemoveAll(tmp)
	copyFile := func(rel string) error {
		in, err := os.Open(filepath.Join(src, rel))
		if err != nil {
			return err
		}
		defer in.Close()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(tmp, rel)), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(filepath.Join(tmp, rel), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	}
	rels := []string{manifestFile, sigEdFile, sigMLFile}
	for _, f := range m.Files {
		rels = append(rels, filepath.Join(f.OS+"-"+f.Arch, f.Name))
	}
	for _, rel := range rels {
		if err := copyFile(rel); err != nil {
			os.RemoveAll(tmp)
			return nil, err
		}
	}
	// Re-verify the copy (what nodes will actually be served).
	for _, f := range m.Files {
		fh, err := os.Open(filepath.Join(tmp, f.OS+"-"+f.Arch, f.Name))
		if err == nil {
			err = f.Check(fh)
			fh.Close()
		}
		// And keep a gzip copy of what nodes download, served to clients
		// that take it: a release binary is about 60% smaller that way
		// (finding G3). The node checks what it has decoded against the
		// signed manifest either way.
		if err == nil && f.Name == releaseBinary {
			err = gzipCopy(filepath.Join(tmp, f.OS+"-"+f.Arch, f.Name), f)
		}
		if err != nil {
			os.RemoveAll(tmp)
			return nil, err
		}
	}
	os.RemoveAll(dst)
	if err := os.Rename(tmp, dst); err != nil {
		return nil, err
	}
	if err := c.setCurrentRelease(m.Version); err != nil {
		return nil, err
	}
	c.pruneReleases()
	return m, nil
}

// releasesKept is how many published versions stay on disk: the newest
// ones, for rolling the offer back, and always the current one. Each is
// every platform's binary twice (plain and gzip); kept forever they fill
// the volume the store commits to (finding #123).
const releasesKept = 3

// pruneReleases removes published versions beyond the newest releasesKept,
// never the one nodes are offered.
func (c *Coordinator) pruneReleases() {
	versions, current := c.Releases()
	kept := 0
	for _, v := range versions { // newest first
		if v == current || kept < releasesKept {
			kept++
			continue
		}
		if err := os.RemoveAll(filepath.Join(c.ReleaseDir, v)); err != nil {
			c.Log.Warn("removing an old release", "version", v, "err", err)
		} else {
			c.Log.Info("removed an old release", "version", v, "kept", releasesKept)
		}
	}
}

// releaseBinary is the one file name nodes download.
const releaseBinary = "subspace"

// gzipCopy writes path+".gz" and checks that it decodes to the file the
// manifest signs.
func gzipCopy(path string, f release.File) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(path+".gz", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	zw, _ := gzip.NewWriterLevel(out, gzip.BestCompression)
	if _, err = io.Copy(zw, in); err == nil {
		err = zw.Close()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	gz, err := os.Open(path + ".gz")
	if err != nil {
		return err
	}
	defer gz.Close()
	zr, err := gzip.NewReader(gz)
	if err != nil {
		return err
	}
	return f.Check(zr)
}

// acceptsGzip reports whether a request's Accept-Encoding takes gzip.
func acceptsGzip(r *http.Request) bool {
	for _, v := range r.Header.Values("Accept-Encoding") {
		for _, e := range strings.Split(v, ",") {
			name, params, _ := strings.Cut(strings.TrimSpace(e), ";")
			if strings.EqualFold(strings.TrimSpace(name), "gzip") {
				q := strings.TrimPrefix(strings.ReplaceAll(params, " ", ""), "q=")
				return q != "0" && q != "0.0" && q != "0.00" && q != "0.000"
			}
		}
	}
	return false
}

func (c *Coordinator) setCurrentRelease(v string) error {
	if _, err := release.ParseVersion(v); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(c.ReleaseDir, v, manifestFile)); err != nil {
		return fmt.Errorf("no published release %s", v)
	}
	tmp := filepath.Join(c.ReleaseDir, currentFile+".tmp")
	if err := os.WriteFile(tmp, []byte(v+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(c.ReleaseDir, currentFile))
}

// CurrentRelease returns the release nodes are offered.
func (c *Coordinator) CurrentRelease() (release.Signed, *release.Manifest, error) {
	b, err := os.ReadFile(filepath.Join(c.ReleaseDir, currentFile))
	if err != nil {
		return release.Signed{}, nil, errNoRelease
	}
	v := strings.TrimSpace(string(b))
	if _, err := release.ParseVersion(v); err != nil {
		return release.Signed{}, nil, err
	}
	// Verified once per published manifest, not per call (#27): the cache
	// is keyed by the version and the manifest file's size and time.
	st, err := os.Stat(filepath.Join(c.ReleaseDir, v, manifestFile))
	if err != nil {
		return release.Signed{}, nil, err
	}
	c.relMu.Lock()
	defer c.relMu.Unlock()
	if rc := c.relCache; rc != nil && rc.version == v && rc.size == st.Size() && rc.mod.Equal(st.ModTime()) {
		return rc.signed, rc.manifest, nil
	}
	signed, err := readSigned(filepath.Join(c.ReleaseDir, v))
	if err != nil {
		return signed, nil, err
	}
	keys, err := c.releaseKeys()
	if err != nil {
		return signed, nil, err
	}
	m, err := release.Verify(signed, keys)
	if err == nil {
		c.relCache = &releaseCache{version: v, size: st.Size(), mod: st.ModTime(), signed: signed, manifest: m}
	}
	return signed, m, err
}

// releaseCache is the last release CurrentRelease verified.
type releaseCache struct {
	version  string
	size     int64
	mod      time.Time
	signed   release.Signed
	manifest *release.Manifest
}

// Releases lists published versions, newest first, and the current one.
func (c *Coordinator) Releases() (versions []string, current string) {
	ents, _ := os.ReadDir(c.ReleaseDir)
	for _, e := range ents {
		if _, err := release.ParseVersion(e.Name()); e.IsDir() && err == nil {
			versions = append(versions, e.Name())
		}
	}
	sort.Slice(versions, func(i, j int) bool { return release.Compare(versions[i], versions[j]) > 0 })
	if b, err := os.ReadFile(filepath.Join(c.ReleaseDir, currentFile)); err == nil {
		current = strings.TrimSpace(string(b))
	}
	return versions, current
}

// SetCurrentRelease points nodes at an already published version (e.g. to
// roll the offer back; nodes still never install a lower version).
func (c *Coordinator) SetCurrentRelease(v string) error {
	signed, err := readSigned(filepath.Join(c.ReleaseDir, v))
	if err != nil {
		return fmt.Errorf("no published release %s", v)
	}
	keys, err := c.releaseKeys()
	if err != nil {
		return err
	}
	if _, err := release.Verify(signed, keys); err != nil {
		return err
	}
	return c.setCurrentRelease(v)
}

var errNoRelease = errors.New("no release published")

// handleRelease returns the current signed release manifest.
func (c *Coordinator) handleRelease(w http.ResponseWriter, r *http.Request) {
	signed, _, err := c.CurrentRelease()
	if errors.Is(err, errNoRelease) {
		apiErr(w, http.StatusNotFound, err)
		return
	}
	if err != nil {
		c.Log.Error("current release", "err", err)
		apiErr(w, http.StatusInternalServerError, errors.New("the published release doesn't verify"))
		return
	}
	writeJSON(w, http.StatusOK, api.ReleaseResponse{Signed: signed})
}

// handleReleaseFile serves one binary of a published release.
func (c *Coordinator) handleReleaseFile(w http.ResponseWriter, r *http.Request) {
	v, platform, name := r.PathValue("version"), r.PathValue("platform"), r.PathValue("name")
	if _, err := release.ParseVersion(v); err != nil || !platformRE.MatchString(platform) || name != releaseBinary {
		apiErr(w, http.StatusNotFound, errors.New("no such release file"))
		return
	}
	p := filepath.Join(c.ReleaseDir, v, platform, name)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Add("Vary", "Accept-Encoding")
	// The gzip copy made at publish, for a client that takes it and wants
	// the whole file (a range is of the file itself). Releases published
	// before there was one are served as they are.
	if acceptsGzip(r) && r.Header.Get("Range") == "" {
		if gz, err := os.Open(p + ".gz"); err == nil {
			defer gz.Close()
			if st, err := gz.Stat(); err == nil && st.Mode().IsRegular() {
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
				io.Copy(w, gz)
				return
			}
		}
	}
	f, err := os.Open(p)
	if err != nil {
		apiErr(w, http.StatusNotFound, errors.New("no such release file"))
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		apiErr(w, http.StatusNotFound, errors.New("no such release file"))
		return
	}
	http.ServeContent(w, r, name, st.ModTime(), f)
}
