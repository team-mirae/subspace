// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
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
// signatures and <os>-<arch>/<name> binaries, each with a gzip copy and the
// deltas to it (releasedelta.go); <ReleaseDir>/current names the version
// nodes are offered. The coordinator only stores and serves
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
	r, err := os.OpenRoot(dir)
	if err != nil {
		return release.Signed{}, err
	}
	defer r.Close()
	return readSignedIn(r)
}

// readSignedIn reads a release's manifest and signatures from r, which
// nothing they link to outside of r is read through.
func readSignedIn(r *os.Root) (release.Signed, error) {
	var s release.Signed
	var err error
	if s.Manifest, err = r.ReadFile(manifestFile); err != nil {
		return s, err
	}
	if s.Ed25519, err = r.ReadFile(sigEdFile); err != nil {
		return s, err
	}
	s.MLDSA, err = r.ReadFile(sigMLFile)
	return s, err
}

// testHookPublishVerified, if set, runs in PublishRelease once the source
// has been verified, before anything is copied.
var testHookPublishVerified func()

// PublishRelease verifies a release directory (manifest, both signatures,
// every binary's size and hash) and, only if all of it checks out, copies
// it into ReleaseDir and makes it current.
//
// What is published is what was verified: the manifest and signatures are
// written from the bytes that were checked, never read from src again, and
// each binary is checked again in the copy. Nothing is read through a link
// out of src, and the copy is built in a new directory that only this
// process created.
func (c *Coordinator) PublishRelease(src string) (*release.Manifest, error) {
	if c.ReleaseDir == "" {
		return nil, errors.New("no release directory configured")
	}
	keys, err := c.releaseKeys()
	if err != nil {
		return nil, err
	}
	in, err := os.OpenRoot(src)
	if err != nil {
		return nil, fmt.Errorf("read release: %w", err)
	}
	defer in.Close()
	signed, err := readSignedIn(in)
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
	if _, err := release.ParseVersion(m.Version); err != nil {
		return nil, err
	}
	for _, f := range m.Files {
		fh, err := in.Open(filepath.Join(f.OS+"-"+f.Arch, f.Name))
		if err != nil {
			return nil, err
		}
		err = f.Check(fh)
		fh.Close()
		if err != nil {
			return nil, err
		}
	}
	if testHookPublishVerified != nil {
		testHookPublishVerified()
	}
	dst := filepath.Join(c.ReleaseDir, m.Version)
	if err := os.MkdirAll(c.ReleaseDir, 0o755); err != nil { // the first release creates it
		return nil, err
	}
	tmp, err := os.MkdirTemp(c.ReleaseDir, "."+m.Version+".tmp-")
	if err != nil {
		return nil, err
	}
	err = c.fillRelease(tmp, in, signed, m)
	if err != nil {
		os.RemoveAll(tmp)
		return nil, err
	}
	if err := c.installRelease(tmp, dst, m.Version); err != nil {
		return nil, err
	}
	c.wakeDeltas()
	return m, nil
}

// installRelease puts the release built in tmp in its place and offers it.
func (c *Coordinator) installRelease(tmp, dst, version string) error {
	c.relFiles.Lock()
	defer c.relFiles.Unlock()
	os.RemoveAll(dst)
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	if err := c.setCurrentRelease(version); err != nil {
		return err
	}
	c.pruneReleases()
	return nil
}

// fillRelease writes a verified release into the new directory tmp: the
// manifest and signatures from signed, each binary copied from in and
// checked again, and a gzip copy of the one nodes download.
func (c *Coordinator) fillRelease(tmp string, in *os.Root, signed release.Signed, m *release.Manifest) error {
	if err := os.Chmod(tmp, 0o755); err != nil { // MkdirTemp makes it 0700
		return err
	}
	out, err := os.OpenRoot(tmp)
	if err != nil {
		return err
	}
	defer out.Close()
	create := func(rel string, src io.Reader) error {
		if err := out.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
			return err
		}
		f, err := out.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, src); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	for rel, b := range map[string][]byte{manifestFile: signed.Manifest, sigEdFile: signed.Ed25519, sigMLFile: signed.MLDSA} {
		if err := create(rel, bytes.NewReader(b)); err != nil {
			return err
		}
	}
	for _, f := range m.Files {
		rel := filepath.Join(f.OS+"-"+f.Arch, f.Name)
		src, err := in.Open(rel)
		if err != nil {
			return err
		}
		err = create(rel, src)
		src.Close()
		if err != nil {
			return err
		}
		// Re-verify the copy (what nodes will actually be served).
		fh, err := out.Open(rel)
		if err != nil {
			return err
		}
		err = f.Check(fh)
		fh.Close()
		// And keep a gzip copy of what nodes download, served to clients
		// that take it: a release binary is about 60% smaller that way
		// (finding G3). The node checks what it has decoded against the
		// signed manifest either way.
		if err == nil && f.Name == releaseBinary {
			err = gzipCopy(out, rel, f)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// releasesKept is how many published versions stay on disk: the newest
// ones, for rolling the offer back and for the deltas from the ones before
// the current one, which is always kept (releasedelta.go). Each is every
// platform's binary twice (plain and gzip), about 50 MB; kept forever they
// fill the volume the store commits to (finding #123).
const releasesKept = 4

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

// gzipCopy writes rel+".gz" in r and checks that it decodes to the file
// the manifest signs.
func gzipCopy(r *os.Root, rel string, f release.File) error {
	in, err := r.Open(rel)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := r.OpenFile(rel+".gz", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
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
	gz, err := r.Open(rel + ".gz")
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

// AcceptsGzip reports whether a request's Accept-Encoding takes gzip.
func AcceptsGzip(r *http.Request) bool {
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
	tmp, err := os.CreateTemp(c.ReleaseDir, "."+currentFile+".tmp-")
	if err != nil {
		return err
	}
	_, err = tmp.WriteString(v + "\n")
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(c.ReleaseDir, currentFile))
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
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
	if err := c.setCurrentRelease(v); err != nil {
		return err
	}
	c.wakeDeltas()
	return nil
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
	w.Header().Add("Vary", "Accept-Encoding, "+api.HeaderDeltaFrom)
	// A delta from the binary the node has, if there is one: from the
	// release before, about a sixth of the gzip copy or less.
	if from := r.Header.Get(api.HeaderDeltaFrom); from != "" && r.Header.Get("Range") == "" {
		if delta, err := readDelta(p, from); err == nil {
			w.Header().Set(api.HeaderDeltaFrom, from)
			w.Header().Set("Content-Length", strconv.Itoa(len(delta)))
			w.Write(delta)
			return
		}
	}
	if !c.allow(w, limitReleaseFileOwner, callerNode(r).id.OwnerID) {
		return
	}
	// The gzip copy made at publish, for a client that takes it and wants
	// the whole file (a range is of the file itself). Releases published
	// before there was one are served as they are.
	if AcceptsGzip(r) && r.Header.Get("Range") == "" {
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
