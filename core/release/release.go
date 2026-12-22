// SPDX-License-Identifier: BSD-2-Clause

// Package release verifies signed client releases for `subspace update`
// (spec §8 "Signed releases and self-update"). A release is a manifest
// listing each binary's SHA-256, signed twice over its exact bytes: Ed25519
// and ML-DSA-65 (FIPS 204), both held in AWS KMS. Both signatures must
// verify (hybrid: a break of either scheme alone isn't enough). The public
// keys are compiled in; the coordinator only serves files and can't sign.
package release

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Manifest describes one release.
type Manifest struct {
	Version string    `json:"version"` // vX.Y.Z
	Created time.Time `json:"created"`
	// Expires is when this manifest stops counting as the current
	// release: past it, a node that is still offered it warns that no
	// newer signed release has been offered since (whoever serves releases
	// may be withholding them). Sequence grows with every manifest signed;
	// a node remembers the highest it was offered and refuses a lower one
	// (ErrOlder). Both are signed with the rest. Manifests made before
	// v0.5.11 have neither: they are accepted, with a warning, until
	// LegacyManifestCutoff.
	Expires  time.Time `json:"expires,omitzero"`
	Sequence uint64    `json:"sequence,omitempty"`
	// Commit is the git commit the binaries this repository builds were
	// built from, and Go the toolchain that built them (round 11): signed
	// with the rest, so that anyone can build that commit with that
	// toolchain and compare the hashes below. Manifests made before have
	// neither, and a client built elsewhere (the release tool's add) is
	// not covered by them.
	Commit string `json:"commit,omitempty"`
	Go     string `json:"go,omitempty"`
	Files  []File `json:"files"`
}

// ValidProvenance reports whether commit and goVersion are what a manifest
// may carry: a full git object name in lower-case hex (or none), and a Go
// version as the toolchain prints it (or none). They are shown to the
// user, so nothing else is taken.
func ValidProvenance(commit, goVersion string) bool {
	if commit != "" {
		if len(commit) != 40 && len(commit) != 64 {
			return false
		}
		for _, c := range commit {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	if goVersion != "" {
		if len(goVersion) > 32 || !strings.HasPrefix(goVersion, "go1.") {
			return false
		}
		for _, c := range goVersion {
			if (c < '0' || c > '9') && (c < 'a' || c > 'z') && c != '.' && c != '-' && c != '+' {
				return false
			}
		}
	}
	return true
}

// DefaultManifestLife is how long a manifest stays current (Expires -
// Created) unless the release tool is told otherwise.
const DefaultManifestLife = 180 * 24 * time.Hour

// LegacyManifestCutoff is when manifests without Expires and Sequence stop
// being accepted.
var LegacyManifestCutoff = time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)

// ErrOlder: the manifest was signed before one this node was offered
// already.
var ErrOlder = errors.New("release: an older release than this node was offered before")

// Freshness checks m's expiry at now and its sequence. warning, if not
// empty, is for the user (an old-format manifest before the cutoff, or one
// past its expiry: a node that was off for long must still be able to
// update). err refuses an old-format manifest after the cutoff, and a
// manifest with a lower sequence than lastSeq, the highest this node was
// offered before (0: none), with ErrOlder: every manifest is signed, the
// one the node saw as much as this one, so whoever offers the older one now
// is taking the node back to a release that was replaced (round 11; a
// warning until then).
func (m *Manifest) Freshness(now time.Time, lastSeq uint64) (warnings []string, err error) {
	if m.Expires.IsZero() || m.Sequence == 0 {
		// Every manifest with a sequence was signed after every one
		// without.
		if lastSeq != 0 {
			return nil, fmt.Errorf("%w: the offered %s has no sequence (signed before v0.5.11), and this node was offered sequence %d; not installing", ErrOlder, m.Version, lastSeq)
		}
		if !now.Before(LegacyManifestCutoff) {
			return nil, fmt.Errorf("release: the manifest of %s has no expiry or sequence, and such manifests are not accepted after %s", m.Version, LegacyManifestCutoff.Format(time.DateOnly))
		}
		warnings = append(warnings, fmt.Sprintf("the manifest of %s has no expiry or sequence (signed before v0.5.11); accepted until %s", m.Version, LegacyManifestCutoff.Format(time.DateOnly)))
		return warnings, nil
	}
	if !now.Before(m.Expires) {
		warnings = append(warnings, fmt.Sprintf("the offered release %s expired on %s: no newer signed release has been offered since, so updates may be withheld", m.Version, m.Expires.Format(time.DateOnly)))
	}
	if lastSeq != 0 && m.Sequence < lastSeq {
		return nil, fmt.Errorf("%w: the offered %s has sequence %d, and this node was offered sequence %d; not installing (whoever serves releases may be rolling nodes back)", ErrOlder, m.Version, m.Sequence, lastSeq)
	}
	return warnings, nil
}

// File is one binary of a release.
type File struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Name   string `json:"name"` // subspace
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Signed is a manifest as served: its exact bytes and both signatures.
type Signed struct {
	Manifest []byte `json:"manifest"`
	Ed25519  []byte `json:"sig_ed25519"`
	MLDSA    []byte `json:"sig_mldsa65"`
}

// Keys are the trusted release public keys (SubjectPublicKeyInfo DER, as
// AWS KMS GetPublicKey returns them).
type Keys struct {
	Ed25519 []byte `json:"ed25519"`
	MLDSA   []byte `json:"mldsa65"`
}

// MaxManifest is the largest manifest accepted (and what KMS signs RAW).
const MaxManifest = 4096

var (
	ErrNoKeys   = errors.New("release: no release keys compiled into this build")
	ErrBadSig   = errors.New("release: signature verification failed")
	ErrManifest = errors.New("release: malformed manifest")
)

// Trusted returns the compiled-in keys. A test build may replace them
// with -ldflags "-X github.com/team-mirae/subspace/core/release.testKeys=<base64 JSON Keys>".
func Trusted() (Keys, error) {
	if testKeys != "" {
		var k Keys
		b, err := base64.StdEncoding.DecodeString(testKeys)
		if err != nil || json.Unmarshal(b, &k) != nil {
			return Keys{}, errors.New("release: bad test keys")
		}
		return k, nil
	}
	if len(productionKeys.Ed25519) == 0 || len(productionKeys.MLDSA) == 0 {
		return Keys{}, ErrNoKeys
	}
	return productionKeys, nil
}

var testKeys string // set only by -ldflags in test builds

// Verify checks both signatures with keys and parses the manifest.
func Verify(s Signed, keys Keys) (*Manifest, error) {
	if len(s.Manifest) == 0 || len(s.Manifest) > MaxManifest {
		return nil, ErrManifest
	}
	pub, err := x509.ParsePKIXPublicKey(keys.Ed25519)
	edKey, ok := pub.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("release: bad Ed25519 release key")
	}
	pub, err = x509.ParsePKIXPublicKey(keys.MLDSA)
	mlKey, ok := pub.(*mldsa.PublicKey)
	if err != nil || !ok || mlKey.Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("release: bad ML-DSA-65 release key")
	}
	// Both, always: no short-circuit that would let one scheme suffice.
	edOK := ed25519.Verify(edKey, s.Manifest, s.Ed25519)
	mlOK := mldsa.Verify(mlKey, s.Manifest, s.MLDSA, nil) == nil
	if !edOK || !mlOK {
		return nil, ErrBadSig
	}
	var m Manifest
	if err := json.Unmarshal(s.Manifest, &m); err != nil {
		return nil, ErrManifest
	}
	if _, err := ParseVersion(m.Version); err != nil {
		return nil, err
	}
	if !m.Expires.IsZero() && !m.Expires.After(m.Created) {
		return nil, ErrManifest
	}
	// Both or neither: with one of them alone it would pass for a manifest
	// from before v0.5.11 the first time, and be refused as one the next.
	if m.Expires.IsZero() != (m.Sequence == 0) {
		return nil, ErrManifest
	}
	if !ValidProvenance(m.Commit, m.Go) {
		return nil, ErrManifest
	}
	for _, f := range m.Files {
		if f.OS == "" || f.Arch == "" || f.Name == "" || len(f.SHA256) != 64 || f.Size <= 0 || strings.ContainsAny(f.OS+f.Arch+f.Name, "/\\.") {
			return nil, ErrManifest
		}
	}
	return &m, nil
}

// Find returns the file for a platform.
func (m *Manifest) Find(name, goos, arch string) (File, bool) {
	for _, f := range m.Files {
		if f.Name == name && f.OS == goos && f.Arch == arch {
			return f, true
		}
	}
	return File{}, false
}

// Check reads r and confirms it is exactly f (size and SHA-256).
func (f File) Check(r io.Reader) error {
	_, err := io.Copy(io.Discard, f.Checked(r))
	return err
}

// Checked returns a reader of r that ends with io.EOF only if what was read
// from it is exactly f, and with Check's error if not. A copy made through
// it has been checked itself: it doesn't depend on the file it was made from
// staying as it was when somebody looked.
func (f File) Checked(r io.Reader) io.Reader {
	return &checkedReader{f: f, r: io.LimitReader(r, f.Size+1), h: sha256.New()}
}

type checkedReader struct {
	f File
	r io.Reader
	h hash.Hash
	n int64
}

func (c *checkedReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.h.Write(p[:n])
	c.n += int64(n)
	if err == io.EOF && (c.n != c.f.Size || hex.EncodeToString(c.h.Sum(nil)) != c.f.SHA256) {
		err = fmt.Errorf("release: %s/%s/%s does not match the signed manifest", c.f.OS, c.f.Arch, c.f.Name)
	}
	return n, err
}

var versionRE = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)

// ParseVersion parses a release version, vX.Y.Z, and nothing else: it is
// what a manifest may carry.
func ParseVersion(v string) ([3]int, error) {
	m := versionRE.FindStringSubmatch(v)
	if m == nil {
		return [3]int{}, fmt.Errorf("release: version %q is not vX.Y.Z", v)
	}
	var out [3]int
	for i := range out {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	return out, nil
}

// Build is the version of a build: a release, or a build made some commits
// after one, possibly from a tree with uncommitted changes. It is what
// `git describe --tags --dirty` prints, which scripts/release.sh uses when
// it is given no version: vX.Y.Z, vX.Y.Z-N-g<commit>, either with -dirty.
type Build struct {
	Release [3]int // the release it is, or was built after
	Commits int    // commits since that release
	Dirty   bool   // built from a modified tree
}

var buildRE = regexp.MustCompile(`^v(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-(\d{1,9})-g[0-9a-f]{4,40})?(-dirty)?$`)

// ErrUnordered is returned for a version that can't be placed among the
// releases: "dev", a bare commit hash, anything that isn't a Build.
var ErrUnordered = errors.New("release: version can't be ordered")

// ParseBuild parses a build version.
func ParseBuild(v string) (Build, error) {
	m := buildRE.FindStringSubmatch(v)
	if m == nil {
		return Build{}, fmt.Errorf("%w: %q is neither vX.Y.Z nor a build after one (vX.Y.Z-N-g<commit>)", ErrUnordered, v)
	}
	var b Build
	for i := range b.Release {
		b.Release[i], _ = strconv.Atoi(m[i+1])
	}
	b.Commits, _ = strconv.Atoi(m[4])
	b.Dirty = m[5] != ""
	return b, nil
}

// Order returns -1, 0 or 1 comparing build versions a and b. A build made
// after a release sorts after that release and before the next one: a node
// running v0.5.7-3-gabc1234 is newer than v0.5.7, so it is not offered
// v0.5.7 or anything older as an update. A build from a modified tree
// sorts after the same build from a clean one.
//
// If either version can't be parsed the error wraps ErrUnordered and the
// result is 0: the caller decides what an unknown version means (refuse to
// update from it, ask the operator) instead of it silently sorting below
// every release, which made such a build accept the oldest signed release
// as an upgrade (finding #71).
func Order(a, b string) (int, error) {
	va, err := ParseBuild(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseBuild(b)
	if err != nil {
		return 0, err
	}
	ka := [5]int{va.Release[0], va.Release[1], va.Release[2], va.Commits, 0}
	kb := [5]int{vb.Release[0], vb.Release[1], vb.Release[2], vb.Commits, 0}
	if va.Dirty {
		ka[4] = 1
	}
	if vb.Dirty {
		kb[4] = 1
	}
	for i := range ka {
		if ka[i] != kb[i] {
			if ka[i] < kb[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	return 0, nil
}

// Since reports whether build version v is release since or later: the
// release itself, a later one, or a build made after either (with or
// without -dirty). A build after a release has everything the release
// brought, so it gets the same wire forms; before builds counted as unknown
// and an untagged node got neither punch calls nor the v0.5.8 forms from
// its peers. Anything that isn't a Build ("dev", "", a bare hash) is not.
func Since(v, since string) bool {
	c, err := Order(v, since)
	return err == nil && c >= 0
}

// Compare is Order for callers that have no way to report an error. A
// version that can't be ordered sorts below every one that can (and equal
// to another such), as it always did here; code that decides whether to
// install something should call Order and treat ErrUnordered as its own
// case.
func Compare(a, b string) int {
	if c, err := Order(a, b); err == nil {
		return c
	}
	_, ea := ParseBuild(a)
	_, eb := ParseBuild(b)
	switch {
	case ea != nil && eb != nil:
		return 0
	case ea != nil:
		return -1
	}
	return 1
}
