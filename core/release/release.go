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
	Files   []File    `json:"files"`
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
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, f.Size+1))
	if err != nil {
		return err
	}
	if n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return fmt.Errorf("release: %s/%s/%s does not match the signed manifest", f.OS, f.Arch, f.Name)
	}
	return nil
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
