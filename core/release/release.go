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

// ParseVersion parses vX.Y.Z.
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

// Compare returns -1, 0 or 1 comparing versions a and b. A version that
// isn't vX.Y.Z (e.g. a dev build) sorts below every release.
func Compare(a, b string) int {
	va, ea := ParseVersion(a)
	vb, eb := ParseVersion(b)
	switch {
	case ea != nil && eb != nil:
		return 0
	case ea != nil:
		return -1
	case eb != nil:
		return 1
	}
	for i := range va {
		if va[i] != vb[i] {
			if va[i] < vb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}
