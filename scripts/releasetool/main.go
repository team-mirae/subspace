// SPDX-License-Identifier: BSD-2-Clause

// releasetool builds and checks release directories for scripts/publish.sh.
//
//	releasetool add <dir> <os>-<arch>=<file>@<sha256>
//	                                        copy a client built elsewhere into <dir>, if it is the file with that hash
//	releasetool manifest <version> <dir>   write <dir>/manifest.json from <dir>/<os>-<arch>/subspace
//	releasetool show <dir>                  print what <dir>/manifest.json lists, after checking every file against it
//	releasetool verify <dir>                verify both signatures (compiled-in keys) and every hash
//
// Test only (the Docker mesh test; production keys never leave KMS):
//
//	releasetool testkeys <keyfile>          new test key pair; prints the base64 Keys for -ldflags -X .../release.testKeys
//	releasetool testsign <keyfile> <dir>    sign <dir>/manifest.json with the test keys
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/release"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "releasetool:", err)
		os.Exit(1)
	}
}

func run(a []string) error {
	switch {
	case len(a) == 3 && a[0] == "add":
		return add(a[1], a[2])
	case (len(a) == 3 || len(a) == 4) && a[0] == "manifest":
		commit := ""
		if len(a) == 4 {
			commit = a[3]
		}
		return manifest(a[1], a[2], commit)
	case len(a) == 2 && a[0] == "show":
		return show(os.Stdout, a[1])
	case len(a) == 2 && a[0] == "verify":
		return verify(a[1])
	case len(a) == 2 && a[0] == "testkeys":
		return testKeys(a[1])
	case len(a) == 3 && a[0] == "testsign":
		return testSign(a[1], a[2])
	}
	return fmt.Errorf("usage: releasetool add <dir> <os>-<arch>=<file>@<sha256> | manifest <version> <dir> [<commit>] | show <dir> | verify <dir>")
}

var platformRE = regexp.MustCompile(`^[a-z0-9]+-[a-z0-9]+$`)

// add copies a client built elsewhere (from the interface contract, in
// another repository) into the release directory as <os>-<arch>/subspace,
// the name nodes ask for. The entry names the SHA-256 the file must have:
// whoever built it says which bytes they mean, and the release role signs
// those and no others. Without it the manifest took whatever the path held
// at that moment (finding #124). A platform already in the directory, one
// this repository builds, is never replaced.
func add(dir, entry string) error {
	plat, rest, ok := strings.Cut(entry, "=")
	at := strings.LastIndex(rest, "@")
	if !ok || at < 0 || !platformRE.MatchString(plat) {
		return fmt.Errorf("entry %q is not <os>-<arch>=<file>@<sha256>", entry)
	}
	src, want := rest[:at], strings.ToLower(rest[at+1:])
	if b, err := hex.DecodeString(want); err != nil || len(b) != sha256.Size {
		return fmt.Errorf("entry %q: what follows @ is not a SHA-256 (64 hex characters)", entry)
	}
	if _, err := os.Lstat(filepath.Join(dir, plat)); err == nil {
		return fmt.Errorf("%s is built from this repository; not replacing it with %s", plat, src)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Join(dir, plat), 0o755); err != nil {
		return err
	}
	dst := filepath.Join(dir, plat, "subspace")
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	// Hashed while it is copied: what is checked is what ends up in the
	// release, not what the path held a moment earlier.
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if got := hex.EncodeToString(h.Sum(nil)); err == nil && got != want {
		err = fmt.Errorf("%s has SHA-256 %s, not the %s given for %s: not added", src, got, want, plat)
	}
	if err != nil {
		os.RemoveAll(filepath.Join(dir, plat))
		return err
	}
	fmt.Printf("added %s from %s (SHA-256 as given)\n", plat, src)
	return nil
}

// show prints what the manifest in dir lists, which is what the release
// keys are about to sign: the version and every platform's SHA-256 and
// size. It checks each file in dir against its entry first, so the hashes
// shown are those of the files that would be uploaded.
func show(w io.Writer, dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	var m release.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("manifest.json: %w", err)
	}
	if _, err := release.ParseVersion(m.Version); err != nil {
		return err
	}
	if len(m.Files) == 0 {
		return errors.New("the manifest lists no files")
	}
	for _, f := range m.Files {
		if !platformRE.MatchString(f.OS+"-"+f.Arch) || f.Name != "subspace" {
			return fmt.Errorf("the manifest lists %q/%q/%q, which is not a client binary", f.OS, f.Arch, f.Name)
		}
		fh, err := os.Open(filepath.Join(dir, f.OS+"-"+f.Arch, f.Name))
		if err != nil {
			return err
		}
		err = f.Check(fh)
		fh.Close()
		if err != nil {
			return err
		}
	}
	fmt.Fprintf(w, "release %s (manifest of %s, sequence %d, current until %s, %d bytes), SHA-256 of each client:\n", m.Version, m.Created.Format(time.RFC3339), m.Sequence, m.Expires.Format(time.DateOnly), len(b))
	for _, f := range m.Files {
		fmt.Fprintf(w, "  %-16s %s  %9d bytes\n", f.OS+"-"+f.Arch, f.SHA256, f.Size)
	}
	switch {
	case !release.ValidProvenance(m.Commit, m.Go):
		return errors.New("the manifest's commit or Go version is not one")
	case m.Commit != "":
		fmt.Fprintf(w, "built from commit %s with %s (clients added from other builds are not)\n", m.Commit, m.Go)
	default:
		fmt.Fprintln(w, "the manifest names no commit")
	}
	return nil
}

func manifest(version, dir, commit string) error {
	if _, err := release.ParseVersion(version); err != nil {
		return err
	}
	// What the binaries were built from, and with: this tool runs under
	// the toolchain that built them (scripts/release.sh --releasetool).
	goVersion := ""
	if commit != "" {
		if !release.ValidProvenance(commit, "") {
			return fmt.Errorf("%q is not a full commit id (git rev-parse HEAD)", commit)
		}
		if goVersion = runtime.Version(); !release.ValidProvenance("", goVersion) {
			return fmt.Errorf("this toolchain calls itself %q, which is no Go release: a release is built with one", goVersion)
		}
	}
	// Sequence: the signing time, which grows with every manifest; Expires:
	// when nodes start warning that nothing newer has been offered.
	now := time.Now().UTC().Truncate(time.Second)
	m := release.Manifest{Version: version, Created: now, Expires: now.Add(release.DefaultManifestLife), Sequence: uint64(now.Unix()), Commit: commit, Go: goVersion}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		goos, arch, ok := strings.Cut(e.Name(), "-")
		if !e.IsDir() || !ok {
			continue
		}
		p := filepath.Join(dir, e.Name(), "subspace")
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		m.Files = append(m.Files, release.File{OS: goos, Arch: arch, Name: "subspace", SHA256: hex.EncodeToString(h.Sum(nil)), Size: n})
	}
	if len(m.Files) == 0 {
		return fmt.Errorf("no <os>-<arch>/subspace binaries in %s", dir)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > release.MaxManifest {
		return fmt.Errorf("manifest is %d bytes; KMS RAW signing allows %d", len(b), release.MaxManifest)
	}
	return os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0o644)
}

func verify(dir string) error {
	keys, err := release.Trusted()
	if err != nil {
		return err
	}
	var s release.Signed
	if s.Manifest, err = os.ReadFile(filepath.Join(dir, "manifest.json")); err != nil {
		return err
	}
	if s.Ed25519, err = os.ReadFile(filepath.Join(dir, "manifest.sig.ed25519")); err != nil {
		return err
	}
	if s.MLDSA, err = os.ReadFile(filepath.Join(dir, "manifest.sig.mldsa65")); err != nil {
		return err
	}
	m, err := release.Verify(s, keys)
	if err != nil {
		return err
	}
	for _, f := range m.Files {
		fh, err := os.Open(filepath.Join(dir, f.OS+"-"+f.Arch, f.Name))
		if err != nil {
			return err
		}
		err = f.Check(fh)
		fh.Close()
		if err != nil {
			return err
		}
		fmt.Printf("ok  %s %s/%s %s\n", m.Version, f.OS, f.Arch, f.SHA256[:16])
	}
	fmt.Printf("ok  %s: Ed25519 and ML-DSA-65 signatures verify\n", m.Version)
	return nil
}

type testKeyFile struct {
	Ed25519Seed []byte `json:"ed25519_seed"`
	MLDSASeed   []byte `json:"mldsa65_seed"`
}

func loadTestKeys(p string) (ed25519.PrivateKey, *mldsa.PrivateKey, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, nil, err
	}
	var k testKeyFile
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, nil, err
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), k.MLDSASeed)
	return ed25519.NewKeyFromSeed(k.Ed25519Seed), ml, err
}

func testKeys(p string) error {
	var k testKeyFile
	k.Ed25519Seed, k.MLDSASeed = make([]byte, ed25519.SeedSize), make([]byte, mldsa.PrivateKeySize)
	rand.Read(k.Ed25519Seed)
	rand.Read(k.MLDSASeed)
	b, _ := json.Marshal(k)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return err
	}
	ed, ml, err := loadTestKeys(p)
	if err != nil {
		return err
	}
	e, _ := x509.MarshalPKIXPublicKey(ed.Public())
	m, err := x509.MarshalPKIXPublicKey(ml.PublicKey())
	if err != nil {
		return err
	}
	pub, _ := json.Marshal(release.Keys{Ed25519: e, MLDSA: m})
	fmt.Println(base64.StdEncoding.EncodeToString(pub))
	return nil
}

func testSign(keyfile, dir string) error {
	ed, ml, err := loadTestKeys(keyfile)
	if err != nil {
		return err
	}
	m, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	ms, err := ml.Sign(rand.Reader, m, &mldsa.Options{})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.sig.ed25519"), ed25519.Sign(ed, m), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "manifest.sig.mldsa65"), ms, 0o644)
}
