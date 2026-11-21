// SPDX-License-Identifier: BSD-2-Clause

// releasetool builds and checks release directories for scripts/publish.sh.
//
//	releasetool manifest <version> <dir>   write <dir>/manifest.json from <dir>/<os>-<arch>/subspace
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
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	case len(a) == 3 && a[0] == "manifest":
		return manifest(a[1], a[2])
	case len(a) == 2 && a[0] == "verify":
		return verify(a[1])
	case len(a) == 2 && a[0] == "testkeys":
		return testKeys(a[1])
	case len(a) == 3 && a[0] == "testsign":
		return testSign(a[1], a[2])
	}
	return fmt.Errorf("usage: releasetool manifest <version> <dir> | verify <dir>")
}

func manifest(version, dir string) error {
	if _, err := release.ParseVersion(version); err != nil {
		return err
	}
	m := release.Manifest{Version: version, Created: time.Now().UTC().Truncate(time.Second)}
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
