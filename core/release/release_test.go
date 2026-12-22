// SPDX-License-Identifier: BSD-2-Clause

package release

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type signer struct {
	ed   ed25519.PrivateKey
	ml   *mldsa.PrivateKey
	keys Keys
}

func newSigner(t *testing.T) *signer {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	edDER, _ := x509.MarshalPKIXPublicKey(ed.Public())
	mlDER, err := x509.MarshalPKIXPublicKey(ml.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return &signer{ed: ed, ml: ml, keys: Keys{Ed25519: edDER, MLDSA: mlDER}}
}

func (s *signer) sign(t *testing.T, m []byte) Signed {
	ms, err := s.ml.Sign(rand.Reader, m, &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return Signed{Manifest: m, Ed25519: ed25519.Sign(s.ed, m), MLDSA: ms}
}

func manifest(t *testing.T, version string, bin []byte) []byte {
	sum := sha256.Sum256(bin)
	b, _ := json.Marshal(Manifest{Version: version, Created: time.Now().UTC(),
		Files: []File{{OS: "linux", Arch: "arm64", Name: "subspace", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(bin))}}})
	return b
}

func TestVerify(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	bin := []byte("pretend binary")
	m := manifest(t, "v0.1.5", bin)
	good := s.sign(t, m)

	got, err := Verify(good, s.keys)
	if err != nil || got.Version != "v0.1.5" {
		t.Fatalf("good release: %v %v", got, err)
	}
	f, ok := got.Find("subspace", "linux", "arm64")
	if !ok || f.Check(bytes.NewReader(bin)) != nil {
		t.Fatal("binary doesn't match its manifest entry")
	}
	if f.Check(bytes.NewReader([]byte("pretend binarY"))) == nil || f.Check(bytes.NewReader(append(bin, 'x'))) == nil {
		t.Fatal("tampered binary accepted")
	}
	if _, ok := got.Find("subspace", "darwin", "arm64"); ok {
		t.Fatal("found a file for another platform")
	}

	osig := other.sign(t, m)
	for name, sg := range map[string]Signed{
		"wrong Ed25519 key": {Manifest: m, Ed25519: osig.Ed25519, MLDSA: good.MLDSA},
		"wrong ML-DSA key":  {Manifest: m, Ed25519: good.Ed25519, MLDSA: osig.MLDSA},
		"no ML-DSA":         {Manifest: m, Ed25519: good.Ed25519},
		"no Ed25519":        {Manifest: m, MLDSA: good.MLDSA},
		"tampered manifest": {Manifest: bytes.Replace(m, []byte("v0.1.5"), []byte("v9.9.9"), 1), Ed25519: good.Ed25519, MLDSA: good.MLDSA},
	} {
		if _, err := Verify(sg, s.keys); !errors.Is(err, ErrBadSig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Verify(good, Keys{Ed25519: s.keys.MLDSA, MLDSA: s.keys.Ed25519}); err == nil {
		t.Error("swapped keys accepted")
	}
	if _, err := Verify(s.sign(t, []byte(`{"version":"dev"}`)), s.keys); err == nil {
		t.Error("non-release version accepted")
	}
	if _, err := Verify(s.sign(t, []byte(`{"version":"v1.0.0","files":[{"os":"../x","arch":"a","name":"n","sha256":"`+hex.EncodeToString(make([]byte, 32))+`","size":1}]}`)), s.keys); err == nil {
		t.Error("path-like platform accepted")
	}
	// The commit and the toolchain a manifest names (round 11) are shown
	// to the user: a full commit id and a Go version, or the manifest is
	// not one. A manifest without them is one from before.
	commit := strings.Repeat("0123456789abcdef", 3)[:40]
	for prov, want := range map[string]bool{
		`"commit":"` + commit + `","go":"go1.27.5"`:                            true,
		`"commit":"` + commit + commit[:24] + `","go":"go1.28rc1"`:             true,
		`"commit":"` + commit + `"`:                                            true,
		`"commit":"abc1234","go":"go1.27.5"`:                                   false,
		`"commit":"` + strings.ToUpper(commit) + `","go":"go1.27.5"`:           false,
		`"commit":"` + commit + `","go":"devel +abc (not a release)"`:          false,
		`"commit":"` + commit + `","go":"go1.` + strings.Repeat("9", 40) + `"`: false,
	} {
		got, err := Verify(s.sign(t, []byte(`{"version":"v1.0.0",`+prov+`,"files":[]}`)), s.keys)
		if (err == nil) != want {
			t.Errorf("manifest with %s: %v, want accepted %v", prov, err, want)
		}
		if want && err == nil && got.Commit == "" {
			t.Errorf("manifest with %s: the commit is not read", prov)
		}
	}
}

// Two signatures over the manifest's exact bytes, one per scheme, and of
// exactly these two schemes: Ed25519 as KMS makes it (pure, not prehashed and
// without a context) and ML-DSA-65 with an empty context. Signatures the same
// keys made for something else are none, and neither is a manifest that is a
// signed one with something added.
func TestVerifyTakesOneFormOfSignature(t *testing.T) {
	s := newSigner(t)
	m := manifest(t, "v0.1.5", []byte("pretend binary"))
	good := s.sign(t, m)
	ed := func(msg []byte, o *ed25519.Options) []byte {
		sig, err := s.ed.Sign(nil, msg, o)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	ml := func(context string) []byte {
		sig, err := s.ml.Sign(rand.Reader, m, &mldsa.Options{Context: context})
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	digest := sha512.Sum512(m)
	for name, sg := range map[string]Signed{
		"Ed25519ph":                     {Manifest: m, Ed25519: ed(digest[:], &ed25519.Options{Hash: crypto.SHA512}), MLDSA: good.MLDSA},
		"Ed25519ctx":                    {Manifest: m, Ed25519: ed(m, &ed25519.Options{Context: "release"}), MLDSA: good.MLDSA},
		"Ed25519 over the hash":         {Manifest: m, Ed25519: ed(digest[:], &ed25519.Options{}), MLDSA: good.MLDSA},
		"ML-DSA with a context":         {Manifest: m, Ed25519: good.Ed25519, MLDSA: ml("release")},
		"each in the other's place":     {Manifest: m, Ed25519: good.MLDSA, MLDSA: good.Ed25519},
		"the same signature twice":      {Manifest: m, Ed25519: good.Ed25519, MLDSA: good.Ed25519},
		"a byte after the Ed25519 one":  {Manifest: m, Ed25519: append(bytes.Clone(good.Ed25519), 0), MLDSA: good.MLDSA},
		"a byte after the ML-DSA one":   {Manifest: m, Ed25519: good.Ed25519, MLDSA: append(bytes.Clone(good.MLDSA), 0)},
		"a space after the manifest":    {Manifest: append(bytes.Clone(m), ' '), Ed25519: good.Ed25519, MLDSA: good.MLDSA},
		"a manifest after the manifest": {Manifest: append(bytes.Clone(m), m...), Ed25519: good.Ed25519, MLDSA: good.MLDSA},
	} {
		if got, err := Verify(sg, s.keys); !errors.Is(err, ErrBadSig) || got != nil {
			t.Errorf("%s: %v, want ErrBadSig", name, err)
		}
	}
	// Signed as a whole, two manifests are still not one.
	if _, err := Verify(s.sign(t, append(bytes.Clone(m), m...)), s.keys); !errors.Is(err, ErrManifest) {
		t.Errorf("two manifests signed as one: %v, want ErrManifest", err)
	}
	// A key of another ML-DSA parameter set is no release key.
	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA87()} {
		other, err := mldsa.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(other.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		sig, err := other.Sign(rand.Reader, m, &mldsa.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(Signed{Manifest: m, Ed25519: good.Ed25519, MLDSA: sig}, Keys{Ed25519: s.keys.Ed25519, MLDSA: der}); err == nil {
			t.Errorf("a release signed with %v was taken", p)
		}
	}
}

// A manifest's expiry and sequence are signed with it and checked: an
// expired one, or one older than a node was offered before, is warned
// about; an old-format one is accepted with a warning until the cutoff and
// refused after.
func TestManifestFreshness(t *testing.T) {
	s := newSigner(t)
	created := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	mk := func(expires time.Time, seq uint64) *Manifest {
		t.Helper()
		b, _ := json.Marshal(Manifest{Version: "v0.5.11", Created: created, Expires: expires, Sequence: seq,
			Files: []File{{OS: "linux", Arch: "arm64", Name: "subspace", SHA256: hex.EncodeToString(make([]byte, 32)), Size: 1}}})
		m, err := Verify(s.sign(t, b), s.keys)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := mk(created.Add(DefaultManifestLife), 100)
	if m.Sequence != 100 || !m.Expires.Equal(created.Add(DefaultManifestLife)) {
		t.Fatalf("fields not read: %+v", m)
	}
	if w, err := m.Freshness(created.Add(time.Hour), 0); err != nil || len(w) != 0 {
		t.Fatalf("current manifest: %q %v", w, err)
	}
	if w, err := m.Freshness(created.Add(DefaultManifestLife), 0); err != nil || len(w) != 1 || !strings.Contains(w[0], "expired") {
		t.Fatalf("expired manifest: %q %v", w, err)
	}
	// A lower sequence than the node was offered before is refused (round
	// 11; it used to be a warning): the same one again is not.
	if _, err := m.Freshness(created.Add(time.Hour), 101); !errors.Is(err, ErrOlder) {
		t.Fatalf("lower sequence: %v", err)
	}
	if w, err := m.Freshness(created.Add(time.Hour), 100); err != nil || len(w) != 0 {
		t.Fatalf("same sequence: %q %v", w, err)
	}
	// Expired and older: refused for being older.
	if _, err := m.Freshness(created.Add(DefaultManifestLife), 101); !errors.Is(err, ErrOlder) {
		t.Fatalf("expired manifest with a lower sequence: %v", err)
	}

	legacy := mk(time.Time{}, 0)
	if w, err := legacy.Freshness(LegacyManifestCutoff.Add(-time.Hour), 0); err != nil || len(w) != 1 {
		t.Fatalf("old format before the cutoff: %q %v", w, err)
	}
	if _, err := legacy.Freshness(LegacyManifestCutoff, 0); err == nil {
		t.Fatal("old format accepted after the cutoff")
	}
	// A manifest without a sequence is older than any with one.
	if _, err := legacy.Freshness(LegacyManifestCutoff.Add(-time.Hour), 100); !errors.Is(err, ErrOlder) {
		t.Fatalf("old format offered to a node that saw a sequence: %v", err)
	}

	// An expiry before creation is malformed, and so is an expiry without a
	// sequence or a sequence without an expiry.
	for name, m := range map[string]Manifest{
		"expiry before creation": {Expires: created.Add(-time.Hour), Sequence: 1},
		"no sequence":            {Expires: created.Add(time.Hour)},
		"no expiry":              {Sequence: 1},
	} {
		m.Version, m.Created = "v0.5.11", created
		m.Files = []File{{OS: "linux", Arch: "arm64", Name: "subspace", SHA256: hex.EncodeToString(make([]byte, 32)), Size: 1}}
		b, _ := json.Marshal(m)
		if _, err := Verify(s.sign(t, b), s.keys); !errors.Is(err, ErrManifest) {
			t.Errorf("%s: %v, want ErrManifest", name, err)
		}
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"v0.1.4", "v0.1.5", -1}, {"v0.1.10", "v0.1.9", 1}, {"v1.0.0", "v1.0.0", 0},
		{"dev", "v0.0.1", -1}, {"v2.0.0", "v10.0.0", -1},
		// Findings round 3, #71: what `git describe` prints for a build made
		// after a release is newer than that release, not older than all.
		{"v0.1.4-57-g8f16cec", "v0.1.4", 1}, {"v0.1.4-57-g8f16cec", "v0.1.3", 1}, {"v0.1.4-57-g8f16cec", "v0.1.5", -1},
		{"v0.1.4-57-g8f16cec", "v0.1.4-58-g0123abc", -1}, {"v0.1.4-57-g8f16cec", "v0.1.4-57-g8f16cec", 0},
		{"v0.1.4-dirty", "v0.1.4", 1}, {"v0.1.4-dirty", "v0.1.5", -1}, {"v0.1.4-1-gabcdef0", "v0.1.4-dirty", 1},
		{"v0.1.4-3-gabcdef0-dirty", "v0.1.4-3-gabcdef0", 1}, {"v0.5.7", "v0.5.7-3-gabc1234", -1},
		// What can't be ordered still sorts below everything here.
		{"8f16cec", "v0.0.1", -1}, {"v0.0.1", "8f16cec-dirty", 1}, {"dev", "8f16cec", 0}, {"", "v0.0.1", -1},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
		// Order agrees wherever it has an answer, and is antisymmetric.
		got, err := Order(c.a, c.b)
		back, _ := Order(c.b, c.a)
		if err == nil && (got != c.want || back != -c.want) {
			t.Errorf("Order(%s, %s) = %d and back %d, want %d", c.a, c.b, got, back, c.want)
		}
	}
}

// Order tells the caller when a version can't be placed, instead of placing
// it below every release: a build that doesn't know what it is must not
// take the oldest signed release for an upgrade without anyone deciding so.
func TestOrderRefusesWhatItCantPlace(t *testing.T) {
	for _, v := range []string{"dev", "", "8f16cec", "8f16cec-dirty", "v1.2", "1.2.3", "v1.2.3-rc1", "v1.2.3-4", "v1.2.3-4-gXYZ", "v1.2.3-4-g12",
		"v1.2.3+meta", " v1.2.3", "v1.2.3\n", "v1.2.3-dirty-dirty", "v1.2.3--dirty", "v99999999999.0.0", "v1.2.3-99999999999-gabcdef0", "V1.2.3"} {
		for _, pair := range [][2]string{{v, "v0.5.7"}, {"v0.5.7", v}, {v, v}} {
			c, err := Order(pair[0], pair[1])
			if !errors.Is(err, ErrUnordered) || c != 0 {
				t.Errorf("Order(%q, %q) = %d, %v; want 0 and ErrUnordered", pair[0], pair[1], c, err)
			}
		}
		if _, err := ParseBuild(v); !errors.Is(err, ErrUnordered) {
			t.Errorf("ParseBuild(%q): %v", v, err)
		}
	}
	for v, want := range map[string]Build{
		"v0.5.7":             {Release: [3]int{0, 5, 7}},
		"v0.5.7-dirty":       {Release: [3]int{0, 5, 7}, Dirty: true},
		"v0.1.4-57-g8f16cec": {Release: [3]int{0, 1, 4}, Commits: 57},
		"v10.20.30-1-g0123456789abcdef0123456789abcdef01234567-dirty": {Release: [3]int{10, 20, 30}, Commits: 1, Dirty: true},
	} {
		if got, err := ParseBuild(v); err != nil || got != want {
			t.Errorf("ParseBuild(%q) = %+v, %v", v, got, err)
		}
	}
	// Since: a build after a release is that release's features; what
	// can't be placed is not.
	for _, v := range []string{"dev", "", "8f16cec", "v1.2.3-rc1", "v0.5.16-4-g12"} {
		if Since(v, "v0.5.16") {
			t.Errorf("Since(%q, v0.5.16) = true", v)
		}
	}
	for v, want := range map[string]bool{
		"v0.5.16": true, "v0.5.16-dirty": true, "v0.5.16-1-g766e6c3": true, "v0.6.0-2-gabcd-dirty": true,
		"v0.5.15": false, "v0.5.15-9-gabcdef0": false, "v0.5.15-9-gabcdef0-dirty": false,
	} {
		if got := Since(v, "v0.5.16"); got != want {
			t.Errorf("Since(%q, v0.5.16) = %v, want %v", v, got, want)
		}
	}
	// A manifest still names a release and nothing else.
	for _, v := range []string{"v0.1.4-57-g8f16cec", "v0.1.4-dirty", "dev"} {
		if _, err := ParseVersion(v); err == nil {
			t.Errorf("ParseVersion(%q) accepted", v)
		}
	}
}

// Signatures made by the real KMS keys verify against the compiled-in keys
// with the standard library (KMS RAW Ed25519 = pure Ed25519; KMS RAW
// ML-DSA = pure ML-DSA with an empty context).
func TestKMSInterop(t *testing.T) {
	b, err := os.ReadFile("testdata/kms_interop.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Msg, EdSig, MlSig []byte }
	var raw struct {
		Msg   string `json:"msg"`
		EdSig string `json:"ed_sig"`
		MlSig string `json:"ml_sig"`
	}
	json.Unmarshal(b, &raw)
	v.Msg, _ = base64.StdEncoding.DecodeString(raw.Msg)
	v.EdSig, _ = base64.StdEncoding.DecodeString(raw.EdSig)
	v.MlSig, _ = base64.StdEncoding.DecodeString(raw.MlSig)
	keys, err := Trusted()
	if err != nil {
		t.Fatal(err)
	}
	// The test message isn't a valid release manifest, so check the two
	// signatures the same way Verify does, then confirm Verify gets past
	// them (failing only on the manifest).
	_, err = Verify(Signed{Manifest: v.Msg, Ed25519: v.EdSig, MLDSA: v.MlSig}, keys)
	if errors.Is(err, ErrBadSig) {
		t.Fatal("KMS signatures don't verify with the compiled-in keys")
	}
	tampered := append([]byte{}, v.Msg...)
	tampered[2] ^= 1
	if _, err := Verify(Signed{Manifest: tampered, Ed25519: v.EdSig, MLDSA: v.MlSig}, keys); !errors.Is(err, ErrBadSig) {
		t.Fatalf("tampered message: %v", err)
	}
}
