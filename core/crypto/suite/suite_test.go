// SPDX-License-Identifier: BSD-2-Clause

package suite

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
	"github.com/team-mirae/subspace/core/crypto/slhdsa"
)

var update = flag.Bool("update", false, "rewrite testdata vectors")

// testSuite is built from the same parts with other algorithms, to show that
// nothing outside the parameters is tied to sx1. Never registered.
var testSuite = hybrid{&params{
	id:       0xfff0,
	name:     "subspace-test",
	dhCurve:  ecdh.X25519(),
	pq:       mlkem768,
	sigCurve: elliptic.P256(),
	sigHash:  sha256.New,
	mldsa:    mldsa.MLDSA44(),
	aead:     chacha20poly1305.New,
	aeadKey:  chacha20poly1305.KeySize,
	kdfHash:  sha256.New,
}}

func suites() []Suite { return []Suite{sx1, testSuite} }

func TestSX1Sizes(t *testing.T) {
	k, s := sx1.KEM(), sx1.Signature()
	if got := k.EncapsulationKeySize(); got != 1568+133 {
		t.Errorf("ek size %d", got)
	}
	if got := k.CiphertextSize(); got != 1568+133 {
		t.Errorf("ct size %d", got)
	}
	if got := s.PublicKeySize(); got != 133+2592 {
		t.Errorf("sig pub size %d", got)
	}
	dk, err := k.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if got := len(dk.Bytes()); got != 64+66 {
		t.Errorf("dk size %d", got)
	}
	sk, err := s.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if got := len(sk.Bytes()); got != 66+32 {
		t.Errorf("sig priv size %d", got)
	}
	sig, err := sk.Sign("t", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) > s.MaxSignatureSize() {
		t.Errorf("signature %d > max %d", len(sig), s.MaxSignatureSize())
	}
}

func TestKEMRoundTrip(t *testing.T) {
	for _, s := range suites() {
		t.Run(s.Name(), func(t *testing.T) {
			k := s.KEM()
			dk, err := k.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			// Through the encodings, as a peer would see them.
			ek, err := k.NewEncapsulationKey(dk.EncapsulationKey().Bytes())
			if err != nil {
				t.Fatal(err)
			}
			dk2, err := k.NewDecapsulationKey(dk.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			ss, ct, err := ek.Encapsulate()
			if err != nil {
				t.Fatal(err)
			}
			if len(ss) != k.SharedKeySize() || len(ct) != k.CiphertextSize() {
				t.Fatalf("sizes ss=%d ct=%d", len(ss), len(ct))
			}
			got, err := dk2.Decapsulate(ct)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, ss) {
				t.Fatal("shared keys differ")
			}
			ss2, _, _ := ek.Encapsulate()
			if bytes.Equal(ss, ss2) {
				t.Fatal("two encapsulations gave the same key")
			}
		})
	}
}

// Changing either half of the ciphertext must change the shared key (or fail):
// neither half alone decides it.
func TestKEMBothHalvesBind(t *testing.T) {
	for _, s := range suites() {
		t.Run(s.Name(), func(t *testing.T) {
			p := s.(hybrid).p
			dk, _ := s.KEM().GenerateKey()
			ss, ct, err := dk.EncapsulationKey().Encapsulate()
			if err != nil {
				t.Fatal(err)
			}
			for _, at := range []int{0, p.pq.ctSize - 1, p.pq.ctSize + 1, len(ct) - 1} {
				bad := bytes.Clone(ct)
				bad[at] ^= 1
				got, err := dk.Decapsulate(bad)
				if err == nil && bytes.Equal(got, ss) {
					t.Errorf("flipping byte %d left the shared key unchanged", at)
				}
			}
			// A valid ML-KEM half with another valid ECDH half: different key.
			_, ct2, _ := dk.EncapsulationKey().Encapsulate()
			mixed := append(bytes.Clone(ct[:p.pq.ctSize]), ct2[p.pq.ctSize:]...)
			if got, err := dk.Decapsulate(mixed); err == nil && bytes.Equal(got, ss) {
				t.Error("replacing the ECDH half left the shared key unchanged")
			}
			if _, err := dk.Decapsulate(ct[:len(ct)-1]); !errors.Is(err, ErrDecapsulate) {
				t.Errorf("short ciphertext: %v", err)
			}
		})
	}
}

func TestSignature(t *testing.T) {
	type kind struct {
		name string
		sig  Signature
	}
	kinds := []kind{}
	for _, s := range suites() {
		kinds = append(kinds, kind{s.Name(), s.Signature()})
	}
	if !testing.Short() {
		kinds = append(kinds, kind{"sx1-root", sx1.RootSignature()})
	}
	for _, kd := range kinds {
		t.Run(kd.name, func(t *testing.T) {
			sig := kd.sig
			sk, err := sig.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			sk2, err := sig.NewPrivateKey(sk.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			pk, err := sig.NewPublicKey(sk.Public().Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if !pk.Equal(sk2.Public()) {
				t.Fatal("public key changed through the encodings")
			}
			msg := []byte("a network map")
			sg, err := sk2.Sign("map", msg)
			if err != nil {
				t.Fatal(err)
			}
			if err := pk.Verify("map", msg, sg); err != nil {
				t.Fatal(err)
			}
			if pk.Verify("manifest", msg, sg) == nil {
				t.Error("verified under another context")
			}
			if pk.Verify("map", []byte("another map"), sg) == nil {
				t.Error("verified another message")
			}
			ecLen := int(sg[0])<<8 | int(sg[1])
			for _, at := range []int{2 + ecLen/2, 2 + ecLen + 10, len(sg) - 1} {
				bad := bytes.Clone(sg)
				bad[at] ^= 1
				if pk.Verify("map", msg, bad) == nil {
					t.Errorf("verified with byte %d flipped", at)
				}
			}
			// Each half alone is not enough: graft the ECDSA half of a
			// signature over another message.
			other, _ := sk2.Sign("map", []byte("another map"))
			oLen := int(other[0])<<8 | int(other[1])
			graft := append(append([]byte{}, other[:2+oLen]...), sg[2+ecLen:]...)
			if pk.Verify("map", msg, graft) == nil {
				t.Error("verified with the ECDSA half of another signature")
			}
			graft = append(append([]byte{}, sg[:2+ecLen]...), other[2+oLen:]...)
			if pk.Verify("map", msg, graft) == nil {
				t.Error("verified with the ML-DSA half of another signature")
			}
			if _, err := sk2.Sign(strings.Repeat("x", 256), msg); !errors.Is(err, ErrContext) {
				t.Errorf("long context: %v", err)
			}
			if pk.Verify("map", msg, nil) == nil || pk.Verify("map", msg, sg[:len(sg)-1]) == nil {
				t.Error("verified a truncated signature")
			}
		})
	}
}

// An ECDSA signature (r, s) has a twin, (r, n-s), that verifies as well and
// that anybody can make from it. Signers give only the one with the lower s.
func TestSignaturesHaveLowS(t *testing.T) {
	for _, s := range suites() {
		sk, err := s.Signature().GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		half := new(big.Int).Rsh(sk.(*hpriv).ec.Curve.Params().N, 1)
		for i := range 64 {
			sg, err := sk.Sign("map", []byte{byte(i)})
			if err != nil {
				t.Fatal(err)
			}
			n := int(binary.BigEndian.Uint16(sg))
			var rs struct{ R, S *big.Int }
			if _, err := asn1.Unmarshal(sg[2:2+n], &rs); err != nil {
				t.Fatal(err)
			}
			if rs.S.Cmp(half) > 0 {
				t.Fatalf("%s: a signature with s above n/2", s.Name())
			}
			if err := sk.Public().Verify("map", []byte{byte(i)}, sg); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestTagsAndRegistry(t *testing.T) {
	if ids := All(); len(ids) != 1 || ids[0] != SX1 {
		t.Fatalf("registry: %v", ids)
	}
	if _, err := Lookup(2); !errors.Is(err, ErrUnknownSuite) {
		t.Errorf("Lookup(2): %v", err)
	}
	sk, _ := sx1.Signature().GenerateKey()
	tagged := Tag(SX1, sk.Public().Bytes())
	pk, err := ParsePublicKey(tagged)
	if err != nil || !pk.Equal(sk.Public()) {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if _, err := UntagFor(2, tagged); !errors.Is(err, ErrSuiteMismatch) {
		t.Errorf("UntagFor other suite: %v", err)
	}
	if _, _, err := Untag([]byte{0, 0, 1}); !errors.Is(err, ErrMalformed) {
		t.Errorf("suite 0 accepted: %v", err)
	}
	if _, err := ParsePublicKey(Tag(7, sk.Public().Bytes())); !errors.Is(err, ErrUnknownSuite) {
		t.Errorf("unknown suite: %v", err)
	}
	dk, _ := sx1.KEM().GenerateKey()
	if _, err := ParseEncapsulationKey(Tag(SX1, dk.EncapsulationKey().Bytes())); err != nil {
		t.Errorf("ParseEncapsulationKey: %v", err)
	}
	// A signature key is not a KEM key, even within the suite.
	if _, err := ParseEncapsulationKey(tagged); !errors.Is(err, ErrMalformed) {
		t.Errorf("signature key parsed as a KEM key: %v", err)
	}
}

func TestAEADAndKDF(t *testing.T) {
	key, err := sx1.KDF([]byte("secret"), []byte("salt"), "test", sx1.AEADKeySize())
	if err != nil {
		t.Fatal(err)
	}
	other, _ := sx1.KDF([]byte("secret"), []byte("salt"), "test2", sx1.AEADKeySize())
	if bytes.Equal(key, other) {
		t.Fatal("KDF ignores info")
	}
	a, err := sx1.NewAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, a.NonceSize())
	ct := a.Seal(nil, nonce, []byte("hello"), nil)
	if pt, err := a.Open(nil, nonce, ct, nil); err != nil || string(pt) != "hello" {
		t.Fatal("AEAD round trip")
	}
	if bytes.Equal(sx1.Hash("x", []byte("ab"), []byte("c")), sx1.Hash("x", []byte("a"), []byte("bc"))) {
		t.Fatal("Hash is ambiguous across part boundaries")
	}
}

// Known-answer vectors: fixed keys and randomness. They pin the encodings and
// the combiner, so any accidental change to sx1 fails here. Regenerate only
// for a deliberate change, which then needs a new suite id.
func TestSX1KnownAnswers(t *testing.T) {
	seed := make([]byte, 64+66)
	for i := range seed {
		seed[i] = byte(i)
	}
	seed[64] = 0 // P-521 scalar must be below the group order
	dk, err := sx1.KEM().NewDecapsulationKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	ekb := dk.EncapsulationKey().Bytes()
	pqEK, err := mlkem.NewEncapsulationKey1024(ekb[:mlkem.EncapsulationKeySize1024])
	if err != nil {
		t.Fatal(err)
	}
	ssPQ, ctPQ, err := mlkemtest.Encapsulate1024(pqEK, bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ephScalar := bytes.Repeat([]byte{0x01}, 66)
	ephScalar[0] = 0
	eph, err := ecdh.P521().NewPrivateKey(ephScalar)
	if err != nil {
		t.Fatal(err)
	}
	ek, _ := sx1.KEM().NewEncapsulationKey(ekb)
	ss, ct, err := ek.(*hek).encapsulateWith(ssPQ, ctPQ, eph)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := dk.Decapsulate(ct); err != nil || !bytes.Equal(got, ss) {
		t.Fatal("known-answer decapsulation")
	}

	sigSeed := bytes.Repeat([]byte{0x07}, 66+32)
	sigSeed[0] = 0
	sk, err := sx1.Signature().NewPrivateKey(sigSeed)
	if err != nil {
		t.Fatal(err)
	}

	rootSeed := append(bytes.Clone(sigSeed), bytes.Repeat([]byte{0x09}, 32*3)...)
	rk0, err := slhdsaFromSeeds(rootSeed[len(sigSeed):])
	if err != nil {
		t.Fatal(err)
	}
	rk, err := sx1.RootSignature().NewPrivateKey(append(bytes.Clone(sigSeed), rk0...))
	if err != nil {
		t.Fatal(err)
	}

	h := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	got := strings.Join([]string{
		"ek " + h(ekb),
		"ct " + h(ct),
		"ss " + hex.EncodeToString(ss),
		"sigpub " + h(sk.Public().Bytes()),
		"rootpub " + h(rk.Public().Bytes()),
		"hash " + hex.EncodeToString(sx1.Hash("kat", []byte("a"), []byte("b"))),
	}, "\n") + "\n"

	const file = "testdata/sx1_kat.txt"
	const sigFile = "testdata/sx1_sig.hex"
	if *update {
		sg, err := sk.Sign("kat", []byte("known answer"))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(file, []byte(got), 0o644)
		os.WriteFile(sigFile, []byte(hex.EncodeToString(sg)+"\n"), 0o644)
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("sx1 known answers changed:\ngot:\n%swant:\n%s", got, want)
	}
	// A stored signature must keep verifying (ECDSA signing is randomized,
	// so the vector is a verification one).
	sgHex, err := os.ReadFile(sigFile)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := hex.DecodeString(strings.TrimSpace(string(sgHex)))
	if err != nil {
		t.Fatal(err)
	}
	if err := sk.Public().Verify("kat", []byte("known answer"), sg); err != nil {
		t.Fatalf("stored sx1 signature: %v", err)
	}
}

func slhdsaFromSeeds(seeds []byte) ([]byte, error) {
	k, err := slhdsa.NewKeyFromSeeds(seeds[:32], seeds[32:64], seeds[64:96])
	if err != nil {
		return nil, err
	}
	return k.Bytes(), nil
}

// The hybrid half of a root signature is not an everyday signature of the same
// hybrid key, nor the reverse.
func TestRootAndEverydaySeparate(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA signing")
	}
	rk, err := sx1.RootSignature().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	b := rk.Bytes()
	ek, err := sx1.Signature().NewPrivateKey(b[:len(b)-slhdsa.PrivateKeySize])
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("release manifest")
	rs, err := rk.Sign("manifest", msg)
	if err != nil {
		t.Fatal(err)
	}
	n := int(rs[0])<<8 | int(rs[1])
	if ek.Public().Verify("manifest", msg, rs[2:2+n]) == nil {
		t.Error("the hybrid half of a root signature verified as an everyday signature")
	}
	es, _ := ek.Sign("manifest", msg)
	forged := append(append([]byte{byte(len(es) >> 8), byte(len(es))}, es...), rs[2+n:]...)
	if rk.Public().Verify("manifest", msg, forged) == nil {
		t.Error("an everyday signature stood in for the root signature's hybrid half")
	}
	if rk.Public().Verify("manifest", msg, rs) != nil {
		t.Error("root signature does not verify")
	}
	// The length in front of the hybrid half decides where the other begins:
	// whatever it says, only the encoding the signer made verifies.
	withLen := func(l int) []byte {
		return append([]byte{byte(l >> 8), byte(l)}, rs[2:]...)
	}
	for name, bad := range map[string][]byte{
		"empty":                      {},
		"one byte":                   rs[:1:1],
		"a length alone":             rs[:2:2],
		"no SLH-DSA half":            rs[: 2+n : 2+n],
		"one byte short":             rs[: len(rs)-1 : len(rs)-1],
		"one byte more":              append(bytes.Clone(rs), 0),
		"a length of 0":              withLen(0),
		"a length one too small":     withLen(n - 1),
		"a length one too large":     withLen(n + 1),
		"the largest length":         withLen(0xffff),
		"an SLH-DSA half on its own": append([]byte{0, 0}, rs[2+n:]...),
	} {
		if rk.Public().Verify("manifest", msg, bad) == nil {
			t.Errorf("verified a root signature with %s", name)
		}
	}
	if len(rs) > sx1.RootSignature().MaxSignatureSize() {
		t.Errorf("root signature %d > max %d", len(rs), sx1.RootSignature().MaxSignatureSize())
	}
}
