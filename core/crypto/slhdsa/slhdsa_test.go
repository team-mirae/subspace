// SPDX-License-Identifier: BSD-2-Clause

package slhdsa

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

type acvp struct {
	KeyGen []struct {
		TcID                          int
		SkSeed, SkPrf, PkSeed, Sk, Pk string
	}
	SigGen []struct {
		TcID                                       int
		Interface                                  string
		Deterministic                              bool
		Sk, Message, Context, AdditionalRandomness string
		SignatureSHA256                            string
	}
	SigVer []struct {
		TcID                                    int
		Interface                               string
		TestPassed                              bool
		Reason, Pk, Message, Context, Signature string
	}
}

func load(t *testing.T) *acvp {
	f, err := os.Open("testdata/acvp_shake256s.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var v acvp
	if err := json.NewDecoder(z).Decode(&v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func hx(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestACVPKeyGen(t *testing.T) {
	v := load(t)
	if len(v.KeyGen) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.KeyGen {
		sk, err := NewKeyFromSeeds(hx(t, c.SkSeed), hx(t, c.SkPrf), hx(t, c.PkSeed))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sk.Bytes(), hx(t, c.Sk)) || !bytes.Equal(sk.PublicKey().Bytes(), hx(t, c.Pk)) {
			t.Errorf("tcId %d: key differs", c.TcID)
		}
	}
}

func TestACVPSigVer(t *testing.T) {
	v := load(t)
	for _, c := range v.SigVer {
		pk, err := NewPublicKey(hx(t, c.Pk))
		if err != nil {
			t.Fatal(err)
		}
		msg, sig := hx(t, c.Message), hx(t, c.Signature)
		var ok bool
		if c.Interface == "internal" {
			ok = pk.verifyInternal(msg, sig)
		} else {
			ok = pk.Verify(msg, string(hx(t, c.Context)), sig)
		}
		if ok != c.TestPassed {
			t.Errorf("tcId %d (%s, %s): got %v, want %v", c.TcID, c.Interface, c.Reason, ok, c.TestPassed)
		}
	}
}

func TestACVPSigGen(t *testing.T) {
	if testing.Short() {
		t.Skip("signing takes seconds")
	}
	v := load(t)
	for _, c := range v.SigGen {
		sk, err := NewPrivateKey(hx(t, c.Sk))
		if err != nil {
			t.Fatal(err)
		}
		msg := hx(t, c.Message)
		var addrnd []byte
		if !c.Deterministic {
			addrnd = hx(t, c.AdditionalRandomness)
		}
		var sig []byte
		if c.Interface == "internal" {
			sig = sk.signInternal(msg, addrnd)
		} else {
			sig, err = sk.sign(msg, string(hx(t, c.Context)), addrnd)
			if err != nil {
				t.Fatal(err)
			}
		}
		if got := sha256.Sum256(sig); hex.EncodeToString(got[:]) != c.SignatureSHA256 {
			t.Errorf("tcId %d (%s, deterministic=%v): signature differs", c.TcID, c.Interface, c.Deterministic)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sk2, err := NewPrivateKey(sk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	pk, err := NewPublicKey(sk.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sk2.Sign([]byte("release"), "ctx")
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize {
		t.Fatalf("signature %d bytes", len(sig))
	}
	if !pk.Verify([]byte("release"), "ctx", sig) {
		t.Fatal("does not verify")
	}
	if pk.Verify([]byte("release"), "other", sig) || pk.Verify([]byte("Release"), "ctx", sig) {
		t.Fatal("verified under another context or message")
	}
	bad := bytes.Clone(sig)
	bad[len(bad)/2] ^= 1
	if pk.Verify([]byte("release"), "ctx", bad) {
		t.Fatal("verified a modified signature")
	}
	corrupt := sk.Bytes()
	corrupt[len(corrupt)-1] ^= 1
	if _, err := NewPrivateKey(corrupt); err == nil {
		t.Fatal("accepted a private key whose root doesn't match its seeds")
	}
}

// A signature computed with an error is not given out, whichever of the two
// computations had it. The error here is one that verifying does not show: a
// wrong node in the FORS part, which the rest of the signature then signs.
func TestFaultySignatureIsNotGivenOut(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, SeedSize)
	sk, err := NewKeyFromSeeds(seed, seed, seed)
	if err != nil {
		t.Fatal(err)
	}
	faulty := func(sk *PrivateKey, msg, addrnd []byte) []byte {
		c := newCtx(sk.pkSeed[:], sk.skSeed[:])
		r := c.prfMsg(sk.skPRF[:], addrnd, msg)
		md, idxTree, idxLeaf := splitDigest(c.hMsg(r, sk.pkRoot[:], msg))
		var adrs address
		adrs.setTree(idxTree)
		adrs.setTypeAndClear(forsTree)
		adrs.setKeyPair(idxLeaf)
		sigFors := c.forsSign(md, &adrs)
		sigFors[n] ^= 1 // the first node of the first authentication path
		pkFors := c.forsPKFromSig(sigFors, md, &adrs)
		return append(append(r, sigFors...), c.htSign(pkFors, idxTree, idxLeaf)...)
	}
	mp, _ := externalMessage([]byte("m"), "ctx")
	if !sk.PublicKey().verifyInternal(mp, faulty(sk, mp, seed)) {
		t.Fatal("the faulty signature does not verify: this test needs another fault")
	}

	defer func() { signOnce = (*PrivateKey).signInternal }()
	for bad := 1; bad <= 2; bad++ {
		calls := 0
		signOnce = func(sk *PrivateKey, msg, addrnd []byte) []byte {
			if calls++; calls == bad {
				return faulty(sk, msg, addrnd)
			}
			return sk.signInternal(msg, addrnd)
		}
		if sig, err := sk.Sign([]byte("m"), "ctx"); sig != nil || !errors.Is(err, ErrFault) {
			t.Errorf("fault in computation %d: a signature of %d bytes, error %v", bad, len(sig), err)
		}
	}
}

// What signing computes on the way and doesn't put into the signature is
// secret: it would extend the signature to other messages. The garbage
// collector is off here, so every buffer that signing used is in the heap dump.
// What to look for is computed after the dump.
func TestSigningClearsItsSecrets(t *testing.T) {
	if testing.Short() {
		t.Skip("writes and searches a dump of the heap")
	}
	seed := bytes.Repeat([]byte{7}, SeedSize)
	sk, err := NewKeyFromSeeds(seed, seed, seed)
	if err != nil {
		t.Fatal(err)
	}
	mp, _ := externalMessage([]byte("m"), "ctx")
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	sig := sk.signInternal(mp, seed)
	f, err := os.Create(filepath.Join(t.TempDir(), "heap"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	debug.WriteHeapDump(f.Fd())
	dump, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(dump, sig) {
		t.Fatal("the signature is not in the dump, so this test sees nothing")
	}

	c := newCtx(sk.pkSeed[:], sk.skSeed[:])
	md, idxTree, idxLeaf := splitDigest(c.hMsg(sig[:n], sk.pkRoot[:], mp))
	look := func(what string, secret []byte) {
		if bytes.Contains(dump, secret) {
			t.Errorf("signing left %s in memory", what)
		}
	}
	// The one-time key beside the one that signs, and a FORS leaf beside one
	// that the signature opens.
	var adrs address
	adrs.setTree(idxTree)
	adrs.setKeyPair(idxLeaf ^ 1)
	prf := adrs
	prf.setTypeAndClear(wotsPRF)
	prf.setKeyPair(idxLeaf ^ 1)
	start := c.prf(&prf)
	look("the start of a WOTS+ chain", start)
	look("a value inside a WOTS+ chain", c.chain(start, 0, 7, &adrs))
	adrs.setTypeAndClear(forsTree)
	adrs.setKeyPair(idxLeaf)
	look("a FORS secret", c.forsSKGen(&adrs, base2b(md, a, k)[0]^1))
}

// The hash state holds nothing between two calls.
func TestHashStateIsCleared(t *testing.T) {
	fresh, err := sha3.NewSHAKE256().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{7}, SeedSize)
	c := newCtx(seed, seed)
	for name, call := range map[string]func(){
		"PRF": func() { c.prf(&address{}) },
		"T_l": func() { c.t(&address{}, [][]byte{seed}) },
	} {
		call()
		if got, err := c.s.MarshalBinary(); err != nil || !bytes.Equal(got, fresh) {
			t.Errorf("a state is left after %s (%v)", name, err)
		}
	}
}

// Verify refuses a signature of any other length, down to one too short for
// its first field, and both sides refuse a context whose length does not fit
// the byte it is encoded in.
func TestLengthsAreChecked(t *testing.T) {
	v := load(t)
	for _, c := range v.SigVer {
		if !c.TestPassed {
			continue
		}
		pk, err := NewPublicKey(hx(t, c.Pk))
		if err != nil {
			t.Fatal(err)
		}
		msg, ctx, sig := hx(t, c.Message), string(hx(t, c.Context)), hx(t, c.Signature)
		if !pk.Verify(msg, ctx, sig) {
			t.Fatalf("tcId %d does not verify", c.TcID)
		}
		for _, l := range []int{0, 1, n - 1, n, n + forsSigSize, SignatureSize - xmssSigSize, SignatureSize - n, SignatureSize - 1} {
			if pk.Verify(msg, ctx, sig[:l:l]) {
				t.Errorf("verified the first %d bytes of a signature", l)
			}
		}
		if pk.Verify(msg, ctx, append(sig[:SignatureSize:SignatureSize], 0)) {
			t.Error("verified a signature with a byte after it")
		}
	}

	long := strings.Repeat("x", 256)
	sk := &PrivateKey{}
	if sig, err := sk.Sign(nil, long); sig != nil || !errors.Is(err, ErrContext) {
		t.Errorf("signing under a context of 256 bytes: %v", err)
	}
	if sk.PublicKey().Verify(nil, long, make([]byte, SignatureSize)) {
		t.Error("verified under a context of 256 bytes")
	}
	for _, l := range []int{0, PublicKeySize - 1, PublicKeySize + 1} {
		if _, err := NewPublicKey(make([]byte, l)); !errors.Is(err, ErrKey) {
			t.Errorf("public key of %d bytes: %v", l, err)
		}
	}
	for _, l := range []int{0, PrivateKeySize - 1, PrivateKeySize + 1} {
		if _, err := NewPrivateKey(make([]byte, l)); !errors.Is(err, ErrKey) {
			t.Errorf("private key of %d bytes: %v", l, err)
		}
	}
}
