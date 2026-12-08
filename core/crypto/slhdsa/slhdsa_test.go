// SPDX-License-Identifier: BSD-2-Clause

package slhdsa

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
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
