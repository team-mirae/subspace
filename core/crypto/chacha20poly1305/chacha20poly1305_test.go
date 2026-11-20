// SPDX-License-Identifier: BSD-2-Clause

package chacha20poly1305

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 8439 §2.8.2.
func TestSealRFC8439(t *testing.T) {
	key := unhex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := unhex(t, "070000004041424344454647")
	ad := unhex(t, "50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	want := unhex(t, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"+
		"1ae10b594f09e26a7e902ecbd0600691")
	a, _ := New(key)
	if got := a.Seal(nil, nonce, pt, ad); !bytes.Equal(got, want) {
		t.Fatalf("seal:\n got %x\nwant %x", got, want)
	}
	got, err := a.Open(nil, nonce, want, ad)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("open: %v", err)
	}
}

// RFC 8439 Appendix A.5.
func TestOpenRFC8439A5(t *testing.T) {
	b, err := os.ReadFile("../testdata/rfc8439.json")
	if err != nil {
		t.Fatal(err)
	}
	var all map[string][]map[string]any
	if err := json.Unmarshal(b, &all); err != nil {
		t.Fatal(err)
	}
	v := all["A.5"][0]
	h := func(k string) []byte { return unhex(t, v[k].(string)) }
	a, _ := New(h("key"))
	got, err := a.Open(nil, h("nonce"), append(h("ciphertext"), h("tag")...), h("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, h("plaintext")) {
		t.Fatal("plaintext mismatch")
	}
}

type wycheproof struct {
	TestGroups []struct {
		IvSize int `json:"ivSize"`
		Tests  []struct {
			TcID    int    `json:"tcId"`
			Comment string `json:"comment"`
			Key     string `json:"key"`
			IV      string `json:"iv"`
			AAD     string `json:"aad"`
			Msg     string `json:"msg"`
			CT      string `json:"ct"`
			Tag     string `json:"tag"`
			Result  string `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func runWycheproof(t *testing.T, file string, newAEAD func([]byte) (cipher.AEAD, error)) {
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var w wycheproof
	if err := json.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, g := range w.TestGroups {
		for _, tc := range g.Tests {
			a, err := newAEAD(unhex(t, tc.Key))
			if err != nil {
				t.Fatalf("tc %d: %v", tc.TcID, err)
			}
			iv := unhex(t, tc.IV)
			if len(iv) != a.NonceSize() {
				// Our API only accepts the standard nonce size.
				if tc.Result == "valid" {
					t.Errorf("tc %d: valid vector with nonce size %d", tc.TcID, len(iv))
				}
				continue
			}
			ad, msg := unhex(t, tc.AAD), unhex(t, tc.Msg)
			sealed := append(unhex(t, tc.CT), unhex(t, tc.Tag)...)
			pt, err := a.Open(nil, iv, sealed, ad)
			switch tc.Result {
			case "valid":
				if err != nil || !bytes.Equal(pt, msg) {
					t.Errorf("tc %d (%s): open failed: %v", tc.TcID, tc.Comment, err)
				}
				if got := a.Seal(nil, iv, msg, ad); !bytes.Equal(got, sealed) {
					t.Errorf("tc %d (%s): seal mismatch", tc.TcID, tc.Comment)
				}
			case "invalid":
				if err == nil {
					t.Errorf("tc %d (%s): invalid ciphertext accepted", tc.TcID, tc.Comment)
				}
			default:
				t.Fatalf("tc %d: unexpected result %q", tc.TcID, tc.Result)
			}
			ran++
		}
	}
	t.Logf("%d vectors", ran)
}

func TestWycheproofChaCha20Poly1305(t *testing.T) {
	runWycheproof(t, "../testdata/wycheproof_chacha20_poly1305.json", New)
}

func TestWycheproofXChaCha20Poly1305(t *testing.T) {
	runWycheproof(t, "../testdata/wycheproof_xchacha20_poly1305.json", NewX)
}

// Seal and Open must work in place (dst = input[:0]), which the WireGuard
// transport relies on to avoid copies.
func TestInPlace(t *testing.T) {
	for _, newAEAD := range []func([]byte) (cipher.AEAD, error){New, NewX} {
		a, _ := newAEAD(bytes.Repeat([]byte{7}, KeySize))
		nonce := make([]byte, a.NonceSize())
		msg := bytes.Repeat([]byte("subspace"), 40)
		buf := make([]byte, len(msg), len(msg)+Overhead)
		copy(buf, msg)
		sealed := a.Seal(buf[:0], nonce, buf, nil)
		want := a.Seal(nil, nonce, msg, nil)
		if !bytes.Equal(sealed, want) {
			t.Fatal("in-place seal differs")
		}
		opened, err := a.Open(sealed[:0], nonce, sealed, nil)
		if err != nil || !bytes.Equal(opened, msg) {
			t.Fatalf("in-place open: %v", err)
		}
	}
}

func TestTamper(t *testing.T) {
	a, _ := New(make([]byte, KeySize))
	nonce := make([]byte, NonceSize)
	sealed := a.Seal(nil, nonce, []byte("hello"), []byte("ad"))
	for i := range sealed {
		c := bytes.Clone(sealed)
		c[i] ^= 0x80
		if _, err := a.Open(nil, nonce, c, []byte("ad")); err == nil {
			t.Fatalf("flipped byte %d accepted", i)
		}
	}
	if _, err := a.Open(nil, nonce, sealed, []byte("AD")); err == nil {
		t.Fatal("wrong AD accepted")
	}
	if _, err := a.Open(nil, nonce, sealed[:Overhead-1], nil); err == nil {
		t.Fatal("short ciphertext accepted")
	}
}
