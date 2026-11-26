// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"hash"
	"testing"

	"github.com/team-mirae/subspace/core/crypto/blake2s"
)

// The KDF's HMAC is written out here so its state stays on the stack and is
// wiped (findings #48). It must be the HMAC crypto/hmac computes.
func TestHMACMatchesStandardLibrary(t *testing.T) {
	newHash := func() hash.Hash {
		d, _ := blake2s.New256(nil)
		return d
	}
	for n := 0; n < 200; n++ {
		key := make([]byte, n%33)
		a, b := make([]byte, n), make([]byte, (n*7)%130)
		rand.Read(key)
		rand.Read(a)
		rand.Read(b)
		m := hmac.New(newHash, key)
		m.Write(a)
		m.Write(b)
		var want [32]byte
		m.Sum(want[:0])
		if got := hmacOf(key, a, b); got != want {
			t.Fatalf("key %d bytes, message %d+%d bytes: HMAC differs", len(key), len(a), len(b))
		}
	}
	// A key of a whole block is still used as it is.
	key := make([]byte, blake2s.BlockSize)
	rand.Read(key)
	m := hmac.New(newHash, key)
	m.Write([]byte("x"))
	var want [32]byte
	m.Sum(want[:0])
	if hmacOf(key, []byte("x")) != want {
		t.Fatal("block-sized key: HMAC differs")
	}
}

// The handshake's hashes, MACs and KDFs leave nothing on the heap.
func TestKDFDoesNotAllocate(t *testing.T) {
	key, in := make([]byte, 32), make([]byte, 32)
	if n := testing.AllocsPerRun(100, func() {
		c, k := kdf2(key, in)
		h := hashOf(c[:], k[:])
		m := macOf(key, h[:])
		_, _, _ = kdf3(c[:], m[:])
	}); n != 0 {
		t.Fatalf("the KDF allocates %v times", n)
	}
}

// Findings #81: a handshake field of the wrong size was decrypted into a
// new slice and the field left as it was, with no error.
func TestAEADFieldSizes(t *testing.T) {
	var key [32]byte
	key[0] = 1
	ad := []byte("ad")
	field := make([]byte, 32+16)
	aeadSeal(field, &key, make([]byte, 32), ad)
	out := make([]byte, 32)
	if err := aeadOpen(out, &key, field, ad); err != nil {
		t.Fatal(err)
	}
	short := make([]byte, 31, 31)
	if err := aeadOpen(short, &key, field, ad); !errors.Is(err, ErrBadMessage) {
		t.Fatalf("plaintext longer than its field: %v", err)
	}
	long := make([]byte, 40)
	if err := aeadOpen(long, &key, field, ad); !errors.Is(err, ErrBadMessage) {
		t.Fatalf("plaintext shorter than its field: %v", err)
	}
	field[0] ^= 1
	if err := aeadOpen(out, &key, field, ad); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered field: %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("sealing into a field of the wrong size did not panic")
		}
	}()
	aeadSeal(make([]byte, 40), &key, make([]byte, 32), ad)
}

// Findings #99: mac1 and mac2 can be checked one after the other, so a
// device counts only messages with a valid mac1 towards being under load.
func TestMAC1ThenMAC2(t *testing.T) {
	p := newPair(t)
	src := []byte{192, 0, 2, 1, 0xca, 0x6c}
	init, _ := p.pa.CreateInitiation(9)
	if !p.b.CheckMAC1(init) {
		t.Fatal("a real initiation has no valid mac1")
	}
	if p.b.CheckMAC2(init, src) {
		t.Fatal("mac2 accepted without a cookie")
	}
	junk := make([]byte, MessageInitiationSize)
	junk[0] = MessageInitiationType
	if p.b.CheckMAC1(junk) || p.b.CheckMAC1([]byte{MessageInitiationType}) || p.b.CheckMAC1(nil) {
		t.Fatal("junk passed mac1")
	}
	if p.a.CheckMAC1(init) {
		t.Fatal("an initiation for another key passed mac1")
	}
	reply, _ := p.b.CreateCookieReply(init, src)
	if err := p.pa.ConsumeCookieReply(reply); err != nil {
		t.Fatal(err)
	}
	init2, _ := p.pa.CreateInitiation(10)
	if !p.b.CheckMAC1(init2) || !p.b.CheckMAC2(init2, src) {
		t.Fatal("an initiation with the cookie was refused")
	}
	if p.b.CheckMAC2(init2, []byte{192, 0, 2, 2, 0xca, 0x6c}) {
		t.Fatal("the cookie was accepted from another address")
	}
}
