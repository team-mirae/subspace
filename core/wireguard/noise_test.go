// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"hash"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/crypto/blake2s"
	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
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
		var got [32]byte
		if hmacOf(&got, key, a, b); got != want {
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
	var got [32]byte
	if hmacOf(&got, key, []byte("x")); got != want {
		t.Fatal("block-sized key: HMAC differs")
	}
}

// The handshake's hashes, MACs and KDFs leave nothing on the heap.
func TestKDFDoesNotAllocate(t *testing.T) {
	key, in := make([]byte, 32), make([]byte, 32)
	if n := testing.AllocsPerRun(100, func() {
		var c, k, x [32]byte
		kdf(key, in, &c, &k)
		h := hashOf(c[:], k[:])
		m := macOf(key, h[:])
		kdf(c[:], m[:], &c, &k, &x)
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

// forgedCookieReply is the cookie reply anyone can make who saw an
// initiation on the wire and knows the responder's public key: the reply is
// sealed with a key made from that public key, over the initiation's mac1.
func forgedCookieReply(responder PublicKey, init []byte) []byte {
	key := hashOf([]byte(labelCookie), responder[:])
	x, _ := chacha20poly1305.NewX(key[:])
	reply := make([]byte, MessageCookieReplySize)
	reply[0] = MessageCookieReplyType
	copy(reply[4:8], init[4:8])
	rand.Read(reply[8:32])
	x.Seal(reply[32:32], reply[8:32], make([]byte, 16), init[initMAC1:initMAC2])
	return reply
}

// A cookie reply is answered by sending the same initiation again with a
// mac2, not by making a new one: the handshake's state stays, so a response
// to the first copy still completes it. When the device made a new
// initiation, one forged cookie reply per initiation ended every handshake
// (review of the fix for findings #99).
func TestCookieRetryKeepsTheHandshake(t *testing.T) {
	src := []byte{192, 0, 2, 1, 0xca, 0x6c}

	// The responder is under load: it answers with a cookie and consumes
	// nothing; the same initiation, now with a mac2, is taken.
	p := newPair(t)
	init, _ := p.pa.CreateInitiation(9)
	if p.pa.AddMAC2(init) {
		t.Fatal("a mac2 was added without a cookie")
	}
	reply, _ := p.b.CreateCookieReply(init, src)
	if err := p.pa.ConsumeCookieReply(reply); err != nil {
		t.Fatal(err)
	}
	if !p.pa.AddMAC2(init) {
		t.Fatal("no mac2 was added to the initiation in flight")
	}
	if !p.b.CheckMAC1(init) || !p.b.CheckMAC2(init, src) {
		t.Fatal("the initiation sent again has no valid mac1 and mac2")
	}
	peer, err := p.b.ConsumeInitiation(init, p.lookupB)
	if err != nil {
		t.Fatal("the initiation sent again was refused:", err)
	}
	resp, _, err := peer.CreateResponse(22)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.pa.ConsumeResponse(resp); err != nil {
		t.Fatal("the response to the initiation sent again was refused:", err)
	}

	// The responder is not under load and has answered; the cookie reply is
	// a forger's. The copy sent for it is a replay to the responder, and the
	// response to the first copy completes the handshake all the same.
	p = newPair(t)
	init, _ = p.pa.CreateInitiation(9)
	first := append([]byte(nil), init...)
	if peer, err = p.b.ConsumeInitiation(first, p.lookupB); err != nil {
		t.Fatal(err)
	}
	resp, _, _ = peer.CreateResponse(22)
	if err := p.pa.ConsumeCookieReply(forgedCookieReply(p.b.Public(), first)); err != nil {
		t.Fatal("the forged reply should pass for a real one:", err)
	}
	if !p.pa.AddMAC2(init) {
		t.Fatal("no mac2 was added")
	}
	if _, err := p.b.ConsumeInitiation(init, p.lookupB); !errors.Is(err, ErrReplayedHS) {
		t.Fatalf("the second copy of a consumed initiation: %v", err)
	}
	if _, err := p.pa.ConsumeResponse(resp); err != nil {
		t.Fatal("a forged cookie reply ended the handshake:", err)
	}

	// Only the initiation in flight gets a mac2.
	p = newPair(t)
	old, _ := p.pa.CreateInitiation(9)
	reply, _ = p.b.CreateCookieReply(old, src)
	if err := p.pa.ConsumeCookieReply(reply); err != nil {
		t.Fatal(err)
	}
	p.now = p.now.Add(time.Second)
	if _, err := p.pa.CreateInitiation(10); err != nil {
		t.Fatal(err)
	}
	if p.pa.AddMAC2(old) {
		t.Fatal("an initiation that was replaced got a mac2")
	}
	if p.pa.AddMAC2(old[:len(old)-1]) || p.pa.AddMAC2(nil) {
		t.Fatal("a short message got a mac2")
	}
}
