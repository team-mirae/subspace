// SPDX-License-Identifier: BSD-2-Clause

// ChaCha20-Poly1305 as in RFC 8439, written out here so that the sealed-frame
// vectors do not depend on the implementation they are checked against
// (upstream core/crypto/chacha20poly1305). Slow and simple: for vectors only.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
)

func rotl(x uint32, n uint) uint32 { return x<<n | x>>(32-n) }

func quarter(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = rotl(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = rotl(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = rotl(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = rotl(s[b]^s[c], 7)
}

// chachaBlock is the ChaCha20 block function (RFC 8439 §2.3): 32-byte key,
// 32-bit block counter, 12-byte nonce.
func chachaBlock(key []byte, counter uint32, nonce []byte) [64]byte {
	var in [16]uint32
	in[0], in[1], in[2], in[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := range 8 {
		in[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	in[12] = counter
	for i := range 3 {
		in[13+i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	s := in
	for range 10 {
		quarter(&s, 0, 4, 8, 12)
		quarter(&s, 1, 5, 9, 13)
		quarter(&s, 2, 6, 10, 14)
		quarter(&s, 3, 7, 11, 15)
		quarter(&s, 0, 5, 10, 15)
		quarter(&s, 1, 6, 11, 12)
		quarter(&s, 2, 7, 8, 13)
		quarter(&s, 3, 4, 9, 14)
	}
	var out [64]byte
	for i := range s {
		binary.LittleEndian.PutUint32(out[4*i:], s[i]+in[i])
	}
	return out
}

// chachaXOR encrypts (or decrypts) in with the key stream that starts at
// block counter (RFC 8439 §2.4).
func chachaXOR(key, nonce []byte, counter uint32, in []byte) []byte {
	out := make([]byte, len(in))
	for off := 0; off < len(in); off += 64 {
		ks := chachaBlock(key, counter, nonce)
		counter++
		for i := off; i < len(in) && i < off+64; i++ {
			out[i] = in[i] ^ ks[i-off]
		}
	}
	return out
}

func leInt(b []byte) *big.Int {
	r := bytes.Clone(b)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return new(big.Int).SetBytes(r)
}

// poly1305 is the one-time authenticator of RFC 8439 §2.5.
func poly1305(key, msg []byte) []byte {
	rb := bytes.Clone(key[:16])
	rb[3] &= 15
	rb[7] &= 15
	rb[11] &= 15
	rb[15] &= 15
	rb[4] &= 252
	rb[8] &= 252
	rb[12] &= 252
	r, s := leInt(rb), leInt(key[16:32])
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	acc := new(big.Int)
	for off := 0; off < len(msg); off += 16 {
		blk := msg[off:min(off+16, len(msg))]
		n := leInt(append(bytes.Clone(blk), 1))
		acc.Add(acc, n)
		acc.Mul(acc, r)
		acc.Mod(acc, p)
	}
	acc.Add(acc, s)
	tag := make([]byte, 16)
	be := acc.Bytes()
	for i := 0; i < 16 && i < len(be); i++ {
		tag[i] = be[len(be)-1-i]
	}
	return tag
}

func pad16(n int) []byte { return make([]byte, (16-n%16)%16) }

// aeadSeal is AEAD_CHACHA20_POLY1305 (RFC 8439 §2.8): ciphertext | tag.
func aeadSeal(key, nonce, pt, ad []byte) []byte {
	otk := chachaBlock(key, 0, nonce)
	ct := chachaXOR(key, nonce, 1, pt)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[:8], uint64(len(ad)))
	binary.LittleEndian.PutUint64(lens[8:], uint64(len(ct)))
	m := bytes.Join([][]byte{ad, pad16(len(ad)), ct, pad16(len(ct)), lens[:]}, nil)
	return append(ct, poly1305(otk[:32], m)...)
}

// aeadSelfTest checks aeadSeal against the example of RFC 8439 §2.8.2.
func aeadSelfTest() {
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		must(err)
		return b
	}
	key := unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := unhex("070000004041424344454647")
	ad := unhex("50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	got := aeadSeal(key, nonce, pt, ad)
	if len(got) != len(pt)+16 ||
		!bytes.HasPrefix(got, unhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6")) ||
		!bytes.HasSuffix(got, unhex("1ae10b594f09e26a7e902ecbd0600691")) {
		panic("aeadSeal does not give the RFC 8439 §2.8.2 example")
	}
}

// aeadOpen is the other direction; false if the tag is wrong.
func aeadOpen(key, nonce, sealed, ad []byte) ([]byte, bool) {
	if len(sealed) < 16 {
		return nil, false
	}
	ct := sealed[:len(sealed)-16]
	pt := chachaXOR(key, nonce, 1, ct)
	if !bytes.Equal(aeadSeal(key, nonce, pt, ad), sealed) {
		return nil, false
	}
	return pt, true
}
