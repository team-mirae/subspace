// SPDX-License-Identifier: BSD-2-Clause

package reference

import (
	"bytes"
	"encoding/binary"
)

// Seal is ChaCha20-Poly1305 encryption (RFC 8439 §2.8). It returns a new
// slice: the ciphertext and the tag.
func Seal(key *[32]byte, nonce *[12]byte, msg, ad []byte) []byte {
	c := NewCipher(key, nonce)
	var block [64]byte
	c.XORKeyStream(block[:], block[:])
	out := make([]byte, len(msg), len(msg)+16)
	c.XORKeyStream(out, msg)
	tag := aeadTag((*[32]byte)(block[:32]), ad, out)
	return append(out, tag[:]...)
}

// Open undoes Seal, and reports whether the tag is right.
func Open(key *[32]byte, nonce *[12]byte, sealed, ad []byte) ([]byte, bool) {
	if len(sealed) < 16 {
		return nil, false
	}
	ct, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	c := NewCipher(key, nonce)
	var block [64]byte
	c.XORKeyStream(block[:], block[:])
	if want := aeadTag((*[32]byte)(block[:32]), ad, ct); !bytes.Equal(want[:], tag) {
		return nil, false
	}
	out := make([]byte, len(ct))
	c.XORKeyStream(out, ct)
	return out, true
}

func aeadTag(key *[32]byte, ad, ct []byte) [16]byte {
	var pad [16]byte
	m := NewMAC(key)
	m.Write(ad)
	m.Write(pad[:-len(ad)&15])
	m.Write(ct)
	m.Write(pad[:-len(ct)&15])
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(ad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	m.Write(lens[:])
	return m.Sum()
}
