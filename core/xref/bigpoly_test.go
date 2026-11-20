// SPDX-License-Identifier: BSD-2-Clause

package xref

import "math/big"

// bigPoly1305 is a direct, slow transcription of RFC 8439 §2.5.1 using
// math/big, as an independent reference for the limb arithmetic.
func bigPoly1305(key *[32]byte, msg []byte) [16]byte {
	le := func(b []byte) *big.Int {
		r := make([]byte, len(b))
		for i := range b {
			r[len(b)-1-i] = b[i]
		}
		return new(big.Int).SetBytes(r)
	}
	rb := make([]byte, 16)
	copy(rb, key[:16])
	rb[3] &= 15
	rb[7] &= 15
	rb[11] &= 15
	rb[15] &= 15
	rb[4] &= 252
	rb[8] &= 252
	rb[12] &= 252
	r := le(rb)
	s := le(key[16:])
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	acc := new(big.Int)
	for i := 0; i < len(msg); i += 16 {
		blk := append([]byte{}, msg[i:min(i+16, len(msg))]...)
		blk = append(blk, 1)
		acc.Add(acc, le(blk))
		acc.Mul(acc, r)
		acc.Mod(acc, p)
	}
	acc.Add(acc, s)
	b := acc.Bytes() // big-endian
	var out [16]byte
	for i := 0; i < 16 && i < len(b); i++ {
		out[i] = b[len(b)-1-i]
	}
	return out
}
