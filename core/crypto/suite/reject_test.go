// SPDX-License-Identifier: BSD-2-Clause

package suite

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"
	"slices"
	"testing"
)

// What the suite must refuse, or answer with another key: inputs that are
// malformed in ways a round trip never shows. The primitives are the standard
// library's; these tests hold them, and the way the suite uses them, to the
// standards (FIPS 203, 204 and 186-5, SEC 1).

// ML-KEM rejects implicitly (FIPS 203, Algorithm 18): a ciphertext changed
// anywhere, up to its last byte, gives SHAKE256(z || c) in place of the
// shared secret, and no error.
func TestKEMImplicitRejection(t *testing.T) {
	for _, s := range suites() {
		t.Run(s.Name(), func(t *testing.T) {
			p := s.(hybrid).p
			key, err := s.KEM().GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			dk := key.(*hdk)
			_, ct, err := dk.EncapsulationKey().Encapsulate()
			if err != nil {
				t.Fatal(err)
			}
			z := dk.pq.Bytes()[32:]
			reject := func(ctPQ []byte) []byte {
				return sha3.SumSHAKE256(append(bytes.Clone(z), ctPQ...), 32)
			}
			ctPQ, ctDH := bytes.Clone(ct[:p.pq.ctSize]), ct[p.pq.ctSize:]
			for i := range ctPQ {
				ctPQ[i] ^= 1
				got, err := dk.pq.Decapsulate(ctPQ)
				if err != nil || !bytes.Equal(got, reject(ctPQ)) {
					t.Fatalf("ML-KEM ciphertext with byte %d changed was not rejected implicitly (%v)", i, err)
				}
				ctPQ[i] ^= 1
			}

			// The same through the hybrid.
			ctPQ[len(ctPQ)-1] ^= 1
			eph, err := p.dhCurve.NewPublicKey(ctDH)
			if err != nil {
				t.Fatal(err)
			}
			ssDH, err := dk.dh.ECDH(eph)
			if err != nil {
				t.Fatal(err)
			}
			want := combine(p, reject(ctPQ), ssDH, ctPQ, ctDH, dk.dh.PublicKey().Bytes())
			got, err := dk.Decapsulate(append(bytes.Clone(ctPQ), ctDH...))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("hybrid decapsulation of a changed ML-KEM ciphertext: %v", err)
			}
		})
	}
}

// ECDH on P-521 gives the x coordinate only, so a point and its negative
// lead to one secret. The shared key must still tell them apart, in the
// ciphertext and in the recipient's key.
func TestKEMBindsWholePoints(t *testing.T) {
	p := sx1.p
	key, err := sx1.KEM().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dk := key.(*hdk)
	ss, ct, err := dk.EncapsulationKey().Encapsulate()
	if err != nil {
		t.Fatal(err)
	}
	ctPQ, ctDH := ct[:p.pq.ctSize], ct[p.pq.ctSize:]
	secret := func(k *ecdh.PrivateKey, point []byte) []byte {
		pub, err := ecdh.P521().NewPublicKey(point)
		if err != nil {
			t.Fatal(err)
		}
		b, err := k.ECDH(pub)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	neg := negate(ctDH)
	if !bytes.Equal(secret(dk.dh, ctDH), secret(dk.dh, neg)) {
		t.Fatal("a point and its negative gave two secrets: this test tests nothing")
	}
	got, err := dk.Decapsulate(append(bytes.Clone(ctPQ), neg...))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, ss) {
		t.Error("the negated ephemeral point gave the same shared key")
	}

	// The scalar n-d belongs to the negated public key.
	order := elliptic.P521().Params().N
	d := new(big.Int).SetBytes(dk.dh.Bytes())
	other := append(bytes.Clone(dk.pq.Bytes()), d.Sub(order, d).FillBytes(make([]byte, 66))...)
	key2, err := sx1.KEM().NewDecapsulationKey(other)
	if err != nil {
		t.Fatal(err)
	}
	dk2 := key2.(*hdk)
	if !bytes.Equal(dk2.dh.PublicKey().Bytes(), negate(dk.dh.PublicKey().Bytes())) ||
		!bytes.Equal(secret(dk.dh, ctDH), secret(dk2.dh, ctDH)) {
		t.Fatal("not the negated key: this test tests nothing")
	}
	got, err = dk2.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, ss) {
		t.Error("the key with the negated ECDH half gave the same shared key")
	}
}

// negate returns the encoding of -P for the uncompressed P-521 point P.
func negate(point []byte) []byte {
	out := bytes.Clone(point)
	y := new(big.Int).SetBytes(point[67:])
	y.Sub(elliptic.P521().Params().P, y).FillBytes(out[67:])
	return out
}

// badPoints are encodings of the length of an uncompressed P-521 point, made
// from a valid one, that are not the encoding of a point.
func badPoints(valid []byte) map[string][]byte {
	field := elliptic.P521().Params().P
	with := func(change func(b []byte)) []byte {
		b := bytes.Clone(valid)
		change(b)
		return b
	}
	// unreduced adds p to a coordinate: the same field element, written
	// another way.
	unreduced := func(c []byte) {
		v := new(big.Int).SetBytes(c)
		v.Add(v, field).FillBytes(c)
	}
	return map[string][]byte{
		"not on the curve":   with(func(b []byte) { b[len(b)-1] ^= 1 }),
		"x not reduced":      with(func(b []byte) { unreduced(b[1:67]) }),
		"y not reduced":      with(func(b []byte) { unreduced(b[67:]) }),
		"the origin":         with(func(b []byte) { clear(b[1:]) }),
		"all zero":           make([]byte, len(valid)),
		"infinity, padded":   with(func(b []byte) { b[0] = 0 }),
		"compressed, padded": with(func(b []byte) { b[0] = 2 + b[len(b)-1]&1; clear(b[67:]) }),
		"hybrid form":        with(func(b []byte) { b[0] = 6 + b[len(b)-1]&1 }),
	}
}

func TestMalformedKeysRejected(t *testing.T) {
	kem, sig := sx1.KEM(), sx1.Signature()
	dk, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ek := dk.EncapsulationKey().Bytes()
	_, ct, err := dk.EncapsulationKey().Encapsulate()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := sig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := sk.Public().Bytes()

	pq := sx1.p.pq.ekSize
	for name, bad := range badPoints(ek[pq:]) {
		if _, err := kem.NewEncapsulationKey(slices.Concat(ek[:pq], bad)); !errors.Is(err, ErrMalformed) {
			t.Errorf("encapsulation key, %s: %v", name, err)
		}
	}
	for name, bad := range badPoints(ct[pq:]) {
		if _, err := dk.Decapsulate(slices.Concat(ct[:pq], bad)); !errors.Is(err, ErrDecapsulate) {
			t.Errorf("ciphertext, %s: %v", name, err)
		}
	}
	for name, bad := range badPoints(pub[:133]) {
		if _, err := sig.NewPublicKey(slices.Concat(bad, pub[133:])); !errors.Is(err, ErrMalformed) {
			t.Errorf("signature key, %s: %v", name, err)
		}
	}

	// ML-KEM coefficients are 12 bits each and must be below q = 3329
	// (FIPS 203, section 7.2): the first and the last of the key, at q and
	// at the most 12 bits hold.
	for _, v := range []uint16{3329, 4095} {
		first, last := bytes.Clone(ek), bytes.Clone(ek)
		first[0], first[1] = byte(v), first[1]&0xf0|byte(v>>8)
		last[1534], last[1535] = last[1534]&0x0f|byte(v<<4), byte(v>>4)
		for _, bad := range [][]byte{first, last} {
			if _, err := kem.NewEncapsulationKey(bad); !errors.Is(err, ErrMalformed) {
				t.Errorf("encapsulation key with a coefficient of %d: %v", v, err)
			}
		}
	}

	// Private scalars are in [1, n-1].
	order := elliptic.P521().Params().N
	for name, d := range map[string]*big.Int{
		"0":       new(big.Int),
		"n":       order,
		"n+1":     new(big.Int).Add(order, big.NewInt(1)),
		"2^528-1": new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 528), big.NewInt(1)),
	} {
		scalar := d.FillBytes(make([]byte, 66))
		if _, err := kem.NewDecapsulationKey(slices.Concat(dk.Bytes()[:pqSeedSize], scalar)); !errors.Is(err, ErrMalformed) {
			t.Errorf("decapsulation key with the scalar %s: %v", name, err)
		}
		if _, err := sig.NewPrivateKey(slices.Concat(scalar, sk.Bytes()[66:])); !errors.Is(err, ErrMalformed) {
			t.Errorf("signing key with the scalar %s: %v", name, err)
		}
	}
}

// Each case has one half as the signer made it and the other changed.
func TestMalformedSignaturesRejected(t *testing.T) {
	sk, err := sx1.Signature().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.Public().(*hpub)
	msg := []byte("a network map")
	order := elliptic.P521().Params().N

	// A signature whose hints leave a slot free and that has a polynomial
	// with two hints or more, to have something to change below: nearly
	// every one is.
	var ec, pq []byte
	var hints [][]byte
	for {
		sg, err := sk.Sign("map", msg)
		if err != nil {
			t.Fatal(err)
		}
		n := int(binary.BigEndian.Uint16(sg))
		ec, pq = sg[2:2+n], sg[2+n:]
		hints = readHints(pq)
		if len(slices.Concat(hints...)) < hintSlots && slices.ContainsFunc(hints, func(h []byte) bool { return len(h) > 1 }) {
			break
		}
	}
	check := func(name string, ec, pq []byte, want bool) {
		t.Helper()
		sg := binary.BigEndian.AppendUint16(nil, uint16(len(ec)))
		if ok := pk.Verify("map", msg, slices.Concat(sg, ec, pq)) == nil; ok != want {
			t.Errorf("%s: verified is %v, want %v", name, ok, want)
		}
	}
	check("unchanged", ec, pq, true)
	check("hints written again", ec, withHints(pq, hints), true)

	// ECDSA: r and s are in [1, n-1], in DER.
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(ec, &rs); err != nil {
		t.Fatal(err)
	}
	der := func(vals ...*big.Int) []byte {
		b, err := asn1.Marshal(vals)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	zero, one := new(big.Int), big.NewInt(1)
	plusN := func(v *big.Int) *big.Int { return new(big.Int).Add(v, order) }
	if !bytes.Equal(der(rs.R, rs.S), ec) {
		t.Fatal("not the encoding the signer uses")
	}
	check("no ECDSA half", nil, pq, false)
	check("an empty sequence", der(), pq, false)
	check("r alone", der(rs.R), pq, false)
	check("a third number", der(rs.R, rs.S, one), pq, false)
	check("r = s = 0", der(zero, zero), pq, false)
	check("r = 0", der(zero, rs.S), pq, false)
	check("s = 0", der(rs.R, zero), pq, false)
	check("r = s = n", der(order, order), pq, false)
	check("s = n", der(rs.R, order), pq, false)
	check("r + n", der(plusN(rs.R), rs.S), pq, false)
	check("s + n", der(rs.R, plusN(rs.S)), pq, false)
	check("-r", der(new(big.Int).Neg(rs.R), rs.S), pq, false)
	check("-s", der(rs.R, new(big.Int).Neg(rs.S)), pq, false)
	check("a byte after the sequence", append(bytes.Clone(ec), 0), pq, false)
	// The sequence is longer than 127 bytes, so it starts with 30 81 and its
	// length.
	check("a length in more bytes than it needs", slices.Concat([]byte{0x30, 0x82, 0}, ec[2:]), pq, false)
	check("an indefinite length", slices.Concat([]byte{0x30, 0x80}, ec[3:], []byte{0, 0}), pq, false)

	// ML-DSA: the hints of each polynomial go up strictly, and slots that
	// hold none are zero (FIPS 204, Algorithm 21). Anything else would be
	// a second encoding of the same signature.
	check("no ML-DSA half", ec, nil, false)
	check("an ML-DSA half of zeros", ec, make([]byte, len(pq)), false)
	many := slices.IndexFunc(hints, func(h []byte) bool { return len(h) > 1 })
	repeated := slices.Clone(hints)
	repeated[many] = slices.Insert(bytes.Clone(hints[many]), 0, hints[many][0])
	check("a hint twice", ec, withHints(pq, repeated), false)
	swapped := slices.Clone(hints)
	swapped[many] = bytes.Clone(hints[many])
	slices.Reverse(swapped[many])
	check("hints in another order", ec, withHints(pq, swapped), false)
	spare := bytes.Clone(pq)
	spare[len(spare)-hintPolys-1] = 1
	check("a free slot that is not zero", ec, spare, false)
	over := bytes.Clone(pq)
	over[len(over)-1] = hintSlots + 1
	check("more hints than there are slots", ec, over, false)
	back := bytes.Clone(pq)
	back[len(back)-2] = back[len(back)-1] + 1
	check("a count that goes down", ec, back, false)
}

// The hints at the end of an ML-DSA-87 signature: one byte per hint in
// hintSlots slots, then for each of hintPolys polynomials the number of slots
// used up to and with it.
const hintSlots, hintPolys = 75, 8

func readHints(sig []byte) [][]byte {
	y := sig[len(sig)-hintSlots-hintPolys:]
	out := make([][]byte, hintPolys)
	from := 0
	for i := range out {
		to := int(y[hintSlots+i])
		out[i] = bytes.Clone(y[from:to])
		from = to
	}
	return out
}

func withHints(sig []byte, hints [][]byte) []byte {
	y := make([]byte, 0, hintSlots+hintPolys)
	var counts []byte
	for _, h := range hints {
		y = append(y, h...)
		counts = append(counts, byte(len(y)))
	}
	y = append(y[:hintSlots], counts...)
	return append(bytes.Clone(sig[:mldsa.MLDSA87SignatureSize-len(y)]), y...)
}
