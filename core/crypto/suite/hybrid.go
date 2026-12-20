// SPDX-License-Identifier: BSD-2-Clause

package suite

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/binary"
	"hash"
	"math/big"
)

// params describes a hybrid suite. sx1 is the only production instance; tests
// build others from the same parts to show that callers don't depend on one.
type params struct {
	id   ID
	name string

	// KEM: ECDH on dhCurve + ML-KEM.
	dhCurve ecdh.Curve
	pq      pqKEM

	// Signature: ECDSA on sigCurve with sigHash + ML-DSA.
	sigCurve elliptic.Curve
	sigHash  func() hash.Hash
	mldsa    mldsa.Parameters

	aead    func(key []byte) (cipher.AEAD, error)
	aeadKey int
	kdfHash func() hash.Hash
}

// pqKEM abstracts the two ML-KEM parameter sets of crypto/mlkem.
type pqKEM struct {
	ekSize, ctSize int
	generate       func() (pqDK, error)
	fromSeed       func(seed []byte) (pqDK, error)
	parseEK        func(b []byte) (pqEK, error)
}

type pqEK interface {
	Bytes() []byte
	Encapsulate() (sharedKey, ciphertext []byte)
}

type pqDK interface {
	Bytes() []byte
	Decapsulate(ciphertext []byte) ([]byte, error)
	ek() pqEK
}

type dk1024 struct{ *mlkem.DecapsulationKey1024 }

func (d dk1024) ek() pqEK { return d.EncapsulationKey() }

type dk768 struct{ *mlkem.DecapsulationKey768 }

func (d dk768) ek() pqEK { return d.EncapsulationKey() }

var mlkem1024 = pqKEM{
	ekSize: mlkem.EncapsulationKeySize1024,
	ctSize: mlkem.CiphertextSize1024,
	generate: func() (pqDK, error) {
		k, err := mlkem.GenerateKey1024()
		return dk1024{k}, err
	},
	fromSeed: func(seed []byte) (pqDK, error) {
		k, err := mlkem.NewDecapsulationKey1024(seed)
		return dk1024{k}, err
	},
	parseEK: func(b []byte) (pqEK, error) { return mlkem.NewEncapsulationKey1024(b) },
}

var mlkem768 = pqKEM{
	ekSize: mlkem.EncapsulationKeySize768,
	ctSize: mlkem.CiphertextSize768,
	generate: func() (pqDK, error) {
		k, err := mlkem.GenerateKey768()
		return dk768{k}, err
	},
	fromSeed: func(seed []byte) (pqDK, error) {
		k, err := mlkem.NewDecapsulationKey768(seed)
		return dk768{k}, err
	},
	parseEK: func(b []byte) (pqEK, error) { return mlkem.NewEncapsulationKey768(b) },
}

type hybrid struct{ p *params }

func (h hybrid) ID() ID                                  { return h.p.id }
func (h hybrid) Name() string                            { return h.p.name }
func (h hybrid) KEM() KEM                                { return hkem{h.p} }
func (h hybrid) Signature() Signature                    { return hsig{h.p, "sig"} }
func (h hybrid) RootSignature() Signature                { return rsig{hsig{h.p, "rootsig"}} }
func (h hybrid) AEADKeySize() int                        { return h.p.aeadKey }
func (h hybrid) NewAEAD(key []byte) (cipher.AEAD, error) { return h.p.aead(key) }

func (h hybrid) KDF(secret, salt []byte, info string, n int) ([]byte, error) {
	return hkdf.Key(h.p.kdfHash, secret, salt, h.p.name+" "+info, n)
}

func (h hybrid) Hash(label string, parts ...[]byte) []byte {
	return lpHash(h.p.kdfHash(), h.p.name+" "+label, parts...)
}

// lpHash hashes a label and each part with a 4-byte length prefix, so no two
// different part lists hash the same input.
func lpHash(d hash.Hash, label string, parts ...[]byte) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(label)))
	d.Write(l[:])
	d.Write([]byte(label))
	for _, b := range parts {
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		d.Write(l[:])
		d.Write(b)
	}
	return d.Sum(nil)
}

// ---------------------------------------------------------------- KEM

// Encodings:
//
//	encapsulation key  = ML-KEM ek || ECDH public key (uncompressed point)
//	decapsulation key  = ML-KEM seed (64) || ECDH private scalar
//	ciphertext         = ML-KEM ct || ephemeral ECDH public key
//	shared key         = 32 bytes of Hash("kem", ss_pq, ss_dh, ct_pq, ct_dh, pk_dh)
//
// The combiner hashes both shared secrets with the classical ciphertext and
// public key (as X-Wing does: ML-KEM's own secret already binds its
// ciphertext; the ECDH secret alone does not bind the ephemeral key) and the
// ML-KEM ciphertext as well, so recovering the shared key needs both halves.

const pqSeedSize = 64

type hkem struct{ p *params }

func (k hkem) EncapsulationKeySize() int { return k.p.pq.ekSize + dhPointSize(k.p.dhCurve) }
func (k hkem) CiphertextSize() int       { return k.p.pq.ctSize + dhPointSize(k.p.dhCurve) }
func (k hkem) SharedKeySize() int        { return 32 }

func (k hkem) GenerateKey() (DecapsulationKey, error) {
	pq, err := k.p.pq.generate()
	if err != nil {
		return nil, err
	}
	dh, err := k.p.dhCurve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &hdk{p: k.p, pq: pq, dh: dh}, nil
}

func (k hkem) NewDecapsulationKey(b []byte) (DecapsulationKey, error) {
	if len(b) != pqSeedSize+dhScalarSize(k.p.dhCurve) {
		return nil, ErrMalformed
	}
	pq, err := k.p.pq.fromSeed(b[:pqSeedSize])
	if err != nil {
		return nil, ErrMalformed
	}
	dh, err := k.p.dhCurve.NewPrivateKey(b[pqSeedSize:])
	if err != nil {
		return nil, ErrMalformed
	}
	return &hdk{p: k.p, pq: pq, dh: dh}, nil
}

func (k hkem) NewEncapsulationKey(b []byte) (EncapsulationKey, error) {
	if len(b) != k.EncapsulationKeySize() {
		return nil, ErrMalformed
	}
	pq, err := k.p.pq.parseEK(b[:k.p.pq.ekSize])
	if err != nil {
		return nil, ErrMalformed
	}
	dh, err := k.p.dhCurve.NewPublicKey(b[k.p.pq.ekSize:])
	if err != nil {
		return nil, ErrMalformed
	}
	return &hek{p: k.p, pq: pq, dh: dh, raw: bytes.Clone(b)}, nil
}

type hek struct {
	p   *params
	pq  pqEK
	dh  *ecdh.PublicKey
	raw []byte
}

func (e *hek) Suite() ID     { return e.p.id }
func (e *hek) Bytes() []byte { return bytes.Clone(e.raw) }

func (e *hek) Encapsulate() ([]byte, []byte, error) {
	eph, err := e.p.dhCurve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ssPQ, ctPQ := e.pq.Encapsulate()
	return e.encapsulateWith(ssPQ, ctPQ, eph)
}

// encapsulateWith finishes an encapsulation from a given ML-KEM result and
// ephemeral ECDH key (tests use it with fixed randomness).
func (e *hek) encapsulateWith(ssPQ, ctPQ []byte, eph *ecdh.PrivateKey) ([]byte, []byte, error) {
	ssDH, err := eph.ECDH(e.dh)
	if err != nil {
		return nil, nil, err
	}
	ctDH := eph.PublicKey().Bytes()
	ss := combine(e.p, ssPQ, ssDH, ctPQ, ctDH, e.dh.Bytes())
	clear(ssPQ)
	clear(ssDH)
	return ss, append(bytes.Clone(ctPQ), ctDH...), nil
}

type hdk struct {
	p  *params
	pq pqDK
	dh *ecdh.PrivateKey
}

func (d *hdk) Suite() ID { return d.p.id }

func (d *hdk) Bytes() []byte {
	return append(bytes.Clone(d.pq.Bytes()), d.dh.Bytes()...)
}

func (d *hdk) EncapsulationKey() EncapsulationKey {
	pq := d.pq.ek()
	raw := append(bytes.Clone(pq.Bytes()), d.dh.PublicKey().Bytes()...)
	return &hek{p: d.p, pq: pq, dh: d.dh.PublicKey(), raw: raw}
}

func (d *hdk) Decapsulate(ct []byte) ([]byte, error) {
	k := hkem{d.p}
	if len(ct) != k.CiphertextSize() {
		return nil, ErrDecapsulate
	}
	ctPQ, ctDH := ct[:d.p.pq.ctSize], ct[d.p.pq.ctSize:]
	ssPQ, err := d.pq.Decapsulate(ctPQ)
	if err != nil {
		return nil, ErrDecapsulate
	}
	defer clear(ssPQ)
	eph, err := d.p.dhCurve.NewPublicKey(ctDH)
	if err != nil {
		return nil, ErrDecapsulate
	}
	ssDH, err := d.dh.ECDH(eph)
	if err != nil {
		return nil, ErrDecapsulate
	}
	defer clear(ssDH)
	return combine(d.p, ssPQ, ssDH, ctPQ, ctDH, d.dh.PublicKey().Bytes()), nil
}

func combine(p *params, ssPQ, ssDH, ctPQ, ctDH, pkDH []byte) []byte {
	return lpHash(p.kdfHash(), p.name+" kem", ssPQ, ssDH, ctPQ, ctDH, pkDH)[:32]
}

// ---------------------------------------------------------------- signature

// Encodings:
//
//	public key  = ECDSA public key (uncompressed point) || ML-DSA public key
//	private key = ECDSA private scalar || ML-DSA seed (32)
//	signature   = len(ecdsa sig) (2 bytes) || ECDSA sig (ASN.1) || ML-DSA sig
//
// Both halves sign the same domain-separated message:
//
//	m = Hash("sig", context, message)   ("rootsig" for root signatures)
//
// ECDSA signs m directly (it is already a digest of the suite's hash); ML-DSA
// signs m with the context string as its FIPS 204 context. Verification needs
// both.

type hsig struct {
	p     *params
	label string // separates everyday and root signatures
}

func (s hsig) PublicKeySize() int {
	return ecPointSize(s.p.sigCurve) + mldsaPubSize(s.p.mldsa)
}

func (s hsig) MaxSignatureSize() int {
	// ASN.1 ECDSA: SEQUENCE of two INTEGERs of up to scalar size + 1 each.
	n := ecScalarSize(s.p.sigCurve) + 1
	ecMax := 2 + 3 + 2*(2+n)
	return 2 + ecMax + s.p.mldsa.SignatureSize()
}

func (s hsig) GenerateKey() (PrivateKey, error) {
	ec, err := ecdsa.GenerateKey(s.p.sigCurve, rand.Reader)
	if err != nil {
		return nil, err
	}
	pq, err := mldsa.GenerateKey(s.p.mldsa)
	if err != nil {
		return nil, err
	}
	return &hpriv{p: s.p, label: s.label, ec: ec, pq: pq}, nil
}

func (s hsig) NewPrivateKey(b []byte) (PrivateKey, error) {
	n := ecScalarSize(s.p.sigCurve)
	if len(b) != n+mldsa.PrivateKeySize {
		return nil, ErrMalformed
	}
	ec, err := ecdsa.ParseRawPrivateKey(s.p.sigCurve, b[:n])
	if err != nil {
		return nil, ErrMalformed
	}
	pq, err := mldsa.NewPrivateKey(s.p.mldsa, b[n:])
	if err != nil {
		return nil, ErrMalformed
	}
	return &hpriv{p: s.p, label: s.label, ec: ec, pq: pq}, nil
}

func (s hsig) NewPublicKey(b []byte) (PublicKey, error) {
	if len(b) != s.PublicKeySize() {
		return nil, ErrMalformed
	}
	n := ecPointSize(s.p.sigCurve)
	ec, err := ecdsa.ParseUncompressedPublicKey(s.p.sigCurve, b[:n])
	if err != nil {
		return nil, ErrMalformed
	}
	pq, err := mldsa.NewPublicKey(s.p.mldsa, b[n:])
	if err != nil {
		return nil, ErrMalformed
	}
	return &hpub{p: s.p, label: s.label, ec: ec, pq: pq, raw: bytes.Clone(b)}, nil
}

type hpriv struct {
	p     *params
	label string
	ec    *ecdsa.PrivateKey
	pq    *mldsa.PrivateKey
}

func (k *hpriv) Suite() ID { return k.p.id }

func (k *hpriv) Bytes() []byte {
	ec, err := k.ec.Bytes()
	if err != nil {
		panic(err) // only for keys on curves crypto/ecdsa doesn't support
	}
	return append(ec, k.pq.Bytes()...)
}

func (k *hpriv) Public() PublicKey {
	ec := &k.ec.PublicKey
	pq := k.pq.PublicKey()
	ecb, err := ec.Bytes()
	if err != nil {
		panic(err)
	}
	return &hpub{p: k.p, label: k.label, ec: ec, pq: pq, raw: append(ecb, pq.Bytes()...)}
}

func (k *hpriv) Sign(context string, message []byte) ([]byte, error) {
	if len(context) > 255 {
		return nil, ErrContext
	}
	m := sigDigest(k.p, k.label, context, message)
	ecSig, err := ecdsa.SignASN1(rand.Reader, k.ec, m)
	if err != nil {
		return nil, err
	}
	if ecSig, err = lowS(ecSig, k.ec.Curve.Params().N); err != nil {
		return nil, err
	}
	pqSig, err := k.pq.Sign(nil, m, &mldsa.Options{Context: context})
	if err != nil {
		return nil, err
	}
	out := make([]byte, 2, 2+len(ecSig)+len(pqSig))
	binary.BigEndian.PutUint16(out, uint16(len(ecSig)))
	out = append(out, ecSig...)
	return append(out, pqSig...), nil
}

// lowS returns an ECDSA signature with s in the lower half of the group
// order. (r, s) and (r, n-s) both verify, so of each signature there is a
// second one anybody can make; signing only the lower one leaves no choice
// to the signer. Verify still takes either, as signers before this did not.
func lowS(sig []byte, n *big.Int) ([]byte, error) {
	var rs struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(sig, &rs); err != nil || len(rest) != 0 {
		return nil, ErrMalformed
	}
	if rs.S.Cmp(new(big.Int).Rsh(n, 1)) <= 0 {
		return sig, nil
	}
	rs.S.Sub(n, rs.S)
	return asn1.Marshal(rs)
}

type hpub struct {
	p     *params
	label string
	ec    *ecdsa.PublicKey
	pq    *mldsa.PublicKey
	raw   []byte
}

func (k *hpub) Suite() ID     { return k.p.id }
func (k *hpub) Bytes() []byte { return bytes.Clone(k.raw) }

func (k *hpub) Equal(o PublicKey) bool {
	x, ok := o.(*hpub)
	return ok && x.p.id == k.p.id && x.label == k.label && subtle.ConstantTimeCompare(x.raw, k.raw) == 1
}

func (k *hpub) Verify(context string, message, sig []byte) error {
	if len(context) > 255 {
		return ErrContext
	}
	if len(sig) < 2 {
		return ErrVerify
	}
	n := int(binary.BigEndian.Uint16(sig))
	if len(sig) != 2+n+k.p.mldsa.SignatureSize() {
		return ErrVerify
	}
	m := sigDigest(k.p, k.label, context, message)
	ecOK := ecdsa.VerifyASN1(k.ec, m, sig[2:2+n])
	pqErr := mldsa.Verify(k.pq, m, sig[2+n:], &mldsa.Options{Context: context})
	if !ecOK || pqErr != nil {
		return ErrVerify
	}
	return nil
}

func sigDigest(p *params, label, context string, message []byte) []byte {
	return lpHash(p.sigHash(), p.name+" "+label, []byte(context), message)
}

// ---------------------------------------------------------------- sizes

func ecScalarSize(c elliptic.Curve) int { return (c.Params().N.BitLen() + 7) / 8 }
func ecPointSize(c elliptic.Curve) int  { return 1 + 2*((c.Params().BitSize+7)/8) }

func mldsaPubSize(p mldsa.Parameters) int { return p.PublicKeySize() }

func dhScalarSize(c ecdh.Curve) int {
	switch c {
	case ecdh.X25519():
		return 32
	case ecdh.P256():
		return 32
	case ecdh.P384():
		return 48
	case ecdh.P521():
		return 66
	}
	panic("suite: unsupported ECDH curve")
}

func dhPointSize(c ecdh.Curve) int {
	switch c {
	case ecdh.X25519():
		return 32
	case ecdh.P256():
		return 65
	case ecdh.P384():
		return 97
	case ecdh.P521():
		return 133
	}
	panic("suite: unsupported ECDH curve")
}
