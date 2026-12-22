// SPDX-License-Identifier: BSD-2-Clause

// Package slhdsa implements SLH-DSA-SHAKE-256s, the stateless hash-based
// signature of FIPS 205, at its highest security category (5).
//
// It is here because the Go standard library has no SLH-DSA, and because it is
// the one post-quantum signature whose security rests on nothing but the hash
// function: ML-KEM and ML-DSA are both lattice schemes, so a break in lattice
// cryptography would take both. core/crypto/suite uses it as a third signature
// on long-lived keys (root CA, release key, master identity).
//
// Signatures are 29,792 bytes and signing takes seconds (each signature is
// computed twice, see sign): it is for keys that sign rarely. Checked against NIST's ACVP vectors (testdata/).
//
// The algorithm and function names follow FIPS 205 so the code can be read
// against it section by section.
package slhdsa

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// SLH-DSA-SHAKE-256s parameters (FIPS 205, Table 2).
const (
	n    = 32 // security parameter, bytes
	h    = 64 // total hypertree height
	d    = 8  // hypertree layers
	hp   = 8  // h' = h/d, XMSS tree height
	a    = 14 // FORS tree height
	k    = 22 // FORS trees
	lgw  = 4  // log2(w)
	w    = 16 // Winternitz parameter
	m    = 47 // message digest bytes
	len1 = 64 // 8n / lg_w
	len2 = 3
	wlen = len1 + len2 // WOTS+ chains

	// PublicKeySize is the size of an encoded public key.
	PublicKeySize = 2 * n
	// PrivateKeySize is the size of an encoded private key.
	PrivateKeySize = 4 * n
	// SeedSize is the size of each of the three key-generation seeds.
	SeedSize = n
	// SignatureSize is the size of a signature.
	SignatureSize = n + k*(1+a)*n + (h+d*wlen)*n // 29792

	forsSigSize = k * (1 + a) * n
	xmssSigSize = (wlen + hp) * n
)

// Errors.
var (
	ErrKey     = errors.New("slhdsa: malformed key")
	ErrContext = errors.New("slhdsa: context longer than 255 bytes")
	ErrFault   = errors.New("slhdsa: two computations of one signature differ")
)

// PrivateKey is an SLH-DSA private key: SK.seed || SK.prf || PK.seed || PK.root.
type PrivateKey struct {
	skSeed, skPRF, pkSeed, pkRoot [n]byte
}

// PublicKey is an SLH-DSA public key: PK.seed || PK.root.
type PublicKey struct {
	pkSeed, pkRoot [n]byte
}

// GenerateKey returns a new random key (FIPS 205 Algorithm 21).
func GenerateKey() (*PrivateKey, error) {
	var s [3 * n]byte
	defer clear(s[:])
	if _, err := rand.Read(s[:]); err != nil {
		return nil, err
	}
	return NewKeyFromSeeds(s[:n], s[n:2*n], s[2*n:])
}

// NewKeyFromSeeds derives a key from its three seeds (FIPS 205 Algorithm 18,
// slh_keygen_internal).
func NewKeyFromSeeds(skSeed, skPRF, pkSeed []byte) (*PrivateKey, error) {
	if len(skSeed) != n || len(skPRF) != n || len(pkSeed) != n {
		return nil, ErrKey
	}
	sk := &PrivateKey{}
	copy(sk.skSeed[:], skSeed)
	copy(sk.skPRF[:], skPRF)
	copy(sk.pkSeed[:], pkSeed)
	c := newCtx(sk.pkSeed[:], sk.skSeed[:])
	var adrs address
	adrs.setLayer(d - 1)
	copy(sk.pkRoot[:], c.xmssNode(0, hp, &adrs))
	return sk, nil
}

// NewPrivateKey parses an encoded private key and checks that its public
// half matches its seeds.
func NewPrivateKey(b []byte) (*PrivateKey, error) {
	if len(b) != PrivateKeySize {
		return nil, ErrKey
	}
	sk, err := NewKeyFromSeeds(b[:n], b[n:2*n], b[2*n:3*n])
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(sk.pkRoot[:], b[3*n:]) != 1 {
		return nil, ErrKey
	}
	return sk, nil
}

// NewPublicKey parses an encoded public key.
func NewPublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, ErrKey
	}
	pk := &PublicKey{}
	copy(pk.pkSeed[:], b[:n])
	copy(pk.pkRoot[:], b[n:])
	return pk, nil
}

// Bytes is the private encoding.
func (sk *PrivateKey) Bytes() []byte {
	out := make([]byte, 0, PrivateKeySize)
	out = append(out, sk.skSeed[:]...)
	out = append(out, sk.skPRF[:]...)
	out = append(out, sk.pkSeed[:]...)
	return append(out, sk.pkRoot[:]...)
}

// PublicKey returns the public half.
func (sk *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{pkSeed: sk.pkSeed, pkRoot: sk.pkRoot}
}

// Bytes is the public encoding.
func (pk *PublicKey) Bytes() []byte {
	return append(append(make([]byte, 0, PublicKeySize), pk.pkSeed[:]...), pk.pkRoot[:]...)
}

// Equal reports whether two public keys are the same.
func (pk *PublicKey) Equal(o *PublicKey) bool {
	return subtle.ConstantTimeCompare(pk.Bytes(), o.Bytes()) == 1
}

// Sign signs message under context (FIPS 205 Algorithm 22, pure SLH-DSA),
// hedged with fresh randomness.
func (sk *PrivateKey) Sign(message []byte, context string) ([]byte, error) {
	var r [n]byte
	if _, err := rand.Read(r[:]); err != nil {
		return nil, err
	}
	return sk.sign(message, context, r[:])
}

// SignDeterministic signs without fresh randomness (opt_rand = PK.seed).
func (sk *PrivateKey) SignDeterministic(message []byte, context string) ([]byte, error) {
	return sk.sign(message, context, nil)
}

// signOnce computes one signature (tests put a faulty computation in its place).
var signOnce = (*PrivateKey).signInternal

// sign computes the signature twice and gives it out only if both are the
// same. After a computing error in one of the lower trees (a flipped bit,
// say), a one-time key signs another value than in every other signature, which
// it must never do. The result verifies all the same, because a verifier
// computes with the values it is given, so verifying it here would not tell
// (FIPS 205 §3.2; the security considerations of RFC 9814 and RFC 9909).
func (sk *PrivateKey) sign(message []byte, context string, addrnd []byte) ([]byte, error) {
	mp, err := externalMessage(message, context)
	if err != nil {
		return nil, err
	}
	sig, again := signOnce(sk, mp, addrnd), signOnce(sk, mp, addrnd)
	if subtle.ConstantTimeCompare(sig, again) != 1 {
		clear(sig)
		clear(again)
		return nil, ErrFault
	}
	return sig, nil
}

// Verify checks a signature on message under context (FIPS 205 Algorithm 24).
func (pk *PublicKey) Verify(message []byte, context string, sig []byte) bool {
	mp, err := externalMessage(message, context)
	if err != nil {
		return false
	}
	return pk.verifyInternal(mp, sig)
}

// externalMessage is M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M.
func externalMessage(message []byte, context string) ([]byte, error) {
	if len(context) > 255 {
		return nil, ErrContext
	}
	mp := make([]byte, 0, 2+len(context)+len(message))
	mp = append(mp, 0, byte(len(context)))
	mp = append(mp, context...)
	return append(mp, message...), nil
}

// signInternal is slh_sign_internal (Algorithm 19). addrnd nil means
// deterministic (opt_rand = PK.seed).
func (sk *PrivateKey) signInternal(msg, addrnd []byte) []byte {
	c := newCtx(sk.pkSeed[:], sk.skSeed[:])
	optRand := addrnd
	if optRand == nil {
		optRand = sk.pkSeed[:]
	}
	sig := make([]byte, 0, SignatureSize)
	r := c.prfMsg(sk.skPRF[:], optRand, msg)
	sig = append(sig, r...)
	digest := c.hMsg(r, sk.pkRoot[:], msg)
	md, idxTree, idxLeaf := splitDigest(digest)

	var adrs address
	adrs.setTree(idxTree)
	adrs.setTypeAndClear(forsTree)
	adrs.setKeyPair(idxLeaf)
	sigFors := c.forsSign(md, &adrs)
	sig = append(sig, sigFors...)
	pkFors := c.forsPKFromSig(sigFors, md, &adrs)
	return append(sig, c.htSign(pkFors, idxTree, idxLeaf)...)
}

// verifyInternal is slh_verify_internal (Algorithm 20).
func (pk *PublicKey) verifyInternal(msg, sig []byte) bool {
	if len(sig) != SignatureSize {
		return false
	}
	c := newCtx(pk.pkSeed[:], nil)
	r := sig[:n]
	sigFors := sig[n : n+forsSigSize]
	sigHT := sig[n+forsSigSize:]
	digest := c.hMsg(r, pk.pkRoot[:], msg)
	md, idxTree, idxLeaf := splitDigest(digest)

	var adrs address
	adrs.setTree(idxTree)
	adrs.setTypeAndClear(forsTree)
	adrs.setKeyPair(idxLeaf)
	pkFors := c.forsPKFromSig(sigFors, md, &adrs)
	return c.htVerify(pkFors, sigHT, idxTree, idxLeaf, pk.pkRoot[:])
}

// splitDigest takes md, idx_tree and idx_leaf from H_msg's output.
func splitDigest(digest []byte) (md []byte, idxTree uint64, idxLeaf uint32) {
	const mdLen = (k*a + 7) / 8       // 39
	const treeLen = (h - h/d + 7) / 8 // 7
	const leafLen = (h/d + 7) / 8     // 1
	md = digest[:mdLen]
	var t [8]byte
	copy(t[8-treeLen:], digest[mdLen:mdLen+treeLen])
	idxTree = binary.BigEndian.Uint64(t[:]) & (1<<(h-h/d) - 1)
	idxLeaf = uint32(digest[mdLen+treeLen]) & (1<<(h/d) - 1)
	_ = leafLen
	return
}

// ---------------------------------------------------------------- addresses

// address is ADRS (FIPS 205 §4.2): layer (4) | tree (12) | type (4) |
// key pair (4) | chain or tree height (4) | hash or tree index (4).
type address [32]byte

const (
	wotsHash  = 0
	wotsPK    = 1
	tree      = 2
	forsTree  = 3
	forsRoots = 4
	wotsPRF   = 5
	forsPRF   = 6
)

func (x *address) setLayer(l uint32) { binary.BigEndian.PutUint32(x[0:], l) }
func (x *address) setTree(t uint64) {
	binary.BigEndian.PutUint32(x[4:], 0)
	binary.BigEndian.PutUint64(x[8:], t)
}
func (x *address) setTypeAndClear(t uint32) {
	binary.BigEndian.PutUint32(x[16:], t)
	clear(x[20:])
}
func (x *address) setKeyPair(i uint32)    { binary.BigEndian.PutUint32(x[20:], i) }
func (x *address) keyPair() uint32        { return binary.BigEndian.Uint32(x[20:]) }
func (x *address) setChain(i uint32)      { binary.BigEndian.PutUint32(x[24:], i) }
func (x *address) setTreeHeight(z uint32) { binary.BigEndian.PutUint32(x[24:], z) }
func (x *address) setHash(i uint32)       { binary.BigEndian.PutUint32(x[28:], i) }
func (x *address) setTreeIndex(i uint32)  { binary.BigEndian.PutUint32(x[28:], i) }
func (x *address) treeIndex() uint32      { return binary.BigEndian.Uint32(x[28:]) }

// ---------------------------------------------------------------- hashing

// ctx carries the seeds and a reusable SHAKE state (FIPS 205 §11.1). The state
// is cleared after every use: the one PRF leaves would give SK.seed away, as
// the permutation can be run backwards.
type ctx struct {
	pkSeed, skSeed []byte
	s              *sha3.SHAKE
}

func newCtx(pkSeed, skSeed []byte) *ctx {
	return &ctx{pkSeed: pkSeed, skSeed: skSeed, s: sha3.NewSHAKE256()}
}

func (c *ctx) shake(out []byte, parts ...[]byte) []byte {
	for _, p := range parts {
		c.s.Write(p)
	}
	c.s.Read(out)
	c.s.Reset()
	return out
}

// hMsg is H_msg(R, PK.seed, PK.root, M).
func (c *ctx) hMsg(r, pkRoot, msg []byte) []byte {
	return c.shake(make([]byte, m), r, c.pkSeed, pkRoot, msg)
}

// prf is PRF(PK.seed, SK.seed, ADRS).
func (c *ctx) prf(adrs *address) []byte {
	return c.shake(make([]byte, n), c.pkSeed, adrs[:], c.skSeed)
}

// prfMsg is PRF_msg(SK.prf, opt_rand, M).
func (c *ctx) prfMsg(skPRF, optRand, msg []byte) []byte {
	return c.shake(make([]byte, n), skPRF, optRand, msg)
}

// f is F, h is H and t is T_l: SHAKE256(PK.seed || ADRS || M).
func (c *ctx) f(adrs *address, msg []byte) []byte {
	return c.shake(make([]byte, n), c.pkSeed, adrs[:], msg)
}

func (c *ctx) h(adrs *address, l, r []byte) []byte {
	return c.shake(make([]byte, n), c.pkSeed, adrs[:], l, r)
}

func (c *ctx) t(adrs *address, msgs [][]byte) []byte {
	c.s.Write(c.pkSeed)
	c.s.Write(adrs[:])
	for _, x := range msgs {
		c.s.Write(x)
	}
	out := make([]byte, n)
	c.s.Read(out)
	c.s.Reset()
	return out
}

// base2b is Algorithm 4.
func base2b(x []byte, b, outLen int) []uint32 {
	out := make([]uint32, outLen)
	in, bits, total := 0, 0, uint32(0)
	for i := range out {
		for bits < b {
			total = total<<8 | uint32(x[in])
			in++
			bits += 8
		}
		bits -= b
		out[i] = (total >> bits) & (1<<b - 1)
	}
	return out
}

// ---------------------------------------------------------------- WOTS+

// chain is Algorithm 5. The values between x and the result are secret when
// signing, so each overwrites the one before it.
func (c *ctx) chain(x []byte, i, s uint32, adrs *address) []byte {
	tmp := bytes.Clone(x)
	for j := i; j < i+s; j++ {
		adrs.setHash(j)
		c.shake(tmp, c.pkSeed, adrs[:], tmp)
	}
	return tmp
}

// wotsMsg returns the chain lengths for a message, checksum included.
func wotsMsg(msg []byte) []uint32 {
	digits := base2b(msg, lgw, len1)
	var csum uint32
	for _, v := range digits {
		csum += w - 1 - v
	}
	csum <<= (8 - (len2*lgw)%8) % 8
	var cb [2]byte // ceil(len2*lg_w/8) = 2
	binary.BigEndian.PutUint16(cb[:], uint16(csum))
	return append(digits, base2b(cb[:], lgw, len2)...)
}

// wotsPKGen is Algorithm 6.
func (c *ctx) wotsPKGen(adrs *address) []byte {
	sk := *adrs
	sk.setTypeAndClear(wotsPRF)
	sk.setKeyPair(adrs.keyPair())
	tmp := make([][]byte, wlen)
	for i := uint32(0); i < wlen; i++ {
		sk.setChain(i)
		s := c.prf(&sk)
		adrs.setChain(i)
		tmp[i] = c.chain(s, 0, w-1, adrs)
		clear(s)
	}
	pk := *adrs
	pk.setTypeAndClear(wotsPK)
	pk.setKeyPair(adrs.keyPair())
	return c.t(&pk, tmp)
}

// wotsSign is Algorithm 7.
func (c *ctx) wotsSign(msg []byte, adrs *address) []byte {
	lens := wotsMsg(msg)
	sk := *adrs
	sk.setTypeAndClear(wotsPRF)
	sk.setKeyPair(adrs.keyPair())
	sig := make([]byte, 0, wlen*n)
	for i := uint32(0); i < wlen; i++ {
		sk.setChain(i)
		s := c.prf(&sk)
		adrs.setChain(i)
		sig = append(sig, c.chain(s, 0, lens[i], adrs)...)
		clear(s)
	}
	return sig
}

// wotsPKFromSig is Algorithm 8.
func (c *ctx) wotsPKFromSig(sig, msg []byte, adrs *address) []byte {
	lens := wotsMsg(msg)
	tmp := make([][]byte, wlen)
	for i := uint32(0); i < wlen; i++ {
		adrs.setChain(i)
		tmp[i] = c.chain(sig[i*n:(i+1)*n], lens[i], w-1-lens[i], adrs)
	}
	pk := *adrs
	pk.setTypeAndClear(wotsPK)
	pk.setKeyPair(adrs.keyPair())
	return c.t(&pk, tmp)
}

// ---------------------------------------------------------------- XMSS

// xmssNode is Algorithm 9.
func (c *ctx) xmssNode(i, z uint32, adrs *address) []byte {
	if z == 0 {
		adrs.setTypeAndClear(wotsHash)
		adrs.setKeyPair(i)
		return c.wotsPKGen(adrs)
	}
	l := c.xmssNode(2*i, z-1, adrs)
	r := c.xmssNode(2*i+1, z-1, adrs)
	adrs.setTypeAndClear(tree)
	adrs.setTreeHeight(z)
	adrs.setTreeIndex(i)
	return c.h(adrs, l, r)
}

// xmssSign is Algorithm 10: WOTS+ signature || authentication path.
func (c *ctx) xmssSign(msg []byte, idx uint32, adrs *address) []byte {
	auth := make([]byte, 0, hp*n)
	for j := uint32(0); j < hp; j++ {
		kk := (idx >> j) ^ 1
		auth = append(auth, c.xmssNode(kk, j, adrs)...)
	}
	adrs.setTypeAndClear(wotsHash)
	adrs.setKeyPair(idx)
	return append(c.wotsSign(msg, adrs), auth...)
}

// xmssPKFromSig is Algorithm 11.
func (c *ctx) xmssPKFromSig(idx uint32, sig, msg []byte, adrs *address) []byte {
	adrs.setTypeAndClear(wotsHash)
	adrs.setKeyPair(idx)
	node := c.wotsPKFromSig(sig[:wlen*n], msg, adrs)
	auth := sig[wlen*n:]
	adrs.setTypeAndClear(tree)
	adrs.setTreeIndex(idx)
	for j := uint32(0); j < hp; j++ {
		adrs.setTreeHeight(j + 1)
		a := auth[j*n : (j+1)*n]
		if (idx>>j)&1 == 0 {
			adrs.setTreeIndex(adrs.treeIndex() / 2)
			node = c.h(adrs, node, a)
		} else {
			adrs.setTreeIndex((adrs.treeIndex() - 1) / 2)
			node = c.h(adrs, a, node)
		}
	}
	return node
}

// ---------------------------------------------------------------- hypertree

// htSign is Algorithm 12.
func (c *ctx) htSign(msg []byte, idxTree uint64, idxLeaf uint32) []byte {
	var adrs address
	adrs.setTree(idxTree)
	sig := make([]byte, 0, d*xmssSigSize)
	tmp := c.xmssSign(msg, idxLeaf, &adrs)
	sig = append(sig, tmp...)
	root := c.xmssPKFromSig(idxLeaf, tmp, msg, &adrs)
	for j := uint32(1); j < d; j++ {
		idxLeaf = uint32(idxTree & (1<<hp - 1))
		idxTree >>= hp
		adrs.setLayer(j)
		adrs.setTree(idxTree)
		tmp = c.xmssSign(root, idxLeaf, &adrs)
		sig = append(sig, tmp...)
		if j < d-1 {
			root = c.xmssPKFromSig(idxLeaf, tmp, root, &adrs)
		}
	}
	return sig
}

// htVerify is Algorithm 13.
func (c *ctx) htVerify(msg, sig []byte, idxTree uint64, idxLeaf uint32, pkRoot []byte) bool {
	var adrs address
	adrs.setTree(idxTree)
	node := c.xmssPKFromSig(idxLeaf, sig[:xmssSigSize], msg, &adrs)
	for j := uint32(1); j < d; j++ {
		idxLeaf = uint32(idxTree & (1<<hp - 1))
		idxTree >>= hp
		adrs.setLayer(j)
		adrs.setTree(idxTree)
		node = c.xmssPKFromSig(idxLeaf, sig[j*xmssSigSize:(j+1)*xmssSigSize], node, &adrs)
	}
	return subtle.ConstantTimeCompare(node, pkRoot) == 1
}

// ---------------------------------------------------------------- FORS

// forsSKGen is Algorithm 14.
func (c *ctx) forsSKGen(adrs *address, idx uint32) []byte {
	sk := *adrs
	sk.setTypeAndClear(forsPRF)
	sk.setKeyPair(adrs.keyPair())
	sk.setTreeIndex(idx)
	return c.prf(&sk)
}

// forsNode is Algorithm 15.
func (c *ctx) forsNode(i, z uint32, adrs *address) []byte {
	if z == 0 {
		sk := c.forsSKGen(adrs, i)
		adrs.setTreeHeight(0)
		adrs.setTreeIndex(i)
		leaf := c.f(adrs, sk)
		clear(sk)
		return leaf
	}
	l := c.forsNode(2*i, z-1, adrs)
	r := c.forsNode(2*i+1, z-1, adrs)
	adrs.setTreeHeight(z)
	adrs.setTreeIndex(i)
	return c.h(adrs, l, r)
}

// forsSign is Algorithm 16.
func (c *ctx) forsSign(md []byte, adrs *address) []byte {
	idx := base2b(md, a, k)
	sig := make([]byte, 0, forsSigSize)
	for i := uint32(0); i < k; i++ {
		sig = append(sig, c.forsSKGen(adrs, i<<a+idx[i])...)
		for j := uint32(0); j < a; j++ {
			s := (idx[i] >> j) ^ 1
			sig = append(sig, c.forsNode(i<<(a-j)+s, j, adrs)...)
		}
	}
	return sig
}

// forsPKFromSig is Algorithm 17.
func (c *ctx) forsPKFromSig(sig, md []byte, adrs *address) []byte {
	idx := base2b(md, a, k)
	roots := make([][]byte, k)
	for i := uint32(0); i < k; i++ {
		part := sig[i*(a+1)*n : (i+1)*(a+1)*n]
		adrs.setTreeHeight(0)
		adrs.setTreeIndex(i<<a + idx[i])
		node := c.f(adrs, part[:n])
		auth := part[n:]
		for j := uint32(0); j < a; j++ {
			adrs.setTreeHeight(j + 1)
			x := auth[j*n : (j+1)*n]
			if (idx[i]>>j)&1 == 0 {
				adrs.setTreeIndex(adrs.treeIndex() / 2)
				node = c.h(adrs, node, x)
			} else {
				adrs.setTreeIndex((adrs.treeIndex() - 1) / 2)
				node = c.h(adrs, x, node)
			}
		}
		roots[i] = node
	}
	pk := *adrs
	pk.setTypeAndClear(forsRoots)
	pk.setKeyPair(adrs.keyPair())
	return c.t(&pk, roots)
}
