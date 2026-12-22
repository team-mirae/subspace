// SPDX-License-Identifier: BSD-2-Clause

package webauthn

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"testing"

	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
)

// bigRSA is an RSA key made of many small primes: two large ones would take
// too long to find for a test.
type bigRSA struct {
	pub rsa.PublicKey
	d   *big.Int
}

// newBigRSA makes a key of at most bits bits, and more than bits-8.
func newBigRSA(t *testing.T, bits int) *bigRSA {
	t.Helper()
	const primes = 16
	e := big.NewInt(65537)
	for {
		n, phi := big.NewInt(1), big.NewInt(1)
		for range primes {
			p, err := rand.Prime(rand.Reader, bits/primes)
			if err != nil {
				t.Fatal(err)
			}
			n.Mul(n, p)
			phi.Mul(phi, p.Sub(p, big.NewInt(1)))
		}
		if d := new(big.Int).ModInverse(e, phi); d != nil {
			return &bigRSA{rsa.PublicKey{N: n, E: int(e.Int64())}, d}
		}
	}
}

func (k *bigRSA) Public() crypto.PublicKey { return &k.pub }

// Sign makes a PKCS #1 v1.5 signature (RFC 8017 §8.2.1) over a SHA-256
// digest, what x509.CreateCertificate asks an RSA key for.
func (k *bigRSA) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 {
		return nil, errors.New("not SHA-256")
	}
	info, err := asn1.Marshal(struct {
		Alg    pkix.AlgorithmIdentifier
		Digest []byte
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Parameters: asn1.NullRawValue}, digest})
	if err != nil {
		return nil, err
	}
	em := make([]byte, k.pub.Size())
	for i := range em {
		em[i] = 0xff
	}
	em[0], em[1] = 0, 1
	copy(em[len(em)-len(info):], info)
	em[len(em)-len(info)-1] = 0
	m := new(big.Int).SetBytes(em)
	return m.Exp(m, k.d, k.pub.N).FillBytes(em), nil
}

// How many certificates a statement carries is the client's choice too, and
// has a limit well above what keys send.
func TestAttestationChainLength(t *testing.T) {
	v := webauthntest.NewVendor("Example Keys")
	v.Intermediate = true
	cfg := &Config{RPID: attRP, Origin: attOrigin, RequireUV: true, AttestationRoots: v.Pool()}
	for extra, ok := range map[int]bool{0: true, 1: true, maxAttestationCerts - 2: true, maxAttestationCerts - 1: false, 100: false} {
		k := webauthntest.New(attRP, attOrigin, false)
		v.Extra = extra
		k.Vendor, k.AAGUID = v, attModel
		reg, err := attRegister(cfg, k)
		if (err == nil) != ok {
			t.Errorf("%d certificates: %v", 2+extra, err)
		} else if ok && !reg.AttestationTrusted {
			t.Errorf("%d certificates: not trusted", 2+extra)
		}
	}
}

// The certificates between the attestation certificate and the root come
// from the client, and so does the size of their keys. A chain is followed
// through RSA keys of up to 8192 bits; one that needs a larger key is not
// trusted, although every signature in it is good, and the key registers
// like any other without trusted attestation.
func TestAttestationChainRSAKeySize(t *testing.T) {
	root := webauthntest.NewVendor("Example Keys")
	cfg := &Config{RPID: attRP, Origin: attOrigin, RequireUV: true, AttestationRoots: root.Pool()}
	for _, tc := range []struct {
		bits    int
		trusted bool
	}{{2048, true}, {8192, true}, {8192 + 128, false}} {
		v := *root
		ca := newBigRSA(t, tc.bits)
		v.Intermediate, v.IntermediateKey = true, ca
		k := webauthntest.New(attRP, attOrigin, false)
		k.Vendor, k.AAGUID = &v, attModel
		reg, err := attRegister(cfg, k)
		if err != nil {
			t.Fatalf("%d bits: does not register: %v", ca.pub.N.BitLen(), err)
		}
		if !reg.AttestationVerified || reg.AttestationTrusted != tc.trusted || reg.AttestationNamesModel != tc.trusted {
			t.Errorf("a chain through an RSA key of %d bits: verified %v, trusted %v, names model %v; want trusted %v",
				ca.pub.N.BitLen(), reg.AttestationVerified, reg.AttestationTrusted, reg.AttestationNamesModel, tc.trusted)
		}
	}
}
