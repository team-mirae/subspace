// SPDX-License-Identifier: BSD-2-Clause

package suite

import (
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"

	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
)

// sx1: the highest levels the Go standard library offers on both sides.
// Classical about 256-bit (P-521), post-quantum NIST category 5 (ML-KEM-1024,
// ML-DSA-87), 256-bit symmetric keys, SHA-512 throughout.
var sx1 = hybrid{&params{
	id:       SX1,
	name:     "subspace-sx1",
	dhCurve:  ecdh.P521(),
	pq:       mlkem1024,
	sigCurve: elliptic.P521(),
	sigHash:  sha512.New,
	mldsa:    mldsa.MLDSA87(),
	aead:     chacha20poly1305.New,
	aeadKey:  chacha20poly1305.KeySize,
	kdfHash:  sha512.New,
}}
