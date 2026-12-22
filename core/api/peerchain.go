// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// MaxPeerChain is how many certificates a peer may present for itself. A
// node, a relay and a service send two, their own and their tranche's
// intermediate; the rest leaves room for the root and for one more should
// the root ever be replaced.
const MaxPeerChain = 4

// CheckPeerChainLen refuses an empty chain and one of more than
// MaxPeerChain certificates.
func CheckPeerChainLen(n int) error {
	if n == 0 {
		return errors.New("no certificate")
	}
	if n > MaxPeerChain {
		return fmt.Errorf("%d certificates presented, at most %d are accepted", n, MaxPeerChain)
	}
	return nil
}

// VerifyPeerChain verifies the certificates a peer presented, its own
// first, against roots, for usage and as of now. Its cost is bounded:
// crypto/x509 tries every certificate that could have issued another, each
// with a signature check over a key of the peer's choosing, up to 100 of
// them. The length of the chain and the kind of those keys limit the work a
// peer can ask for before it is known to be anybody. The root and every
// intermediate of a subspace network have ECDSA P-256 keys (master/ca), so
// certificates with any other key are left out: none can lead to the root,
// and one RSA key of the largest size costs as much as a dozen of P-256.
func VerifyPeerChain(chain []*x509.Certificate, roots *x509.CertPool, usage x509.ExtKeyUsage, now time.Time) error {
	if err := CheckPeerChainLen(len(chain)); err != nil {
		return err
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P256() {
			inter.AddCert(c)
		}
	}
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{usage}})
	return err
}
