// SPDX-License-Identifier: BSD-2-Clause

package suite

import (
	"encoding/binary"

	"github.com/team-mirae/subspace/core/crypto/slhdsa"
)

// Root signatures: the hybrid signature plus SLH-DSA-SHAKE-256s.
//
// Encodings:
//
//	public key  = hybrid public key || SLH-DSA public key (64)
//	private key = hybrid private key || SLH-DSA private key (128)
//	signature   = len(hybrid sig) (2 bytes) || hybrid sig || SLH-DSA sig (29792)
//
// The hybrid half signs under the label "rootsig", so a root signature's
// hybrid half never verifies as an everyday signature, nor the reverse. The
// SLH-DSA half signs the same digest, with the context as its FIPS 205
// context.

type rsig struct{ hs hsig }

func (s rsig) PublicKeySize() int    { return s.hs.PublicKeySize() + slhdsa.PublicKeySize }
func (s rsig) MaxSignatureSize() int { return 2 + s.hs.MaxSignatureSize() + slhdsa.SignatureSize }

func (s rsig) GenerateKey() (PrivateKey, error) {
	h, err := s.hs.GenerateKey()
	if err != nil {
		return nil, err
	}
	sl, err := slhdsa.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &rpriv{h: h.(*hpriv), sl: sl}, nil
}

func (s rsig) NewPrivateKey(b []byte) (PrivateKey, error) {
	if len(b) <= slhdsa.PrivateKeySize {
		return nil, ErrMalformed
	}
	cut := len(b) - slhdsa.PrivateKeySize
	h, err := s.hs.NewPrivateKey(b[:cut])
	if err != nil {
		return nil, err
	}
	sl, err := slhdsa.NewPrivateKey(b[cut:])
	if err != nil {
		return nil, ErrMalformed
	}
	return &rpriv{h: h.(*hpriv), sl: sl}, nil
}

func (s rsig) NewPublicKey(b []byte) (PublicKey, error) {
	if len(b) != s.PublicKeySize() {
		return nil, ErrMalformed
	}
	cut := len(b) - slhdsa.PublicKeySize
	h, err := s.hs.NewPublicKey(b[:cut])
	if err != nil {
		return nil, err
	}
	sl, err := slhdsa.NewPublicKey(b[cut:])
	if err != nil {
		return nil, ErrMalformed
	}
	return &rpub{h: h.(*hpub), sl: sl}, nil
}

type rpriv struct {
	h  *hpriv
	sl *slhdsa.PrivateKey
}

func (k *rpriv) Suite() ID     { return k.h.p.id }
func (k *rpriv) Bytes() []byte { return append(k.h.Bytes(), k.sl.Bytes()...) }
func (k *rpriv) Public() PublicKey {
	return &rpub{h: k.h.Public().(*hpub), sl: k.sl.PublicKey()}
}

func (k *rpriv) Sign(context string, message []byte) ([]byte, error) {
	hsig, err := k.h.Sign(context, message)
	if err != nil {
		return nil, err
	}
	m := sigDigest(k.h.p, k.h.label, context, message)
	ssig, err := k.sl.Sign(m, context)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 2, 2+len(hsig)+len(ssig))
	binary.BigEndian.PutUint16(out, uint16(len(hsig)))
	out = append(out, hsig...)
	return append(out, ssig...), nil
}

type rpub struct {
	h  *hpub
	sl *slhdsa.PublicKey
}

func (k *rpub) Suite() ID     { return k.h.p.id }
func (k *rpub) Bytes() []byte { return append(k.h.Bytes(), k.sl.Bytes()...) }

func (k *rpub) Equal(o PublicKey) bool {
	x, ok := o.(*rpub)
	return ok && k.h.Equal(x.h) && k.sl.Equal(x.sl)
}

func (k *rpub) Verify(context string, message, sig []byte) error {
	if len(context) > 255 {
		return ErrContext
	}
	if len(sig) < 2 {
		return ErrVerify
	}
	n := int(binary.BigEndian.Uint16(sig))
	if len(sig) != 2+n+slhdsa.SignatureSize {
		return ErrVerify
	}
	hErr := k.h.Verify(context, message, sig[2:2+n])
	m := sigDigest(k.h.p, k.h.label, context, message)
	slOK := k.sl.Verify(m, context, sig[2+n:])
	if hErr != nil || !slOK {
		return ErrVerify
	}
	return nil
}
