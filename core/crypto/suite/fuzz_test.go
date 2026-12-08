// SPDX-License-Identifier: BSD-2-Clause

package suite

import "testing"

// Parsers and verifiers take bytes from the network: they must reject, never
// panic, whatever they are given.
func FuzzParse(f *testing.F) {
	dk, _ := sx1.KEM().GenerateKey()
	_, ct, _ := dk.EncapsulationKey().Encapsulate()
	sk, _ := sx1.Signature().GenerateKey()
	sig, _ := sk.Sign("f", []byte("m"))
	f.Add(Tag(SX1, dk.EncapsulationKey().Bytes()), ct, sig)
	f.Add(Tag(SX1, sk.Public().Bytes()), []byte{}, []byte{0xff, 0xff})
	f.Fuzz(func(t *testing.T, key, ct, sig []byte) {
		ParseEncapsulationKey(key)
		ParsePublicKey(key)
		ParseRootPublicKey(key)
		dk.Decapsulate(ct)
		sk.Public().Verify("f", []byte("m"), sig)
		sx1.KEM().NewDecapsulationKey(key)
		sx1.Signature().NewPrivateKey(key)
	})
}
