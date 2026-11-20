// SPDX-License-Identifier: BSD-2-Clause

package sshcert

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// FuzzParse feeds arbitrary bytes to the certificate, public key and private
// key parsers. None may panic; anything ParseBlob accepts must re-marshal to
// the identical bytes (parsing is canonical), and no mutation of the signed
// seed may still verify.
func FuzzParse(f *testing.F) {
	ca := seededKey(1)
	caPub := ca.Public().(ed25519.PublicKey)
	// A fixed nonce keeps the seed identical in every fuzz worker process.
	c := &Certificate{
		Nonce: bytes.Repeat([]byte{7}, NonceSize), Key: seededKey(2).Public(), Serial: 7, Type: UserCert, KeyID: "k",
		ValidPrincipals: []string{"alice"}, ValidBefore: Forever,
		CriticalOptions: map[string]string{OptionForceCommand: "id"},
		Extensions:      DefaultUserExtensions(),
	}
	if err := Sign(c, ca); err != nil {
		f.Fatal(err)
	}
	seed, _ := c.Blob()
	line, _ := c.Marshal()
	priv, _ := MarshalPrivateKey(seededKey(3), "c")
	f.Add(seed)
	f.Add(line)
	f.Add(priv)
	f.Add(mustBlob(caPub))
	f.Fuzz(func(t *testing.T, in []byte) {
		if got, err := ParseBlob(in); err == nil {
			out, err := got.Blob()
			if err != nil {
				t.Fatalf("parsed but cannot re-marshal: %v", err)
			}
			if !bytes.Equal(out, in) {
				t.Fatalf("non-canonical parse:\n in %x\nout %x", in, out)
			}
			if got.Verify(caPub, testNow, "alice", UserCert) == nil && !bytes.Equal(in, seed) {
				t.Fatal("forged certificate verified")
			}
		}
		if got, err := Parse(in); err == nil {
			if _, err := got.Marshal(); err != nil {
				t.Fatal(err)
			}
		}
		if k, err := ParsePublicKey(in); err == nil {
			if out, _ := MarshalPublicKey(k); !bytes.Equal(out, in) {
				t.Fatal("non-canonical public key")
			}
		}
		ParseAuthorizedKey(in)
		ParsePrivateKey(in)
	})
}
