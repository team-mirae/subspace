// SPDX-License-Identifier: BSD-2-Clause

package webauthn

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/cbor"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
)

// cborBytes is b as a CBOR byte string.
func cborBytes(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{0x59}, uint16(len(b))), b...)
}

// A packed statement that has an x5c entry is judged by it: one that is not
// a list of certificates is refused, although the signature next to it is
// the credential key's own and would do as self attestation without the
// entry.
func TestMalformedCertificateListIsRefused(t *testing.T) {
	vendor := webauthntest.NewVendor("Example Keys")
	cfg := &Config{RPID: attRP, Origin: attOrigin, RequireUV: true, AttestationRoots: vendor.Pool()}
	k := webauthntest.New(attRP, attOrigin, false)
	k.SelfAttest = true
	challenge := make([]byte, 32)
	rand.Read(challenge)
	cd, ao := k.Create(challenge, []byte("user"))
	v, err := cbor.Decode(ao)
	if err != nil {
		t.Fatal(err)
	}
	obj, _ := cbor.Map(v)
	authData, err1 := cbor.Bytes(obj, "authData")
	stmtV, _ := cbor.Get(obj, "attStmt")
	stmt, err2 := cbor.Map(stmtV)
	sig, err3 := cbor.Bytes(stmt, "sig")
	if err1 != nil || err2 != nil || err3 != nil {
		t.Fatal(err1, err2, err3)
	}
	// with is the same registration with x5c (CBOR) in its statement.
	with := func(x5c []byte) []byte {
		n := byte(0xa2)
		if x5c != nil {
			n, x5c = 0xa3, append([]byte("\x63x5c"), x5c...)
		}
		return bytes.Join([][]byte{[]byte("\xa3\x63fmt\x66packed\x67attStmt"), {n}, []byte("\x63alg\x26\x63sig"), cborBytes(sig), x5c,
			[]byte("\x68authData"), cborBytes(authData)}, nil)
	}
	if reg, err := cfg.VerifyRegistration(challenge, cd, with(nil)); err != nil || !reg.AttestationVerified || reg.AttestationTrusted {
		t.Fatalf("test bug: the statement without x5c: %+v, %v", reg, err)
	}
	der := cborBytes(vendor.Root.Raw)
	pem := vendor.RootPEM()
	for name, x5c := range map[string][]byte{
		"null":                          {0xf6},
		"an empty list":                 {0x80},
		"one certificate, not a list":   der,
		"a map":                         append([]byte{0xa1, 0x00}, der...),
		"a tagged list":                 append([]byte{0xc1, 0x81}, der...),
		"a list with an empty entry":    {0x81, 0x40},
		"a list of text":                append(binary.BigEndian.AppendUint16([]byte{0x81, 0x79}, uint16(len(pem))), pem...),
		"a PEM certificate":             append([]byte{0x81}, cborBytes(pem)...),
		"two certificates in one entry": append([]byte{0x81}, cborBytes(append(bytes.Clone(vendor.Root.Raw), vendor.Root.Raw...))...),
		"a certificate, then null":      append(append([]byte{0x82}, der...), 0xf6),
		"a root, which signed nothing":  append([]byte{0x81}, der...),
	} {
		if reg, err := cfg.VerifyRegistration(challenge, cd, with(x5c)); err == nil {
			t.Errorf("x5c is %s: registered: %+v", name, reg)
		}
	}
}

// The origin is compared as a whole, not by host, suffix or prefix.
func TestOriginIsComparedExactly(t *testing.T) {
	cfg := &Config{RPID: attRP, Origin: attOrigin, RequireUV: true}
	k := webauthntest.New(attRP, attOrigin, false)
	reg, err := attRegister(cfg, k)
	if err != nil {
		t.Fatal(err)
	}
	challenge := make([]byte, 32)
	rand.Read(challenge)
	signIn := func(origin string) error {
		k.Origin = origin
		cd, ad, sig := k.Get(challenge)
		_, err := cfg.VerifyAssertion(challenge, cd, ad, sig, reg.PublicKey, 0)
		return err
	}
	if err := signIn(attOrigin); err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{
		"", "null", "https://", attRP, attOrigin + "/", attOrigin + ":443", attOrigin + ":8443", attOrigin + ".", " " + attOrigin,
		"http://" + attRP, "HTTPS://" + attRP, "https://RP.example.test", "https://sub." + attRP, "https://evil" + attRP,
		attOrigin + ".evil.example", "https://evil.example/" + attRP, attOrigin + "@evil.example", "https://user@" + attRP,
		"android:apk-key-hash:" + attRP,
	} {
		if err := signIn(origin); err == nil || !strings.Contains(err.Error(), "origin") {
			t.Errorf("sign-in from origin %q: %v", origin, err)
		}
		other := webauthntest.New(attRP, origin, false)
		if _, err := attRegister(cfg, other); err == nil || !strings.Contains(err.Error(), "origin") {
			t.Errorf("registration from origin %q: %v", origin, err)
		}
	}
}

// A credential key is what its key type, algorithm and curve say together;
// no part is taken from one kind of key and read as another.
func TestKeyTypeAlgorithmAndCurveBelongTogether(t *testing.T) {
	point := func(eddsa bool) (x, y []byte) {
		cfg := &Config{RPID: attRP, Origin: attOrigin}
		reg, err := attRegister(cfg, webauthntest.New(attRP, attOrigin, eddsa))
		if err != nil {
			t.Fatal(err)
		}
		v, _ := cbor.Decode(reg.PublicKey)
		m, _ := cbor.Map(v)
		x, _ = cbor.Bytes(m, -2)
		y, _ = cbor.Bytes(m, -3)
		return x, y
	}
	ex, ey := point(false)
	ox, _ := point(true)
	es256, eddsa, rs256, es384 := []byte{0x26}, []byte{0x27}, []byte{0x39, 0x01, 0x00}, []byte{0x38, 0x22}
	// key is a COSE_Key; y is left out if nil.
	key := func(kty byte, alg []byte, crv byte, x, y []byte) []byte {
		out := append([]byte{0xa4, 0x01, kty, 0x03}, alg...)
		out = append(append(out, 0x20, crv, 0x21), cborBytes(x)...)
		if y != nil {
			out[0] = 0xa5
			out = append(append(out, 0x22), cborBytes(y)...)
		}
		return out
	}
	for name, b := range map[string][]byte{"ES256": key(2, es256, 1, ex, ey), "EdDSA": key(1, eddsa, 6, ox, nil)} {
		if _, err := ParsePublicKey(b); err != nil {
			t.Fatalf("test bug: %s: %v", name, err)
		}
	}
	offCurve := bytes.Clone(ey)
	offCurve[31] ^= 1
	zero := make([]byte, 32)
	for name, b := range map[string][]byte{
		"an EC2 key for EdDSA":                 key(2, eddsa, 1, ex, ey),
		"an OKP key for ES256":                 key(1, es256, 6, ox, nil),
		"an EC2 key for RS256":                 key(2, rs256, 1, ex, ey),
		"an RSA key":                           key(3, rs256, 1, ex, ey),
		"an EC2 key for ES384":                 key(2, es384, 1, ex, ey),
		"a symmetric key":                      key(4, es256, 1, ex, ey),
		"ES256 on P-384":                       key(2, es256, 2, ex, ey),
		"ES256 on Ed25519":                     key(2, es256, 6, ex, ey),
		"EdDSA on P-256":                       key(1, eddsa, 1, ox, nil),
		"EdDSA on Ed448":                       key(1, eddsa, 7, ox, nil),
		"no y":                                 key(2, es256, 1, ex, nil),
		"a point off the curve":                key(2, es256, 1, ex, offCurve),
		"the point 0, 0":                       key(2, es256, 1, zero, zero),
		"a short x":                            key(2, es256, 1, ex[:31], ey),
		"a long x":                             key(2, es256, 1, append([]byte{0}, ex...), ey),
		"a short Ed25519 key":                  key(1, eddsa, 6, ox[:31], nil),
		"an ES256 key with a second algorithm": append(append([]byte{0xa6}, key(2, es256, 1, ex, ey)[1:]...), 0x03, 0x27),
		"bytes after the key":                  append(key(2, es256, 1, ex, ey), 0x00),
		"no algorithm":                         append([]byte{0xa3, 0x01, 0x02, 0x20, 0x01, 0x21}, cborBytes(ex)...),
	} {
		if k, err := ParsePublicKey(b); err == nil {
			t.Errorf("%s: accepted as algorithm %d", name, k.Alg)
		}
	}
}
