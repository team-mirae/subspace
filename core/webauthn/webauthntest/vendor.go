// SPDX-License-Identifier: BSD-2-Clause

package webauthntest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"time"
)

// Vendor is a made-up authenticator vendor: an attestation root, and the
// "packed" attestation statements its keys send (WebAuthn §8.2), each
// signed by an attestation certificate for the key's model. A relying
// party that trusts Root sees such a key's AAGUID as vouched for.
type Vendor struct {
	Root *x509.Certificate
	key  *ecdsa.PrivateKey

	// Knobs for statements a relying party must not take for a vendor
	// vouching for the model:

	// Format is the attestation format the statement is sent as
	// ("" means "packed").
	Format string
	// NoModelInCert leaves the AAGUID extension out of the attestation
	// certificate; CertModel, if set, puts this model there instead of
	// the key's.
	NoModelInCert bool
	CertModel     *[16]byte
	// Alg, if not zero, is the COSE algorithm the statement says it is
	// signed with (it is signed with ES256 all the same).
	Alg int64
	// Expired makes the attestation certificate one that ended an hour ago.
	Expired bool
	// ViaLeaf signs the attestation certificate with another end-entity
	// certificate of the vendor (not a CA) and sends both.
	ViaLeaf bool
	// Intermediate signs it with an intermediate CA of the vendor and
	// sends both, as vendors with one CA per model do. IntermediateKey, if
	// set, is that CA's key (default: a new P-256 one).
	Intermediate    bool
	IntermediateKey crypto.Signer
	// Extra is how many more certificates are sent after those needed (the
	// root, again and again).
	Extra int
}

// NewVendor makes a vendor with a fresh attestation root.
func NewVendor(name string) *Vendor {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{name}, CommonName: name + " Attestation Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &Vendor{Root: root, key: key}
}

// RootPEM is the attestation root as a PEM file would hold it.
func (v *Vendor) RootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: v.Root.Raw})
}

// Pool is a certificate pool holding the attestation root.
func (v *Vendor) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(v.Root)
	return p
}

// The FIDO extension of an attestation certificate that names the model.
var oidAAGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

// format is the attestation format of the vendor's statements.
func (v *Vendor) format() string {
	if v.Format != "" {
		return v.Format
	}
	return "packed"
}

// statement is the packed attestation statement for authenticator data ad
// and client data cd: a signature over ad and the client data hash by a
// new attestation certificate for model aaguid, with the certificate (and
// what signed it, if that is not the root).
func (v *Vendor) statement(aaguid [16]byte, ad, cd []byte) map[string]any {
	att, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	if v.CertModel != nil {
		aaguid = *v.CertModel
	}
	ext, err := asn1.Marshal(aaguid[:])
	if err != nil {
		panic(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{Country: []string{"XX"}, Organization: v.Root.Subject.Organization,
			OrganizationalUnit: []string{"Authenticator Attestation"}, CommonName: "test authenticator"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
	}
	if !v.NoModelInCert {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: oidAAGUID, Value: ext}}
	}
	if v.Expired {
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour)
	}
	// What signs the attestation certificate: the root, or a certificate
	// the root signed (a CA, or one that is not).
	parent, parentKey := v.Root, crypto.Signer(v.key)
	var chain []any
	if v.ViaLeaf || v.Intermediate {
		mk := v.IntermediateKey
		if mk == nil {
			if mk, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
				panic(err)
			}
		}
		mid := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{Organization: v.Root.Subject.Organization, CommonName: "test issuer"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			BasicConstraintsValid: true, IsCA: v.Intermediate,
		}
		if v.Intermediate {
			mid.KeyUsage = x509.KeyUsageCertSign
		}
		mder, err := x509.CreateCertificate(rand.Reader, mid, v.Root, mk.Public(), v.key)
		if err != nil {
			panic(err)
		}
		if parent, err = x509.ParseCertificate(mder); err != nil {
			panic(err)
		}
		parentKey, chain = mk, []any{mder}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &att.PublicKey, parentKey)
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(cd)
	d := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, att, d[:])
	if err != nil {
		panic(err)
	}
	alg := int64(-7)
	if v.Alg != 0 {
		alg = v.Alg
	}
	for range v.Extra {
		chain = append(chain, v.Root.Raw)
	}
	return map[string]any{"alg": alg, "sig": sig, "x5c": append([]any{der}, chain...)}
}
