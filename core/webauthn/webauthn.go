// SPDX-License-Identifier: BSD-2-Clause

// Package webauthn is master's WebAuthn relying party (docs/spec.md §3a):
// verification of registration (attestation) and authentication (assertion)
// responses from hardware security keys.
//
// Accepted credential algorithms are ES256 (P-256) and EdDSA (Ed25519).
// User verification (key PIN or biometric) is required. Attestation is
// verified for the "packed" format (self and x5c); other formats are accepted
// unverified. Whether a key's attestation chains to a configured root is
// reported (Registration.AttestationTrusted), not demanded: which accounts
// need a key with trusted attestation is the caller's rule, by role
// (master/identity, spec §3a "Key policy").
package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/team-mirae/subspace/core/cbor"
)

// COSE algorithm identifiers.
const (
	AlgES256 = -7
	AlgEdDSA = -8
)

// Authenticator data flags.
const (
	FlagUP = 0x01 // user present
	FlagUV = 0x04 // user verified
	FlagBE = 0x08 // backup eligible
	FlagBS = 0x10 // backed up
	FlagAT = 0x40 // attested credential data included
	FlagED = 0x80 // extension data included
)

// MaxCredentialIDLen is the largest credential id WebAuthn allows.
const MaxCredentialIDLen = 1023

// Config describes the relying party.
type Config struct {
	RPID   string // e.g. master.example.com
	Origin string // e.g. https://master.example.com
	// RequireUV demands the user-verified flag. Always true in production
	// (spec §3a); the W3C test vectors don't all set it.
	RequireUV bool
	// AllowedAlgs lists accepted COSE algorithms (default ES256, EdDSA).
	AllowedAlgs []int
	// AttestationRoots, if set, are the authenticator vendors' attestation
	// roots: a registration whose "packed" x5c attestation chains to one is
	// reported as trusted (Registration.AttestationTrusted). Registrations
	// without such attestation still verify; the caller decides who may
	// use them.
	AttestationRoots *x509.CertPool
}

func (c *Config) algAllowed(alg int) bool {
	if len(c.AllowedAlgs) == 0 {
		return alg == AlgES256 || alg == AlgEdDSA
	}
	return slices.Contains(c.AllowedAlgs, alg)
}

// ClientData is the parsed clientDataJSON.
type ClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
	TopOrigin   string `json:"topOrigin"`
}

func (c *Config) checkClientData(raw []byte, wantType string, challenge []byte) error {
	var cd ClientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("webauthn: clientDataJSON: %w", err)
	}
	if cd.Type != wantType {
		return fmt.Errorf("webauthn: client data type %q, want %q", cd.Type, wantType)
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || subtle.ConstantTimeCompare(got, challenge) != 1 || len(challenge) < 16 {
		return errors.New("webauthn: challenge mismatch")
	}
	if cd.Origin != c.Origin {
		return fmt.Errorf("webauthn: origin %q, want %q", cd.Origin, c.Origin)
	}
	// The sign-in page is never embedded in another site.
	if cd.CrossOrigin || cd.TopOrigin != "" {
		return errors.New("webauthn: cross-origin ceremonies are not accepted")
	}
	return nil
}

// AuthData is parsed authenticator data.
type AuthData struct {
	RPIDHash     [32]byte
	Flags        byte
	SignCount    uint32
	AAGUID       [16]byte
	CredentialID []byte
	PublicKey    []byte // COSE_Key, exactly as sent
	Extensions   map[any]any
}

// ParseAuthData parses authenticator data (WebAuthn §6.1).
func ParseAuthData(b []byte) (*AuthData, error) {
	if len(b) < 37 {
		return nil, errors.New("webauthn: authenticator data too short")
	}
	a := &AuthData{Flags: b[32], SignCount: binary.BigEndian.Uint32(b[33:37])}
	copy(a.RPIDHash[:], b[:32])
	rest := b[37:]
	if a.Flags&FlagAT != 0 {
		if len(rest) < 18 {
			return nil, errors.New("webauthn: attested credential data truncated")
		}
		copy(a.AAGUID[:], rest[:16])
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if n == 0 || n > MaxCredentialIDLen || len(rest) < n {
			return nil, errors.New("webauthn: bad credential id length")
		}
		a.CredentialID = append([]byte(nil), rest[:n]...)
		rest = rest[n:]
		_, after, err := cbor.DecodeFirst(rest)
		if err != nil {
			return nil, fmt.Errorf("webauthn: credential public key: %w", err)
		}
		a.PublicKey = append([]byte(nil), rest[:len(rest)-len(after)]...)
		rest = after
	}
	if a.Flags&FlagED != 0 {
		v, after, err := cbor.DecodeFirst(rest)
		if err != nil {
			return nil, fmt.Errorf("webauthn: extensions: %w", err)
		}
		if a.Extensions, err = cbor.Map(v); err != nil {
			return nil, fmt.Errorf("webauthn: extensions: %w", err)
		}
		rest = after
	}
	if len(rest) != 0 {
		return nil, errors.New("webauthn: trailing bytes in authenticator data")
	}
	return a, nil
}

func (c *Config) checkAuthData(a *AuthData) error {
	want := sha256.Sum256([]byte(c.RPID))
	if subtle.ConstantTimeCompare(a.RPIDHash[:], want[:]) != 1 {
		return errors.New("webauthn: rpIdHash does not match the relying party")
	}
	if a.Flags&FlagUP == 0 {
		return errors.New("webauthn: user presence flag not set")
	}
	if c.RequireUV && a.Flags&FlagUV == 0 {
		return errors.New("webauthn: user verification (PIN or biometric) is required")
	}
	if a.Flags&FlagBS != 0 && a.Flags&FlagBE == 0 {
		return errors.New("webauthn: backed-up flag without backup eligibility")
	}
	return nil
}

// PublicKey is a parsed COSE credential public key.
type PublicKey struct {
	Alg   int
	ecdsa *ecdsa.PublicKey
	ed    ed25519.PublicKey
}

// ParsePublicKey parses a COSE_Key for ES256 (EC2, P-256) or EdDSA (OKP,
// Ed25519). Any other key type, curve or algorithm is rejected.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	v, err := cbor.Decode(b)
	if err != nil {
		return nil, fmt.Errorf("webauthn: COSE key: %w", err)
	}
	m, err := cbor.Map(v)
	if err != nil {
		return nil, err
	}
	kty, err1 := cbor.Int(m, 1)
	alg, err2 := cbor.Int(m, 3)
	if err := errors.Join(err1, err2); err != nil {
		return nil, fmt.Errorf("webauthn: COSE key: %w", err)
	}
	// Decide on key type and algorithm before reading parameters, whose
	// meaning depends on the key type (for RSA, -1 is the modulus).
	if !(kty == 2 && alg == AlgES256) && !(kty == 1 && alg == AlgEdDSA) {
		return nil, fmt.Errorf("webauthn: unsupported COSE key (kty %d, alg %d)", kty, alg)
	}
	crv, err3 := cbor.Int(m, -1)
	x, err4 := cbor.Bytes(m, -2)
	if err := errors.Join(err3, err4); err != nil {
		return nil, fmt.Errorf("webauthn: COSE key: %w", err)
	}
	switch {
	case kty == 2 && alg == AlgES256 && crv == 1:
		y, err := cbor.Bytes(m, -3)
		if err != nil || len(x) != 32 || len(y) != 32 {
			return nil, errors.New("webauthn: P-256 key needs 32-byte x and y")
		}
		pt := append(append([]byte{4}, x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pt)
		if err != nil {
			return nil, fmt.Errorf("webauthn: P-256 key: %w", err)
		}
		return &PublicKey{Alg: AlgES256, ecdsa: pub}, nil
	case kty == 1 && alg == AlgEdDSA && crv == 6:
		if len(x) != ed25519.PublicKeySize {
			return nil, errors.New("webauthn: Ed25519 key must be 32 bytes")
		}
		return &PublicKey{Alg: AlgEdDSA, ed: ed25519.PublicKey(x)}, nil
	}
	return nil, fmt.Errorf("webauthn: unsupported COSE key (kty %d, alg %d, crv %d)", kty, alg, crv)
}

// Verify checks a WebAuthn signature over msg.
func (k *PublicKey) Verify(msg, sig []byte) bool {
	switch k.Alg {
	case AlgES256:
		h := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(k.ecdsa, h[:], sig)
	case AlgEdDSA:
		return ed25519.Verify(k.ed, msg, sig)
	}
	return false
}

// Registration is a verified new credential.
type Registration struct {
	CredentialID        []byte
	PublicKey           []byte // COSE_Key bytes, to store
	Alg                 int
	AAGUID              [16]byte
	SignCount           uint32
	Flags               byte
	AttestationFormat   string
	AttestationVerified bool // attestation signature checked
	// AttestationTrusted: "packed" attestation with a certificate chain to
	// one of Config.AttestationRoots, whose AAGUID extension (if any)
	// matches AAGUID. No other format, and no self or "none" attestation,
	// sets it. Without it AAGUID is whatever the client sent.
	AttestationTrusted bool
	// AttestationNamesModel: AttestationTrusted, and the attestation
	// certificate itself names AAGUID (the FIDO extension
	// 1.3.6.1.4.1.45724.1.1.4). WebAuthn §8.2.1 requires the extension
	// wherever one root signs for several models, which a relying party
	// can't tell from the root. Without it the AAGUID is vouched for only
	// by whoever holds some attestation key under that root (an older or
	// cheaper model's), so a caller that decides by model (an AAGUID
	// allowlist) asks for this, not only for AttestationTrusted.
	AttestationNamesModel bool
}

// VerifyRegistration verifies a navigator.credentials.create() response
// for the challenge the server issued (WebAuthn §7.1).
func (c *Config) VerifyRegistration(challenge, clientDataJSON, attestationObject []byte) (*Registration, error) {
	if err := c.checkClientData(clientDataJSON, "webauthn.create", challenge); err != nil {
		return nil, err
	}
	v, err := cbor.Decode(attestationObject)
	if err != nil {
		return nil, fmt.Errorf("webauthn: attestation object: %w", err)
	}
	obj, err := cbor.Map(v)
	if err != nil {
		return nil, err
	}
	fmtName, err1 := cbor.Text(obj, "fmt")
	rawAuth, err2 := cbor.Bytes(obj, "authData")
	stmtV, _ := cbor.Get(obj, "attStmt")
	stmt, err3 := cbor.Map(stmtV)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, fmt.Errorf("webauthn: attestation object: %w", err)
	}
	ad, err := ParseAuthData(rawAuth)
	if err != nil {
		return nil, err
	}
	if err := c.checkAuthData(ad); err != nil {
		return nil, err
	}
	if ad.Flags&FlagAT == 0 {
		return nil, errors.New("webauthn: registration carries no credential")
	}
	pub, err := ParsePublicKey(ad.PublicKey)
	if err != nil {
		return nil, err
	}
	if !c.algAllowed(pub.Alg) {
		return nil, fmt.Errorf("webauthn: algorithm %d not allowed", pub.Alg)
	}
	reg := &Registration{
		CredentialID: ad.CredentialID, PublicKey: ad.PublicKey, Alg: pub.Alg,
		AAGUID: ad.AAGUID, SignCount: ad.SignCount, Flags: ad.Flags, AttestationFormat: fmtName,
	}
	cdHash := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte(nil), rawAuth...), cdHash[:]...)

	switch fmtName {
	case "none":
		if len(stmt) != 0 {
			return nil, errors.New("webauthn: \"none\" attestation with a statement")
		}
	case "packed":
		if err := c.verifyPacked(reg, stmt, pub, signed); err != nil {
			return nil, err
		}
	}
	// Untrusted or absent attestation is not an error here: a key without
	// it still registers (an ordinary user's passkey), and the caller holds
	// the accounts that need more to AttestationTrusted. Formats other
	// than "packed" are not evaluated, so they never set it, whatever
	// certificates they carry.
	return reg, nil
}

// maxRSABits is the largest RSA key of an intermediate certificate that an
// attestation chain is followed through: crypto/tls's limit for a peer's
// certificates. The client sends these certificates, crypto/x509 has no limit
// of its own, and checking a signature takes time that grows with the square
// of the key's size.
const maxRSABits = 8192

// maxAttestationCerts is how many certificates an attestation statement may
// carry. The client sends them, and each one more is another crypto/x509 may
// try to build a chain through. Real keys send one or two.
const maxAttestationCerts = 8

// Attestation certificate extension carrying the AAGUID.
var oidFIDOAAGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

func (c *Config) verifyPacked(reg *Registration, stmt map[any]any, cred *PublicKey, signed []byte) error {
	alg, err1 := cbor.Int(stmt, "alg")
	sig, err2 := cbor.Bytes(stmt, "sig")
	if err := errors.Join(err1, err2); err != nil {
		return fmt.Errorf("webauthn: packed attestation: %w", err)
	}
	x5cV, hasX5C := cbor.Get(stmt, "x5c")
	if !hasX5C {
		// Self attestation: signed with the credential key itself.
		if int(alg) != cred.Alg {
			return errors.New("webauthn: self attestation algorithm differs from the credential's")
		}
		if !cred.Verify(signed, sig) {
			return errors.New("webauthn: self attestation signature invalid")
		}
		reg.AttestationVerified = true
		return nil
	}
	chain, ok := x5cV.([]any)
	if !ok || len(chain) == 0 {
		return errors.New("webauthn: packed attestation: bad x5c")
	}
	if len(chain) > maxAttestationCerts {
		return fmt.Errorf("webauthn: packed attestation: %d certificates, at most %d are accepted", len(chain), maxAttestationCerts)
	}
	var certs []*x509.Certificate
	for _, e := range chain {
		der, ok := e.([]byte)
		if !ok {
			return errors.New("webauthn: packed attestation: x5c entry is not bytes")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("webauthn: attestation certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	leaf := certs[0]
	var sigAlg x509.SignatureAlgorithm
	switch alg {
	case AlgES256:
		sigAlg = x509.ECDSAWithSHA256
	case AlgEdDSA:
		sigAlg = x509.PureEd25519
	default:
		// An attestation signature this package can't check (RS256, say)
		// is treated like a format it does not evaluate: the key
		// registers, with nothing vouching for it.
		return nil
	}
	if err := leaf.CheckSignature(sigAlg, signed, sig); err != nil {
		return fmt.Errorf("webauthn: attestation signature invalid: %w", err)
	}
	// Certificate requirements (WebAuthn §8.2.1).
	if leaf.Version != 3 || leaf.IsCA || !slices.Contains(leaf.Subject.OrganizationalUnit, "Authenticator Attestation") {
		return errors.New("webauthn: attestation certificate does not meet packed requirements")
	}
	namesModel := false
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidFIDOAAGUID) {
			var aaguid []byte
			if rest, err := asn1.Unmarshal(ext.Value, &aaguid); err != nil || len(rest) != 0 || !bytes.Equal(aaguid, reg.AAGUID[:]) {
				return errors.New("webauthn: attestation certificate AAGUID does not match")
			}
			namesModel = true
		}
	}
	reg.AttestationVerified = true
	if c.AttestationRoots != nil {
		inter := x509.NewCertPool()
		for _, ic := range certs[1:] {
			if k, ok := ic.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() > maxRSABits {
				continue // a chain that needs it is not trusted
			}
			inter.AddCert(ic)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: c.AttestationRoots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err == nil {
			reg.AttestationTrusted = true
			reg.AttestationNamesModel = namesModel
		}
	}
	return nil
}

// Assertion is a verified authentication.
type Assertion struct {
	Flags     byte
	SignCount uint32
	// CloneWarning is set when the authenticator's signature counter did
	// not increase although it is in use: a possible cloned key (§3a).
	CloneWarning bool
}

// VerifyAssertion verifies a navigator.credentials.get() response against
// a stored credential (WebAuthn §7.2). storedCount is the last signature
// counter seen for this credential.
func (c *Config) VerifyAssertion(challenge, clientDataJSON, authenticatorData, signature, storedKey []byte, storedCount uint32) (*Assertion, error) {
	if err := c.checkClientData(clientDataJSON, "webauthn.get", challenge); err != nil {
		return nil, err
	}
	ad, err := ParseAuthData(authenticatorData)
	if err != nil {
		return nil, err
	}
	if ad.Flags&FlagAT != 0 {
		return nil, errors.New("webauthn: assertion must not carry attested credential data")
	}
	if err := c.checkAuthData(ad); err != nil {
		return nil, err
	}
	pub, err := ParsePublicKey(storedKey)
	if err != nil {
		return nil, err
	}
	cdHash := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte(nil), authenticatorData...), cdHash[:]...)
	if !pub.Verify(signed, signature) {
		return nil, errors.New("webauthn: assertion signature invalid")
	}
	a := &Assertion{Flags: ad.Flags, SignCount: ad.SignCount}
	// A counter of 0 on both sides means the authenticator doesn't keep one.
	if (ad.SignCount != 0 || storedCount != 0) && ad.SignCount <= storedCount {
		a.CloneWarning = true
	}
	return a, nil
}
