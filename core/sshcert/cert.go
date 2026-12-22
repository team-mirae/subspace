// SPDX-License-Identifier: BSD-2-Clause

// Package sshcert serializes, signs and verifies OpenSSH certificates
// (OpenSSH PROTOCOL.certkeys) for short-lived user certificates and host
// certificates issued by per-tranche SSH CAs (docs/spec.md §3c, §7).
//
// Only Ed25519 CA keys are supported. Subject keys may be Ed25519 or ECDSA
// P-256. The package also writes the unencrypted openssh-key-v1 private key
// file the system ssh needs for an ephemeral key, and renders the
// known_hosts "@cert-authority" and TrustedUserCAKeys lines.
//
// Parsing is strict and canonical: a blob that parses re-marshals to exactly
// the same bytes. Anything OpenSSH would encode differently (unsorted or
// duplicate options, a nested empty option value, trailing bytes) is
// rejected.
package sshcert

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// CertType is the certificate's type field.
type CertType uint32

const (
	UserCert CertType = 1
	HostCert CertType = 2
)

func (t CertType) String() string {
	switch t {
	case UserCert:
		return "user"
	case HostCert:
		return "host"
	}
	return fmt.Sprintf("CertType(%d)", uint32(t))
}

// Forever is the ValidBefore value of a certificate that never expires.
const Forever = math.MaxUint64

// NonceSize is the length of the random nonce Sign fills in.
const NonceSize = 32

// minNonce is the shortest nonce Parse accepts.
const minNonce = 16

// Standard critical option and extension names.
const (
	OptionForceCommand   = "force-command"
	OptionSourceAddress  = "source-address"
	OptionVerifyRequired = "verify-required"

	ExtPermitX11Forwarding   = "permit-X11-forwarding"
	ExtPermitAgentForwarding = "permit-agent-forwarding"
	ExtPermitPortForwarding  = "permit-port-forwarding"
	ExtPermitPTY             = "permit-pty"
	ExtPermitUserRC          = "permit-user-rc"
	ExtNoTouchRequired       = "no-touch-required"
)

// knownCritical lists the critical options Verify understands. A user
// certificate with any other critical option is rejected, as the protocol
// requires.
var knownCritical = map[string]bool{
	OptionForceCommand:   true,
	OptionSourceAddress:  true,
	OptionVerifyRequired: true,
}

// Certificate is an OpenSSH certificate. Times are seconds since the Unix
// epoch, as on the wire; ValidBefore may be Forever.
//
// CriticalOptions and Extensions map a name to its value. A flag option
// (e.g. permit-pty) has the empty value and is encoded with empty data; a
// non-empty value (e.g. the force-command command line, or the comma
// separated CIDR list of source-address) is encoded as a nested string.
// Names are always written in sorted order.
type Certificate struct {
	Nonce           []byte
	Key             crypto.PublicKey // ed25519.PublicKey or P-256 *ecdsa.PublicKey
	Serial          uint64
	Type            CertType
	KeyID           string
	ValidPrincipals []string
	ValidAfter      uint64
	ValidBefore     uint64
	CriticalOptions map[string]string
	Extensions      map[string]string
	Reserved        []byte
	SignatureKey    ed25519.PublicKey // the CA key; set by Sign
	Signature       []byte            // raw 64-byte Ed25519 signature; set by Sign
}

// DefaultUserExtensions returns the extensions subspace grants a user
// certificate unless policy says otherwise: an interactive terminal only.
// Unlike ssh-keygen's defaults there is no agent, X11 or port forwarding and
// no ~/.ssh/rc (spec §7); ForwardingExtensions adds the forwarding ones.
func DefaultUserExtensions() map[string]string {
	return map[string]string{ExtPermitPTY: ""}
}

// ForwardingExtensions returns DefaultUserExtensions plus agent, X11 and
// port forwarding, for certificates whose policy grants forwarding.
func ForwardingExtensions() map[string]string {
	m := DefaultUserExtensions()
	m[ExtPermitAgentForwarding] = ""
	m[ExtPermitPortForwarding] = ""
	m[ExtPermitX11Forwarding] = ""
	return m
}

// TargetPrincipal is the principal that lets login log in to the host
// named fqdn and no other: "login@fqdn". Subspace sshds accept exactly this
// principal for a login (an AuthorizedPrincipalsCommand printing
// %u@<fqdn>), so a certificate issued for one host is refused by every
// other host that trusts the same tranche user CA.
func TargetPrincipal(login, fqdn string) string {
	return login + "@" + fqdn
}

// certTypeName returns the certificate key type for the subject key.
func certTypeName(key crypto.PublicKey) (string, error) {
	typ, err := KeyType(key)
	if err != nil {
		return "", err
	}
	switch typ {
	case KeyTypeEd25519:
		return CertTypeEd25519, nil
	case KeyTypeECDSAP256:
		return CertTypeECDSAP256, nil
	}
	return "", fmt.Errorf("sshcert: no certificate type for %s", typ)
}

func appendOptions(b []byte, m map[string]string) ([]byte, error) {
	names := make([]string, 0, len(m))
	for k := range m {
		if k == "" {
			return nil, errors.New("sshcert: empty option name")
		}
		names = append(names, k)
	}
	slices.Sort(names)
	var inner []byte
	for _, k := range names {
		inner = appendString(inner, []byte(k))
		if v := m[k]; v == "" {
			inner = appendString(inner, nil)
		} else {
			inner = appendString(inner, appendString(nil, []byte(v)))
		}
	}
	return appendString(b, inner), nil
}

func readOptions(b []byte) (map[string]string, error) {
	var m map[string]string
	prev := ""
	for len(b) > 0 {
		name, rest, ok := readString(b)
		if !ok {
			return nil, errors.New("sshcert: truncated option name")
		}
		data, rest, ok := readString(rest)
		if !ok {
			return nil, errors.New("sshcert: truncated option data")
		}
		b = rest
		n := string(name)
		if n == "" {
			return nil, errors.New("sshcert: empty option name")
		}
		if m != nil && n <= prev {
			return nil, fmt.Errorf("sshcert: option %q out of order or duplicated", n)
		}
		prev = n
		v := ""
		if len(data) > 0 {
			val, rest, ok := readString(data)
			if !ok || len(rest) != 0 {
				return nil, fmt.Errorf("sshcert: option %q: data is not a single string", n)
			}
			if len(val) == 0 {
				return nil, fmt.Errorf("sshcert: option %q: non-canonical empty value", n)
			}
			v = string(val)
		}
		if m == nil {
			m = make(map[string]string)
		}
		m[n] = v
	}
	return m, nil
}

// signedBytes returns the encoding of everything the signature covers.
func (c *Certificate) signedBytes() ([]byte, error) {
	typ, err := certTypeName(c.Key)
	if err != nil {
		return nil, err
	}
	if len(c.SignatureKey) != ed25519.PublicKeySize {
		return nil, errors.New("sshcert: certificate has no Ed25519 signature key")
	}
	b := appendString(nil, []byte(typ))
	b = appendString(b, c.Nonce)
	if b, err = appendKeyFields(b, c.Key); err != nil {
		return nil, err
	}
	b = appendUint64(b, c.Serial)
	b = appendUint32(b, uint32(c.Type))
	b = appendString(b, []byte(c.KeyID))
	var principals []byte
	for _, p := range c.ValidPrincipals {
		principals = appendString(principals, []byte(p))
	}
	b = appendString(b, principals)
	b = appendUint64(b, c.ValidAfter)
	b = appendUint64(b, c.ValidBefore)
	if b, err = appendOptions(b, c.CriticalOptions); err != nil {
		return nil, err
	}
	if b, err = appendOptions(b, c.Extensions); err != nil {
		return nil, err
	}
	b = appendString(b, c.Reserved)
	sigKey, err := MarshalPublicKey(c.SignatureKey)
	if err != nil {
		return nil, err
	}
	return appendString(b, sigKey), nil
}

func signatureBlob(sig []byte) []byte {
	return appendString(appendString(nil, []byte(KeyTypeEd25519)), sig)
}

// Sign fills in the nonce (if empty), the signature key and the signature.
// It refuses certificates OpenSSH would treat as dangerously broad or
// malformed: no principals (OpenSSH reads that as "any principal"), an empty
// principal, one that some reader could take for a list or a pattern (a
// comma, *, ?, !, a space or a control character: a principal is always one
// login or one host name here), a bad type, an empty validity window, or
// critical options on a host certificate.
func Sign(c *Certificate, ca ed25519.PrivateKey) error {
	if len(ca) != ed25519.PrivateKeySize {
		return errors.New("sshcert: bad CA private key")
	}
	if c.Type != UserCert && c.Type != HostCert {
		return fmt.Errorf("sshcert: bad certificate type %d", c.Type)
	}
	if len(c.ValidPrincipals) == 0 {
		return errors.New("sshcert: refusing to sign a certificate with no principals")
	}
	for _, p := range c.ValidPrincipals {
		if p == "" {
			return errors.New("sshcert: empty principal")
		}
		if strings.ContainsFunc(p, func(r rune) bool { return r <= ' ' || r == 0x7f || strings.ContainsRune(",*?!", r) }) {
			return fmt.Errorf("sshcert: principal %q is not one plain name", p)
		}
	}
	if c.ValidAfter >= c.ValidBefore {
		return errors.New("sshcert: ValidAfter must be before ValidBefore")
	}
	if c.Type == HostCert && len(c.CriticalOptions) != 0 {
		return errors.New("sshcert: host certificates have no critical options")
	}
	if len(c.Nonce) == 0 {
		c.Nonce = make([]byte, NonceSize)
		rand.Read(c.Nonce)
	} else if len(c.Nonce) < minNonce {
		return errors.New("sshcert: nonce too short")
	}
	c.SignatureKey = ca.Public().(ed25519.PublicKey)
	msg, err := c.signedBytes()
	if err != nil {
		c.SignatureKey = nil
		return err
	}
	c.Signature = ed25519.Sign(ca, msg)
	return nil
}

// Blob returns the certificate's wire encoding. The certificate must be
// signed.
func (c *Certificate) Blob() ([]byte, error) {
	msg, err := c.signedBytes()
	if err != nil {
		return nil, err
	}
	if len(c.Signature) != ed25519.SignatureSize {
		return nil, errors.New("sshcert: certificate is not signed")
	}
	return appendString(msg, signatureBlob(c.Signature)), nil
}

// Marshal returns the certificate as a cert.pub file: one line
// "ssh-ed25519-cert-v01@openssh.com AAAA..." with a trailing newline.
func (c *Certificate) Marshal() ([]byte, error) {
	blob, err := c.Blob()
	if err != nil {
		return nil, err
	}
	typ, _ := certTypeName(c.Key)
	s, err := textLine(typ, blob, "")
	if err != nil {
		return nil, err
	}
	return []byte(s + "\n"), nil
}

// Parse parses a certificate line as found in a *-cert.pub file. The
// comment, if any, is ignored. Parse does not check the signature; call
// Verify.
func Parse(line []byte) (*Certificate, error) {
	_, blob, _, err := splitTextLine(line)
	if err != nil {
		return nil, err
	}
	return ParseBlob(blob)
}

// ParseBlob parses a certificate's wire encoding.
func ParseBlob(blob []byte) (*Certificate, error) {
	c := new(Certificate)
	typ, b, ok := readString(blob)
	if !ok {
		return nil, errors.New("sshcert: truncated certificate")
	}
	var keyType string
	switch string(typ) {
	case CertTypeEd25519:
		keyType = KeyTypeEd25519
	case CertTypeECDSAP256:
		keyType = KeyTypeECDSAP256
	default:
		return nil, fmt.Errorf("sshcert: unsupported certificate type %q", typ)
	}
	trunc := func(field string) error { return fmt.Errorf("sshcert: truncated certificate (%s)", field) }
	var nonce []byte
	if nonce, b, ok = readString(b); !ok {
		return nil, trunc("nonce")
	}
	if len(nonce) < minNonce {
		return nil, errors.New("sshcert: nonce too short")
	}
	c.Nonce = bytes.Clone(nonce)
	var err error
	if c.Key, b, err = readKeyFields(keyType, b); err != nil {
		return nil, err
	}
	if c.Serial, b, ok = readUint64(b); !ok {
		return nil, trunc("serial")
	}
	var t uint32
	if t, b, ok = readUint32(b); !ok {
		return nil, trunc("type")
	}
	c.Type = CertType(t)
	if c.Type != UserCert && c.Type != HostCert {
		return nil, fmt.Errorf("sshcert: bad certificate type %d", t)
	}
	var keyID, principals, crit, ext, reserved, sigKey, sig []byte
	if keyID, b, ok = readString(b); !ok {
		return nil, trunc("key id")
	}
	c.KeyID = string(keyID)
	if principals, b, ok = readString(b); !ok {
		return nil, trunc("principals")
	}
	for len(principals) > 0 {
		var p []byte
		if p, principals, ok = readString(principals); !ok {
			return nil, trunc("principal")
		}
		if len(p) == 0 {
			return nil, errors.New("sshcert: empty principal")
		}
		c.ValidPrincipals = append(c.ValidPrincipals, string(p))
	}
	if c.ValidAfter, b, ok = readUint64(b); !ok {
		return nil, trunc("valid after")
	}
	if c.ValidBefore, b, ok = readUint64(b); !ok {
		return nil, trunc("valid before")
	}
	if crit, b, ok = readString(b); !ok {
		return nil, trunc("critical options")
	}
	if c.CriticalOptions, err = readOptions(crit); err != nil {
		return nil, err
	}
	if ext, b, ok = readString(b); !ok {
		return nil, trunc("extensions")
	}
	if c.Extensions, err = readOptions(ext); err != nil {
		return nil, err
	}
	if reserved, b, ok = readString(b); !ok {
		return nil, trunc("reserved")
	}
	if len(reserved) > 0 {
		c.Reserved = bytes.Clone(reserved)
	}
	if sigKey, b, ok = readString(b); !ok {
		return nil, trunc("signature key")
	}
	ca, err := ParsePublicKey(sigKey)
	if err != nil {
		return nil, fmt.Errorf("sshcert: signature key: %w", err)
	}
	edCA, isEd := ca.(ed25519.PublicKey)
	if !isEd {
		return nil, errors.New("sshcert: only Ed25519 CA keys are supported")
	}
	c.SignatureKey = edCA
	if sig, b, ok = readString(b); !ok {
		return nil, trunc("signature")
	}
	if len(b) != 0 {
		return nil, errors.New("sshcert: trailing bytes after certificate")
	}
	format, raw, ok := readString(sig)
	if !ok || string(format) != KeyTypeEd25519 {
		return nil, errors.New("sshcert: signature is not ssh-ed25519")
	}
	raw, rest, ok := readString(raw)
	if !ok || len(rest) != 0 || len(raw) != ed25519.SignatureSize {
		return nil, errors.New("sshcert: malformed ssh-ed25519 signature")
	}
	c.Signature = bytes.Clone(raw)
	return c, nil
}

// Verify checks that c was signed by ca, is of type want, is valid at now
// (ValidAfter <= now < ValidBefore, as OpenSSH checks it), lists principal
// among its principals (exact match; an empty principal list matches
// nothing), and carries no critical option this package doesn't know. It
// does not evaluate source-address, force-command or verify-required: those
// are for sshd at connection time.
func (c *Certificate) Verify(ca ed25519.PublicKey, now time.Time, principal string, want CertType) error {
	if len(ca) != ed25519.PublicKeySize {
		return errors.New("sshcert: bad CA public key")
	}
	if !ca.Equal(c.SignatureKey) {
		return errors.New("sshcert: certificate is not signed by this CA")
	}
	msg, err := c.signedBytes()
	if err != nil {
		return err
	}
	if len(c.Signature) != ed25519.SignatureSize || !ed25519.Verify(ca, msg, c.Signature) {
		return errors.New("sshcert: bad signature")
	}
	if len(c.Nonce) < minNonce {
		return errors.New("sshcert: nonce too short")
	}
	if c.Type != want {
		return fmt.Errorf("sshcert: certificate is a %s certificate, want %s", c.Type, want)
	}
	if now.Unix() < 0 {
		return errors.New("sshcert: time before the epoch")
	}
	t := uint64(now.Unix())
	if t < c.ValidAfter {
		return errors.New("sshcert: certificate is not yet valid")
	}
	if t >= c.ValidBefore {
		return errors.New("sshcert: certificate has expired")
	}
	if principal == "" || !slices.Contains(c.ValidPrincipals, principal) {
		return fmt.Errorf("sshcert: principal %q not in certificate", principal)
	}
	for name := range c.CriticalOptions {
		if c.Type == HostCert {
			return errors.New("sshcert: host certificate with critical options")
		}
		if !knownCritical[name] {
			return fmt.Errorf("sshcert: unknown critical option %q", name)
		}
	}
	if c.SignatureKey.Equal(c.Key) {
		return errors.New("sshcert: certificate signed by its own subject key")
	}
	return nil
}
