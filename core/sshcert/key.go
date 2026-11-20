// SPDX-License-Identifier: BSD-2-Clause

package sshcert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Key and certificate type names (OpenSSH PROTOCOL.certkeys).
const (
	KeyTypeEd25519    = "ssh-ed25519"
	KeyTypeECDSAP256  = "ecdsa-sha2-nistp256"
	CertTypeEd25519   = "ssh-ed25519-cert-v01@openssh.com"
	CertTypeECDSAP256 = "ecdsa-sha2-nistp256-cert-v01@openssh.com"

	curveP256 = "nistp256"
)

var b64 = base64.StdEncoding.Strict()

// KeyType returns the OpenSSH type name of a supported public key:
// ed25519.PublicKey or a P-256 *ecdsa.PublicKey.
func KeyType(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", errors.New("sshcert: bad ed25519 public key length")
		}
		return KeyTypeEd25519, nil
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() {
			return "", errors.New("sshcert: only P-256 ECDSA keys are supported")
		}
		return KeyTypeECDSAP256, nil
	}
	return "", fmt.Errorf("sshcert: unsupported public key type %T", pub)
}

// appendKeyFields appends the type-specific public key fields (everything
// after the type name in a plain key blob).
func appendKeyFields(b []byte, pub crypto.PublicKey) ([]byte, error) {
	if _, err := KeyType(pub); err != nil {
		return nil, err
	}
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return appendString(b, k), nil
	case *ecdsa.PublicKey:
		q, err := k.Bytes()
		if err != nil {
			return nil, fmt.Errorf("sshcert: %w", err)
		}
		b = appendString(b, []byte(curveP256))
		return appendString(b, q), nil
	}
	panic("unreachable")
}

// readKeyFields parses the type-specific fields for plain key type typ.
func readKeyFields(typ string, b []byte) (crypto.PublicKey, []byte, error) {
	switch typ {
	case KeyTypeEd25519:
		k, rest, ok := readString(b)
		if !ok || len(k) != ed25519.PublicKeySize {
			return nil, nil, errors.New("sshcert: bad ed25519 public key")
		}
		return ed25519.PublicKey(bytes.Clone(k)), rest, nil
	case KeyTypeECDSAP256:
		curve, rest, ok := readString(b)
		if !ok || string(curve) != curveP256 {
			return nil, nil, errors.New("sshcert: bad ecdsa curve name")
		}
		q, rest, ok := readString(rest)
		if !ok {
			return nil, nil, errors.New("sshcert: truncated ecdsa public key")
		}
		k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), q)
		if err != nil {
			return nil, nil, fmt.Errorf("sshcert: bad ecdsa public key: %w", err)
		}
		return k, rest, nil
	}
	return nil, nil, fmt.Errorf("sshcert: unsupported key type %q", typ)
}

// MarshalPublicKey returns the OpenSSH wire encoding (the "key blob") of pub.
func MarshalPublicKey(pub crypto.PublicKey) ([]byte, error) {
	typ, err := KeyType(pub)
	if err != nil {
		return nil, err
	}
	return appendKeyFields(appendString(nil, []byte(typ)), pub)
}

// ParsePublicKey parses a plain (non-certificate) OpenSSH key blob. Trailing
// bytes are an error.
func ParsePublicKey(blob []byte) (crypto.PublicKey, error) {
	typ, rest, ok := readString(blob)
	if !ok {
		return nil, errors.New("sshcert: truncated key blob")
	}
	pub, rest, err := readKeyFields(string(typ), rest)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errors.New("sshcert: trailing bytes after public key")
	}
	return pub, nil
}

// Fingerprint returns the OpenSSH SHA256 fingerprint ("SHA256:...", as
// printed by ssh-keygen -l) of a key blob.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// validComment reports whether s can sit at the end of a one-line key entry.
func validComment(s string) bool { return !strings.ContainsAny(s, "\r\n\x00") }

// MarshalAuthorizedKey renders pub in the authorized_keys / known_hosts text
// form "ssh-ed25519 AAAA... comment" (no trailing newline). The comment may
// be empty.
func MarshalAuthorizedKey(pub crypto.PublicKey, comment string) (string, error) {
	blob, err := MarshalPublicKey(pub)
	if err != nil {
		return "", err
	}
	typ, _ := KeyType(pub)
	return textLine(typ, blob, comment)
}

func textLine(typ string, blob []byte, comment string) (string, error) {
	if !validComment(comment) {
		return "", errors.New("sshcert: comment must not contain line breaks or NUL")
	}
	s := typ + " " + b64.EncodeToString(blob)
	if comment != "" {
		s += " " + comment
	}
	return s, nil
}

// cutField returns the first space- or tab-separated field of s and the rest.
func cutField(s string) (field, rest string) {
	s = strings.TrimLeft(s, " \t")
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i], s[i:]
	}
	return s, ""
}

// splitTextLine splits "type base64 [comment]" (one line; a single trailing
// newline is allowed) and returns the decoded blob after checking that the
// outer type name matches the one inside the blob.
func splitTextLine(line []byte) (typ string, blob []byte, comment string, err error) {
	s := string(line)
	s = strings.TrimSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\r")
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", nil, "", errors.New("sshcert: expected a single line")
	}
	typ, s = cutField(s)
	enc, s := cutField(s)
	comment = strings.Trim(s, " \t")
	if typ == "" || enc == "" {
		return "", nil, "", errors.New("sshcert: expected \"type base64 [comment]\"")
	}
	blob, err = b64.DecodeString(enc)
	if err != nil {
		return "", nil, "", fmt.Errorf("sshcert: bad base64: %w", err)
	}
	inner, _, ok := readString(blob)
	if !ok || string(inner) != typ {
		return "", nil, "", fmt.Errorf("sshcert: key type %q does not match its encoding", typ)
	}
	return typ, blob, comment, nil
}

// ParseAuthorizedKey parses one "ssh-ed25519 AAAA... comment" line. Lines with
// authorized_keys options or known_hosts markers/host patterns in front are
// rejected; so are certificates (use Parse).
func ParseAuthorizedKey(line []byte) (pub crypto.PublicKey, comment string, err error) {
	_, blob, comment, err := splitTextLine(line)
	if err != nil {
		return nil, "", err
	}
	pub, err = ParsePublicKey(blob)
	if err != nil {
		return nil, "", err
	}
	return pub, comment, nil
}
