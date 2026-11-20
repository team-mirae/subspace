// SPDX-License-Identifier: BSD-2-Clause

package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
)

// b64 is base64url without padding, as JOSE requires (RFC 7515 §2).
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// jwk is the public JWK of a P-256 key (RFC 7517, RFC 7518 §6.2). The fields
// are declared in lexicographic order, so its JSON encoding is also the
// canonical input of the RFC 7638 thumbprint.
type jwk struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

var errKey = errors.New("acme: account key must be an ECDSA P-256 key")

func checkKey(k *ecdsa.PrivateKey) error {
	if k == nil || k.Curve != elliptic.P256() {
		return errKey
	}
	return nil
}

func jwkOf(pub *ecdsa.PublicKey) (jwk, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return jwk{}, errKey
	}
	e, err := pub.ECDH()
	if err != nil {
		return jwk{}, err
	}
	raw := e.Bytes() // 0x04 || X || Y, each coordinate padded to 32 bytes
	return jwk{Crv: "P-256", Kty: "EC", X: b64(raw[1:33]), Y: b64(raw[33:65])}, nil
}

// thumbprint is the RFC 7638 JWK thumbprint (SHA-256), base64url-encoded.
func thumbprint(pub *ecdsa.PublicKey) (string, error) {
	j, err := jwkOf(pub)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(j)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return b64(sum[:]), nil
}

// keyAuthorization is token || '.' || thumbprint (RFC 8555 §8.1).
func keyAuthorization(pub *ecdsa.PublicKey, token string) (string, error) {
	t, err := thumbprint(pub)
	if err != nil {
		return "", err
	}
	return token + "." + t, nil
}

type protectedHeader struct {
	Alg   string `json:"alg"`
	JWK   *jwk   `json:"jwk,omitempty"`
	Kid   string `json:"kid,omitempty"`
	Nonce string `json:"nonce"`
	URL   string `json:"url"`
}

type jws struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// signJWS returns a flattened JSON JWS (RFC 7515 §7.2.2) signed with ES256.
// The header carries jwk when kid is empty (newAccount, RFC 8555 §6.2) and
// kid otherwise. A nil payload yields the empty payload of a POST-as-GET
// request (RFC 8555 §6.3).
func signJWS(key *ecdsa.PrivateKey, kid, nonce, url string, payload []byte) ([]byte, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	h := protectedHeader{Alg: "ES256", Kid: kid, Nonce: nonce, URL: url}
	if kid == "" {
		j, err := jwkOf(&key.PublicKey)
		if err != nil {
			return nil, err
		}
		h.JWK = &j
	}
	hb, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	out := jws{Protected: b64(hb), Payload: b64(payload)}
	digest := sha256.Sum256([]byte(out.Protected + "." + out.Payload))
	der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	var sig struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 {
		return nil, errors.New("acme: malformed ECDSA signature")
	}
	// JWS ES256 wants the fixed-width R || S form (RFC 7518 §3.4).
	raw := make([]byte, 64)
	sig.R.FillBytes(raw[:32])
	sig.S.FillBytes(raw[32:])
	out.Signature = b64(raw)
	return json.Marshal(out)
}
