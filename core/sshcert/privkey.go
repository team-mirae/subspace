// SPDX-License-Identifier: BSD-2-Clause

package sshcert

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Unencrypted openssh-key-v1 private key files (OpenSSH PROTOCOL.key):
//
//	"openssh-key-v1\0"
//	string ciphername ("none")  string kdfname ("none")  string kdfoptions ("")
//	uint32 number of keys (1)
//	string public key blob
//	string private section:
//	    uint32 checkint, uint32 checkint (equal, random)
//	    string "ssh-ed25519"  string pub (32)  string seed||pub (64)  string comment
//	    padding 1, 2, 3, ... up to a multiple of the cipher block size (8)
//
// wrapped in PEM as "OPENSSH PRIVATE KEY".

const (
	privMagic   = "openssh-key-v1\x00"
	pemType     = "OPENSSH PRIVATE KEY"
	privBlockSz = 8
)

// MarshalPrivateKey encodes an Ed25519 private key as an unencrypted
// OpenSSH private key file, usable with ssh -i and ssh-keygen. Write it with
// mode 0600: ssh refuses keys other users can read.
func MarshalPrivateKey(key ed25519.PrivateKey, comment string) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("sshcert: bad ed25519 private key")
	}
	if !validComment(comment) {
		return nil, errors.New("sshcert: comment must not contain line breaks or NUL")
	}
	pub := key.Public().(ed25519.PublicKey)
	pubBlob, _ := MarshalPublicKey(pub)

	var check [4]byte
	rand.Read(check[:])
	priv := append(check[:], check[:]...)
	priv = appendString(priv, []byte(KeyTypeEd25519))
	priv = appendString(priv, pub)
	priv = appendString(priv, key)
	priv = appendString(priv, []byte(comment))
	for i := byte(1); len(priv)%privBlockSz != 0; i++ {
		priv = append(priv, i)
	}

	b := []byte(privMagic)
	b = appendString(b, []byte("none"))
	b = appendString(b, []byte("none"))
	b = appendString(b, nil)
	b = appendUint32(b, 1)
	b = appendString(b, pubBlob)
	b = appendString(b, priv)
	return pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: b}), nil
}

// ParsePrivateKey decodes an unencrypted OpenSSH Ed25519 private key file
// (as written by MarshalPrivateKey or ssh-keygen -N ”). Encrypted keys,
// other key types and malformed files are rejected.
func ParsePrivateKey(data []byte) (ed25519.PrivateKey, string, error) {
	blk, rest := pem.Decode(data)
	if blk == nil || blk.Type != pemType || len(blk.Headers) != 0 {
		return nil, "", errors.New("sshcert: not an OpenSSH private key")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", errors.New("sshcert: trailing data after private key")
	}
	b, ok := bytes.CutPrefix(blk.Bytes, []byte(privMagic))
	if !ok {
		return nil, "", errors.New("sshcert: bad openssh-key-v1 magic")
	}
	var cipher, kdf, kdfOpts, pubBlob, priv []byte
	cipher, b, ok = readString(b)
	if ok {
		kdf, b, ok = readString(b)
	}
	if ok {
		kdfOpts, b, ok = readString(b)
	}
	if !ok {
		return nil, "", errors.New("sshcert: truncated private key")
	}
	if string(cipher) != "none" || string(kdf) != "none" || len(kdfOpts) != 0 {
		return nil, "", errors.New("sshcert: encrypted private keys are not supported")
	}
	n, b, ok := readUint32(b)
	if !ok || n != 1 {
		return nil, "", errors.New("sshcert: expected exactly one key")
	}
	if pubBlob, b, ok = readString(b); !ok {
		return nil, "", errors.New("sshcert: truncated private key")
	}
	if priv, b, ok = readString(b); !ok || len(b) != 0 {
		return nil, "", errors.New("sshcert: malformed private key")
	}
	pubOuter, err := ParsePublicKey(pubBlob)
	if err != nil {
		return nil, "", err
	}
	if len(priv)%privBlockSz != 0 || len(priv) < 8 {
		return nil, "", errors.New("sshcert: bad private section length")
	}
	if binary.BigEndian.Uint32(priv) != binary.BigEndian.Uint32(priv[4:]) {
		return nil, "", errors.New("sshcert: private key checkints differ")
	}
	p := priv[8:]
	var typ, pub, sk, comment []byte
	typ, p, ok = readString(p)
	if ok {
		pub, p, ok = readString(p)
	}
	if ok {
		sk, p, ok = readString(p)
	}
	if ok {
		comment, p, ok = readString(p)
	}
	if !ok {
		return nil, "", errors.New("sshcert: truncated private section")
	}
	if string(typ) != KeyTypeEd25519 {
		return nil, "", fmt.Errorf("sshcert: unsupported private key type %q", typ)
	}
	if len(pub) != ed25519.PublicKeySize || len(sk) != ed25519.PrivateKeySize {
		return nil, "", errors.New("sshcert: bad ed25519 key lengths")
	}
	if len(p) >= privBlockSz {
		return nil, "", errors.New("sshcert: too much padding")
	}
	for i, c := range p {
		if c != byte(i+1) {
			return nil, "", errors.New("sshcert: bad padding")
		}
	}
	key := ed25519.NewKeyFromSeed(sk[:ed25519.SeedSize])
	if subtle.ConstantTimeCompare(key, sk) != 1 {
		return nil, "", errors.New("sshcert: private key does not match its public half")
	}
	if !key.Public().(ed25519.PublicKey).Equal(pubOuter) || !bytes.Equal(pub, key[ed25519.SeedSize:]) {
		return nil, "", errors.New("sshcert: public key does not match private key")
	}
	return key, string(comment), nil
}

// KnownHostsCALine returns a known_hosts line that trusts ca to sign host
// certificates for hosts matching pattern, e.g.
//
//	@cert-authority *.core.subspace.teammirae.dev ssh-ed25519 AAAA...
//
// pattern is an OpenSSH host pattern list (comma separated, * and ?
// wildcards, ! negation); it must not contain whitespace.
func KnownHostsCALine(pattern string, ca ed25519.PublicKey) (string, error) {
	if pattern == "" || strings.ContainsAny(pattern, " \t\r\n\x00#") {
		return "", errors.New("sshcert: bad known_hosts host pattern")
	}
	key, err := MarshalAuthorizedKey(ca, "")
	if err != nil {
		return "", err
	}
	return "@cert-authority " + pattern + " " + key, nil
}

// TrustedUserCAKeysLine returns one line for sshd's TrustedUserCAKeys file
// ("ssh-ed25519 AAAA... comment"; the file holds one CA key per line).
func TrustedUserCAKeysLine(ca ed25519.PublicKey, comment string) (string, error) {
	return MarshalAuthorizedKey(crypto.PublicKey(ca), comment)
}
