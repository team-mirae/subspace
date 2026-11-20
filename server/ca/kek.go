// SPDX-License-Identifier: BSD-2-Clause

package ca

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// KEK is the key-encryption key that seals every CA private key at rest
// (spec §3d). It lives in HYPERSPACE_KEK_FILE (mode 0400) and is escrowed in
// AWS Secrets Manager by host tooling; it is never written to the store or to
// backups.
type KEK struct {
	aead cipher.AEAD
}

// KEKSize is the KEK length in bytes (AES-256).
const KEKSize = 32

// GenerateKEKFile writes a new random KEK (64 hex characters) to path with
// mode 0400. It refuses to overwrite an existing file.
func GenerateKEKFile(path string) error {
	k := make([]byte, KEKSize)
	if _, err := rand.Read(k); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(hex.EncodeToString(k) + "\n")
	clear(k)
	return err
}

// LoadKEK reads a KEK file.
func LoadKEK(path string) (*KEK, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	clear(b)
	if err != nil || len(k) != KEKSize {
		return nil, fmt.Errorf("%s: want %d bytes as hex", path, KEKSize)
	}
	return NewKEK(k)
}

// NewKEK wraps raw key bytes.
func NewKEK(k []byte) (*KEK, error) {
	if len(k) != KEKSize {
		return nil, errors.New("ca: KEK must be 32 bytes")
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &KEK{aead: a}, nil
}

// Seal encrypts plaintext, bound to name (the key's id) so sealed blobs
// can't be swapped between keys.
func (k *KEK) Seal(name string, plaintext []byte) []byte {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return k.aead.Seal(nonce, nonce, plaintext, []byte("subspace-key:"+name))
}

// Open decrypts a sealed blob.
func (k *KEK) Open(name string, blob []byte) ([]byte, error) {
	n := k.aead.NonceSize()
	if len(blob) < n+k.aead.Overhead() {
		return nil, errors.New("ca: sealed key too short")
	}
	pt, err := k.aead.Open(nil, blob[:n], blob[n:], []byte("subspace-key:"+name))
	if err != nil {
		return nil, fmt.Errorf("ca: cannot unseal %s (wrong KEK?)", name)
	}
	return pt, nil
}

// SealBackup encrypts a store backup. The KEK is never part of a backup, so
// restoring needs both the backup (S3) and the KEK (Secrets Manager).
func (k *KEK) SealBackup(data []byte) []byte {
	return append([]byte("SSBK1\n"), k.Seal("backup", data)...)
}

// OpenBackup decrypts a backup.
func (k *KEK) OpenBackup(blob []byte) ([]byte, error) {
	rest, ok := bytes.CutPrefix(blob, []byte("SSBK1\n"))
	if !ok {
		return nil, errors.New("ca: not a hyperspace backup")
	}
	return k.Open("backup", rest)
}
