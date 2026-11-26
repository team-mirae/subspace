// SPDX-License-Identifier: BSD-2-Clause

package ca

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// KEK is the key-encryption key that seals every CA private key at rest
// (spec §3d). It lives in HYPERSPACE_KEK_FILE (mode 0400) and is escrowed in
// AWS Secrets Manager by host tooling; it is never written to the store or to
// backups.
type KEK struct {
	aead cipher.AEAD
	// derive keys Derive: itself derived from the KEK, one way, so a
	// secret handed out by Derive says nothing about the KEK.
	derive []byte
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
	m := hmac.New(sha256.New, k)
	m.Write([]byte("subspace-kek-derive-v1"))
	return &KEK{aead: a, derive: m.Sum(nil)}, nil
}

// Derive returns a 32-byte secret for the purpose named by label: the same
// one at every start and after a restore, for as long as the KEK is the
// same, and never stored anywhere. Different labels give unrelated secrets.
func (k *KEK) Derive(label string) []byte {
	m := hmac.New(sha256.New, k.derive)
	m.Write([]byte(label))
	return m.Sum(nil)
}

// Seal encrypts plaintext, bound to name (the key's id) so sealed blobs
// can't be swapped between keys.
func (k *KEK) Seal(name string, plaintext []byte) []byte {
	return k.seal([]byte("subspace-key:"+name), plaintext)
}

func (k *KEK) seal(aad, plaintext []byte) []byte {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return k.aead.Seal(nonce, nonce, plaintext, aad)
}

// Open decrypts a sealed blob.
func (k *KEK) Open(name string, blob []byte) ([]byte, error) {
	pt, err := k.open([]byte("subspace-key:"+name), blob)
	if err != nil {
		return nil, fmt.Errorf("ca: cannot unseal %s (wrong KEK?)", name)
	}
	return pt, nil
}

func (k *KEK) open(aad, blob []byte) ([]byte, error) {
	n := k.aead.NonceSize()
	if len(blob) < n+k.aead.Overhead() {
		return nil, errors.New("ca: sealed data too short")
	}
	return k.aead.Open(nil, blob[:n], blob[n:], aad)
}

// A backup file is one of:
//
//	"SSBK1\n" | sealed(backup)                       until v0.5.7
//	"SSBK2\n" | uint32 BE: len(header) | header | sealed(backup)
//
// where header is the JSON of BackupHeader and, in the second form, the
// seal's associated data. Every SSBK1 backup was sealed with the same
// associated data, so nothing but the file name (which anyone who can write
// to the bucket can change) said which one a file was (finding #69).
const (
	backupMagic1    = "SSBK1\n"
	backupMagic2    = "SSBK2\n"
	backupAAD2      = "subspace-backup:2\n"
	maxBackupHeader = 4096
)

// BackupHeader is what a backup file says about itself in the clear: the
// store sequence and the time of the snapshot inside. It is readable
// without the KEK (ReadBackupHeader), and bound to the content with it: a
// file whose header was changed, or was moved onto another backup, does not
// open.
type BackupHeader struct {
	// Format is 2; 1 for a backup from before headers existed, which says
	// nothing about itself (Seq and Time are zero: the snapshot inside
	// still carries them, see store.ReadBackupInfo).
	Format int       `json:"format"`
	Seq    uint64    `json:"seq"`
	Time   time.Time `json:"time"`
}

// SealBackup encrypts a store backup taken at store sequence seq and time
// at. The KEK is never part of a backup, so restoring needs both the backup
// (S3) and the KEK (Secrets Manager).
func (k *KEK) SealBackup(data []byte, seq uint64, at time.Time) []byte {
	header, err := json.Marshal(BackupHeader{Format: 2, Seq: seq, Time: at.UTC()})
	if err != nil {
		panic(err) // a struct of an int, a uint64 and a time
	}
	out := append([]byte(backupMagic2), binary.BigEndian.AppendUint32(nil, uint32(len(header)))...)
	out = append(out, header...)
	return append(out, k.seal(append([]byte(backupAAD2), header...), data)...)
}

// splitBackup returns a backup file's header (as written, for the
// associated data) and its sealed part.
func splitBackup(blob []byte) (BackupHeader, []byte, []byte, error) {
	if rest, ok := bytes.CutPrefix(blob, []byte(backupMagic1)); ok {
		return BackupHeader{Format: 1}, nil, rest, nil
	}
	rest, ok := bytes.CutPrefix(blob, []byte(backupMagic2))
	if !ok {
		return BackupHeader{}, nil, nil, errors.New("ca: not a hyperspace backup")
	}
	if len(rest) < 4 {
		return BackupHeader{}, nil, nil, errors.New("ca: backup is cut short")
	}
	n := binary.BigEndian.Uint32(rest)
	if n > maxBackupHeader || int(n) > len(rest)-4 {
		return BackupHeader{}, nil, nil, errors.New("ca: backup header is damaged")
	}
	raw := rest[4 : 4+n]
	var h BackupHeader
	if err := json.Unmarshal(raw, &h); err != nil || h.Format != 2 {
		return BackupHeader{}, nil, nil, errors.New("ca: backup header is not readable (a backup from a newer version?)")
	}
	return h, raw, rest[4+n:], nil
}

// ReadBackupHeader returns what a backup file says about itself, without
// the KEK. Nothing vouches for it until OpenBackup has opened the file.
func ReadBackupHeader(blob []byte) (BackupHeader, error) {
	h, _, _, err := splitBackup(blob)
	return h, err
}

// OpenBackup decrypts a backup of either format and returns its header,
// which is then known to belong to this content.
func (k *KEK) OpenBackup(blob []byte) ([]byte, BackupHeader, error) {
	h, raw, sealed, err := splitBackup(blob)
	if err != nil {
		return nil, BackupHeader{}, err
	}
	if h.Format == 1 {
		pt, err := k.Open("backup", sealed)
		return pt, h, err
	}
	pt, err := k.open(append([]byte(backupAAD2), raw...), sealed)
	if err != nil {
		return nil, BackupHeader{}, errors.New("ca: cannot open the backup: wrong KEK, or the file was changed (its header is part of what is sealed)")
	}
	return pt, h, nil
}
