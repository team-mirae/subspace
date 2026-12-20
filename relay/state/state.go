// SPDX-License-Identifier: BSD-2-Clause

// Package state is the relay's state directory (docs/relay.md "Relay
// binary"): the enrolled identity, the daily egress counter, the last
// configuration the coordinator gave, and a status file for `relay status`.
// The directory is 0700 and every file 0600, written atomically and fsynced.
package state

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// File names inside the state directory.
const (
	IdentityFile = "identity.json"
	UsageFile    = "usage.json"
	ConfigFile   = "config.json"
	StatusFile   = "status.json"
)

// DefaultDir is the state directory of the packaged relay.
const DefaultDir = "/var/lib/relay"

// Tranche is the built-in relay tranche every relay enrolls into.
const Tranche = "relay"

// Identity is what enrollment produced.
type Identity struct {
	Server         string    `json:"server"`            // coordinator URL
	CAFile         string    `json:"ca_file,omitempty"` // extra CA for the control host's TLS cert
	Name           string    `json:"name"`
	NodeID         string    `json:"node_id"`
	FQDN           string    `json:"fqdn"`
	IdentityKey    []byte    `json:"identity_key"` // PKCS#8 ECDSA P-256
	CertChain      [][]byte  `json:"cert_chain"`   // DER: leaf, intermediate
	RootCA         []byte    `json:"root_ca"`      // DER, pinned at enrollment
	CoordinatorKey []byte    `json:"coordinator_key"`
	EnrolledAt     time.Time `json:"enrolled_at"`
}

// Key returns the identity private key.
func (id *Identity) Key() (*ecdsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(id.IdentityKey)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("state: identity key is not ECDSA")
	}
	return ek, nil
}

// Certificate returns the identity as a TLS certificate (leaf parsed).
func (id *Identity) Certificate() (*tls.Certificate, error) {
	if len(id.CertChain) == 0 {
		return nil, errors.New("state: no certificate chain")
	}
	k, err := id.Key()
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(id.CertChain[0])
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: id.CertChain, PrivateKey: k, Leaf: leaf}, nil
}

// Renewed returns the identity with chain, a renewal answer, in place of its
// own, and that identity as a TLS certificate. The chain is refused unless
// its leaf is for this identity's key, chains to the pinned root for TLS
// client and server use, and names a relay in the same domain as this one
// (an admin may rename a relay, so the first label may change). A chain that
// fails any of these would leave the relay unable to serve nodes or to
// reach the coordinator to renew again, so the caller keeps what it has.
// The clock is not checked: a leaf the CA just issued is taken as current.
func (id Identity) Renewed(chain [][]byte) (Identity, *tls.Certificate, error) {
	nid := id
	nid.CertChain = chain
	c, err := nid.Certificate()
	if err != nil {
		return id, nil, err
	}
	k := c.PrivateKey.(*ecdsa.PrivateKey)
	if pub, ok := c.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(k.Public()) {
		return id, nil, errors.New("state: renewed certificate is not for this relay's key")
	}
	roots, err := id.Roots()
	if err != nil {
		return id, nil, err
	}
	inter := x509.NewCertPool()
	at := c.Leaf.NotBefore // a moment when every certificate given is valid
	for _, der := range chain[1:] {
		ic, err := x509.ParseCertificate(der)
		if err != nil {
			return id, nil, fmt.Errorf("state: renewed chain: %w", err)
		}
		inter.AddCert(ic)
		if ic.NotBefore.After(at) {
			at = ic.NotBefore
		}
	}
	for _, eku := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err := c.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter,
			CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{eku}}); err != nil {
			return id, nil, fmt.Errorf("state: renewed certificate does not chain to the mesh root: %w", err)
		}
	}
	_, domain, _ := strings.Cut(id.FQDN, ".")
	if len(c.Leaf.DNSNames) == 0 || domain == "" {
		return id, nil, errors.New("state: renewed certificate names no relay")
	}
	label, rest, _ := strings.Cut(c.Leaf.DNSNames[0], ".")
	if label == "" || rest != domain {
		return id, nil, fmt.Errorf("state: renewed certificate is for %q, not a relay under %s", c.Leaf.DNSNames[0], domain)
	}
	nid.FQDN = c.Leaf.DNSNames[0]
	return nid, c, nil
}

// Roots returns a pool holding only the pinned mesh root.
func (id *Identity) Roots() (*x509.CertPool, error) {
	root, err := x509.ParseCertificate(id.RootCA)
	if err != nil {
		return nil, fmt.Errorf("state: pinned root: %w", err)
	}
	p := x509.NewCertPool()
	p.AddCert(root)
	return p, nil
}

// Usage is the persisted egress counter.
type Usage struct {
	Day             string `json:"day"` // YYYY-MM-DD in the configured offset
	Bytes           uint64 `json:"bytes"`
	CapReachedTotal uint64 `json:"cap_reached_total"`
}

// Config is the last configuration the coordinator sent, so the relay keeps
// serving across restarts while the coordinator is unreachable.
type Config struct {
	TicketKey      []byte    `json:"ticket_key,omitempty"`
	TicketKeySince time.Time `json:"ticket_key_since,omitzero"` // when this key was first seen
	// PreviousTicketKeys are retired ticket keys still accepted while a
	// rotation overlaps.
	PreviousTicketKeys [][]byte  `json:"previous_ticket_keys,omitempty"`
	Denylist           [][]byte  `json:"denylist,omitempty"`
	RevokedSerials     []string  `json:"revoked_serials,omitempty"` // node certificates refused
	Serves             []string  `json:"serves,omitempty"`          // tranche ids carried (empty: all)
	Enabled            bool      `json:"enabled"`
	SyncedAt           time.Time `json:"synced_at,omitzero"`
}

// Registration is one live registration as `relay status` shows it.
type Registration struct {
	NodeID   string    `json:"node_id"`
	Key      string    `json:"key"` // WireGuard public key, base64
	UDP      string    `json:"udp,omitempty"`
	LastSeen time.Time `json:"last_seen,omitzero"`
	Expires  time.Time `json:"expires"`
}

// Status is written by `relay serve` every few seconds.
type Status struct {
	Written         time.Time      `json:"written"`
	Version         string         `json:"version"`
	Name            string         `json:"name"`
	FQDN            string         `json:"fqdn"`
	UDP             string         `json:"udp"`
	TLS             string         `json:"tls"`
	Day             string         `json:"day"`
	EgressBytes     uint64         `json:"relay_egress_bytes_today"`
	CapBytes        uint64         `json:"relay_egress_cap_bytes"`
	CapReachedTotal uint64         `json:"relay_cap_reached_total"`
	Enabled         bool           `json:"enabled"`
	TicketKeyKnown  bool           `json:"ticket_key_known"`
	TicketKeySince  time.Time      `json:"ticket_key_since,omitzero"`
	Denylisted      int            `json:"denylisted"`
	Serves          []string       `json:"serves,omitempty"` // tranche ids carried (empty: all)
	LastSyncAttempt time.Time      `json:"last_sync_attempt,omitzero"`
	LastSyncOK      time.Time      `json:"last_sync_ok,omitzero"`
	LastSyncError   string         `json:"last_sync_error,omitempty"`
	CertNotAfter    time.Time      `json:"cert_not_after,omitzero"`
	Registrations   []Registration `json:"registrations"`
}

// EnsureDir creates dir (0700) if needed and tightens its mode.
func EnsureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// ErrNotExist is returned by Load for a missing file.
var ErrNotExist = os.ErrNotExist

// Load reads dir/name as JSON into v.
func Load(dir, name string, v any) error {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("state: %s: %w", name, err)
	}
	return nil
}

// Save writes v as JSON to dir/name atomically: temporary file, fsync,
// rename, fsync of the directory.
func Save(dir, name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
