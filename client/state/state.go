// SPDX-License-Identifier: BSD-2-Clause

// Package state persists a node's identity and enrollment: its WireGuard,
// ML-KEM and identity keys, its certificate chain, the pinned coordinator
// key and the last network map. Everything lives in one 0600 JSON file in a
// 0700 directory owned by root.
package state

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/pqpsk"
	"github.com/team-mirae/subspace/core/wireguard"
)

// DefaultDir is where the daemon keeps its state.
func DefaultDir() string {
	if runtime.GOOS == "darwin" {
		return "/var/db/subspace"
	}
	return "/var/lib/subspace"
}

// State is the persisted node state.
type State struct {
	Server   string `json:"server"` // https://control_host
	CAFile   string `json:"ca_file,omitempty"`
	Tranche  string `json:"tranche,omitempty"`
	Name     string `json:"name,omitempty"`
	Enrolled bool   `json:"enrolled"`
	Up       bool   `json:"up"` // the user wants the tunnel up
	// SSHServerOff turns off the managed mesh sshd (on by default).
	SSHServerOff bool `json:"ssh_server_off,omitempty"`

	WGPrivate   []byte `json:"wg_private"`
	MLKEMSeed   []byte `json:"mlkem_seed"`
	IdentityKey []byte `json:"identity_key"` // PKCS#8 ECDSA P-256

	NodeID         string   `json:"node_id,omitempty"`
	FQDN           string   `json:"fqdn,omitempty"`
	CertChain      [][]byte `json:"cert_chain,omitempty"`
	RootCA         []byte   `json:"root_ca,omitempty"`
	CoordinatorKey []byte   `json:"coordinator_key,omitempty"`

	NetMap *api.SignedNetMap `json:"netmap,omitempty"`

	path string
}

// Load reads the state file in dir, creating fresh keys if none exists.
func Load(dir string) (*State, error) {
	p := filepath.Join(dir, "state.json")
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		s := &State{path: p}
		if err := s.newKeys(); err != nil {
			return nil, err
		}
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	s.path = p
	return &s, nil
}

func (s *State) newKeys() error {
	wg, err := wireguard.GeneratePrivateKey(nil)
	if err != nil {
		return err
	}
	st, err := pqpsk.GenerateStatic(wg.Public())
	if err != nil {
		return err
	}
	id, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	idDER, err := x509.MarshalPKCS8PrivateKey(id)
	if err != nil {
		return err
	}
	s.WGPrivate, s.MLKEMSeed, s.IdentityKey = wg[:], st.Seed(), idDER
	return nil
}

// Reset discards the enrollment and generates fresh keys (re-enrollment
// never reuses key material, spec §3c).
func (s *State) Reset() error {
	server, ca, sshOff := s.Server, s.CAFile, s.SSHServerOff
	*s = State{path: s.path, Server: server, CAFile: ca, SSHServerOff: sshOff}
	return s.newKeys()
}

// Save writes the state atomically with mode 0600.
func (s *State) Save() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// WGKey returns the WireGuard private key.
func (s *State) WGKey() wireguard.PrivateKey {
	var k wireguard.PrivateKey
	copy(k[:], s.WGPrivate)
	return k
}

// Static returns the PQ static key.
func (s *State) Static() (*pqpsk.Static, error) {
	return pqpsk.LoadStatic(s.WGKey().Public(), s.MLKEMSeed)
}

// Identity returns the identity key.
func (s *State) Identity() (*ecdsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(s.IdentityKey)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("state: identity key is not ECDSA")
	}
	return ek, nil
}

// Leaf returns the node certificate.
func (s *State) Leaf() (*x509.Certificate, error) {
	if len(s.CertChain) == 0 {
		return nil, errors.New("state: not enrolled")
	}
	return x509.ParseCertificate(s.CertChain[0])
}
