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
	"syscall"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/keyx"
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
	// SSHServerUnguarded runs the managed sshd even while the mesh address
	// can be reached from the machine's other networks (datapath.GuardErr:
	// on macOS, IP forwarding on). The operator's choice (`subspace ssh
	// server unguarded`); off by default, and not kept by a re-enrollment.
	SSHServerUnguarded bool `json:"ssh_server_unguarded,omitempty"`
	// ExitNode is the exit node this node sends its internet traffic
	// through (subspace exit NAME); "" for none. ExitHold: while that exit
	// is not available, the traffic is held back rather than sent out
	// directly. It is set with every choice unless the user asks otherwise;
	// a choice saved by a version that had no such setting is without it,
	// and goes on as it was made.
	ExitNode string `json:"exit_node,omitempty"`
	ExitHold bool   `json:"exit_hold,omitempty"`

	WGPrivate   []byte `json:"wg_private"`
	KEMKey      []byte `json:"kem_key"`      // keyx static key (secret)
	IdentityKey []byte `json:"identity_key"` // PKCS#8 ECDSA P-256

	NodeID         string   `json:"node_id,omitempty"`
	FQDN           string   `json:"fqdn,omitempty"`
	CertChain      [][]byte `json:"cert_chain,omitempty"`
	RootCA         []byte   `json:"root_ca,omitempty"`
	CoordinatorKey []byte   `json:"coordinator_key,omitempty"`

	NetMap *api.SignedNetMap `json:"netmap,omitempty"`

	// KEMKeys caches peers' static ML-KEM public keys by node id (v0.5.8).
	// A node's key never changes, so a coordinator that knows this client
	// holds one sends only its hash (api.SyncCapKEMHash, api.Peer.MLKEMHash)
	// and the map is completed from here. It is a cache: a missing or
	// mismatching entry is asked for again (api.SyncRequest.NeedKEM), and
	// state files from before v0.5.8 simply have none.
	KEMKeys map[string][]byte `json:"kem_keys,omitempty"`

	// Pins are the keys each peer was first seen with, by node id, kept
	// when the peer leaves the map: the coordinator never changes a node's
	// keys (a node that enrolls again is another id), so a map that shows a
	// known id with other keys is not taken for that peer (daemon.pinStore).
	// ExitNodeID is the node id of the exit node the user chose (ExitNode
	// names it): the same name under another id is another machine, and is
	// used only once the user has chosen it again.
	Pins       map[string]PeerPin `json:"pins,omitempty"`
	ExitNodeID string             `json:"exit_node_id,omitempty"`
	// PathOrders are the orders the user gave the routes to peers
	// (subspace path order): addresses, first choice first, by node id.
	PathOrders map[string][]string `json:"path_orders,omitempty"`

	path string
}

// PeerPin is what is remembered of a peer's keys: the SHA-256 of its
// WireGuard key and of its ML-KEM key (nil until one was seen), and when
// the peer was last in a map.
type PeerPin struct {
	WG   []byte    `json:"wg"`
	KEM  []byte    `json:"kem,omitempty"`
	Seen time.Time `json:"seen"`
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
	if len(s.KEMKey) == 0 {
		// State from before the keyx exchange (the old network): nothing in
		// it is valid for the new one. Start over with fresh keys; the node
		// enrolls again with `subspace up`.
		if err := s.Reset(); err != nil {
			return nil, err
		}
		s.Server = ""
	}
	return &s, nil
}

func (s *State) newKeys() error {
	wg, err := wireguard.GeneratePrivateKey(nil)
	if err != nil {
		return err
	}
	st, err := keyx.GenerateStatic(wg.Public())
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
	s.WGPrivate, s.KEMKey, s.IdentityKey = wg[:], st.Seed(), idDER
	return nil
}

// Reset discards the enrollment and generates fresh keys (re-enrollment
// never reuses key material, spec §3c).
func (s *State) Reset() error {
	server, ca, sshOff := s.Server, s.CAFile, s.SSHServerOff
	*s = State{path: s.path, Server: server, CAFile: ca, SSHServerOff: sshOff}
	return s.newKeys()
}

// Save writes the state atomically with mode 0600, and durably: the new
// contents reach the disk before the rename (orderFile), and both have
// before Save returns. The file holds the node's keys and is rewritten on
// every map, so a crash or power loss between a plain write and rename could
// leave it empty (the identity gone, the node must re-enroll) or leave the
// old one after a certificate renewal (finding #113). After an error in
// writing the new file, that of closing it included, the old one stays.
func (s *State) Save() error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	// A leftover from a crash goes first: O_EXCL then gives a new file with
	// mode 0600 whatever the old one was.
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = orderFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = rename(tmp, s.path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	err = syncPath(dir)
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		// A file system that can't sync a directory has nothing to offer for
		// the rename. The contents may only have been put in order before it.
		return syncPath(s.path)
	}
	return err
}

// Discard saves a state that was just Reset and makes sure that the one
// before it, keys and enrollment, is gone from the disk: if the new one can't
// be written (the disk is full), the old file goes first, which Load takes for
// a node that never enrolled, and the new one is tried again in the room that
// this makes: it holds what Reset keeps, such as an ssh server switched off.
// An error means that the old one is still there.
func (s *State) Discard() error {
	if s.Save() == nil {
		return nil
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.Save() == nil {
		return nil
	}
	return syncPath(filepath.Dir(s.path))
}

// orderFile, syncFile and rename are what Save calls (tests record their
// order). orderFile returns once f's contents are certain to be on the disk
// before anything that is written after it: a crash can't leave the new name
// on contents that never arrived. syncFile returns once they are there.
var (
	orderFile = writeBarrier
	syncFile  = (*os.File).Sync
	rename    = os.Rename
)

// syncPath makes a file's contents durable, or the renames inside a
// directory, and what was put in order before either.
func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	err = syncFile(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// WGKey returns the WireGuard private key.
func (s *State) WGKey() wireguard.PrivateKey {
	var k wireguard.PrivateKey
	copy(k[:], s.WGPrivate)
	return k
}

// Static returns the PQ static key.
func (s *State) Static() (*keyx.Static, error) {
	return keyx.LoadStatic(s.WGKey().Public(), s.KEMKey)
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
