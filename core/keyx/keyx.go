// SPDX-License-Identifier: BSD-2-Clause

// Package keyx is the node-to-node key exchange of the new design: it derives
// the WireGuard preshared key from the network's crypto suite
// (core/crypto/suite), so reading a session's traffic needs X25519 (WireGuard)
// and both halves of the suite's hybrid KEM broken.
//
// Each node has a static suite KEM key, published in the signed network map.
// Each exchange adds a fresh ephemeral KEM key, dropped once the PSK is
// derived:
//
//	I -> R: Init  = epk_I, ct_R = Encaps(spk_R), AEAD_k(I's WireGuard key)
//	R -> I: Resp  = ct_E = Encaps(epk_I), ct_I = Encaps(spk_I), confirm
//	I -> R: Conf  (I derived the same key: R installs, then acknowledges)
//	R -> I: Ack   (I installs)
//
// ss_E gives forward secrecy, ss_R and ss_I mutual authentication; the
// transcript binds both WireGuard keys, both static keys, the Init and both
// response ciphertexts. The initiator's identity travels encrypted under a key
// from ss_R, so a passive observer can't tell who started the exchange. Under
// sx1 every encapsulation is P-521 + ML-KEM-1024, so each of the three
// secrets needs both broken.
//
// Keys rotate every Rotate (30 s): each PSK protects at most that much
// traffic, and a PSK older than MaxAge is never used.
package keyx

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/crypto/suite"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Rotation.
const (
	Rotate = 30 * time.Second
	MaxAge = 150 * time.Second // five rotations missed: stop using the key
)

// Message types.
const (
	TypeInit = 0x11
	TypeResp = 0x12
	TypeConf = 0x13
	TypeAck  = 0x14
)

const (
	sidSize = 8
	tagSize = 32
	hdrSize = 1 + 2 + sidSize // type, suite id, session id
	wgSize  = wireguard.KeySize
	// PSKSize is the size of a WireGuard preshared key.
	PSKSize = 32
	// ConfSize is the size of a Conf or Ack.
	ConfSize = hdrSize + tagSize
)

// Errors.
var (
	ErrMalformed   = errors.New("keyx: malformed message")
	ErrUnknownPeer = errors.New("keyx: unknown peer")
	ErrAuth        = errors.New("keyx: authentication failed")
	ErrSession     = errors.New("keyx: no matching exchange")
)

// Sizes returns the Init and Resp sizes under a suite.
func Sizes(s suite.Suite) (initSize, respSize int) {
	k := s.KEM()
	initSize = hdrSize + k.EncapsulationKeySize() + k.CiphertextSize() + wgSize + aeadOverhead(s)
	respSize = hdrSize + 2*k.CiphertextSize() + tagSize
	return
}

func aeadOverhead(s suite.Suite) int {
	a, err := s.NewAEAD(make([]byte, s.AEADKeySize()))
	if err != nil {
		panic(err)
	}
	return a.Overhead()
}

// The suite new keys are made under. Every node of a network uses the same.
const DefaultSuite = suite.SX1

// InitSize and RespSize are the message sizes under DefaultSuite.
var InitSize, RespSize = Sizes(mustSuite(DefaultSuite))

func mustSuite(id suite.ID) suite.Suite {
	s, err := suite.Lookup(id)
	if err != nil {
		panic(err)
	}
	return s
}

// Static is a node's long-term identity for the exchange.
type Static struct {
	WG    wireguard.PublicKey
	suite suite.Suite
	dk    suite.DecapsulationKey
	pub   []byte
}

// GenerateStatic makes a new static key under DefaultSuite.
func GenerateStatic(wg wireguard.PublicKey) (*Static, error) {
	dk, err := mustSuite(DefaultSuite).KEM().GenerateKey()
	if err != nil {
		return nil, err
	}
	return NewStatic(wg, dk)
}

// LoadStatic restores a static key from Seed's encoding.
func LoadStatic(wg wireguard.PublicKey, b []byte) (*Static, error) {
	dk, err := mustSuite(DefaultSuite).KEM().NewDecapsulationKey(b)
	if err != nil {
		return nil, err
	}
	return NewStatic(wg, dk)
}

// NewStatic wraps a node's static KEM key with its WireGuard public key.
func NewStatic(wg wireguard.PublicKey, dk suite.DecapsulationKey) (*Static, error) {
	s, err := suite.Lookup(dk.Suite())
	if err != nil {
		return nil, err
	}
	return &Static{WG: wg, suite: s, dk: dk, pub: dk.EncapsulationKey().Bytes()}, nil
}

// Seed is the private encoding to persist (secret).
func (s *Static) Seed() []byte { return s.dk.Bytes() }

// Public is the static encapsulation key the master publishes in the map.
func (s *Static) Public() []byte { return bytes.Clone(s.pub) }

// ValidPublic reports whether b is a static key a node may publish.
func ValidPublic(b []byte) bool {
	_, err := mustSuite(DefaultSuite).KEM().NewEncapsulationKey(b)
	return err == nil
}

// Lookup returns a known peer's static public key by WireGuard key.
type Lookup func(wg wireguard.PublicKey) ([]byte, bool)

// Pending is an initiator's exchange in flight. Finish and Wipe may run on
// different goroutines.
type Pending struct {
	SessionID [sidSize]byte
	peerWG    wireguard.PublicKey
	peerSPK   []byte
	init      []byte

	mu  sync.Mutex
	esk suite.DecapsulationKey
	ssR []byte
}

// PeerWG returns the responder this exchange is with.
func (p *Pending) PeerWG() wireguard.PublicKey { return p.peerWG }

// Confirmed is an exchange whose PSK both sides derived, not yet installed.
type Confirmed struct {
	SessionID [sidSize]byte
	Peer      wireguard.PublicKey
	PSK       wireguard.PresharedKey
	suite     suite.ID
	conf, ack []byte
}

func header(t byte, id suite.ID, sid []byte) []byte {
	h := make([]byte, 3, hdrSize+tagSize)
	h[0] = t
	binary.BigEndian.PutUint16(h[1:], uint16(id))
	return append(h, sid...)
}

func (s *Static) idKey(ssR, sid []byte) []byte {
	k, err := s.suite.KDF(ssR, sid, "keyx identity", s.suite.AEADKeySize())
	if err != nil {
		panic(err)
	}
	return k
}

// Initiate starts an exchange with a peer whose static key comes from the
// signed network map.
func (s *Static) Initiate(peerWG wireguard.PublicKey, peerSPK []byte) ([]byte, *Pending, error) {
	peer, err := s.suite.KEM().NewEncapsulationKey(peerSPK)
	if err != nil {
		return nil, nil, ErrMalformed
	}
	esk, err := s.suite.KEM().GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	ssR, ctR, err := peer.Encapsulate()
	if err != nil {
		return nil, nil, err
	}
	p := &Pending{peerWG: peerWG, peerSPK: peer.Bytes(), esk: esk, ssR: ssR}
	if _, err := rand.Read(p.SessionID[:]); err != nil {
		return nil, nil, err
	}
	msg := header(TypeInit, s.suite.ID(), p.SessionID[:])
	msg = append(msg, esk.EncapsulationKey().Bytes()...)
	msg = append(msg, ctR...)
	a, err := s.suite.NewAEAD(s.idKey(ssR, p.SessionID[:]))
	if err != nil {
		return nil, nil, err
	}
	msg = a.Seal(msg, make([]byte, a.NonceSize()), s.WG[:], msg)
	p.init = msg
	return msg, p, nil
}

// derive returns the PSK and the three tags.
func (s *Static) derive(ssE, ssR, ssI, th []byte) (psk wireguard.PresharedKey, confirm, conf, ack []byte) {
	ikm := append(append(append([]byte{}, ssE...), ssR...), ssI...)
	defer clear(ikm)
	out, err := s.suite.KDF(ikm, th, "keyx psk", PSKSize+3*tagSize)
	if err != nil {
		panic(err)
	}
	copy(psk[:], out[:PSKSize])
	confirm = bytes.Clone(out[PSKSize : PSKSize+tagSize])
	conf = bytes.Clone(out[PSKSize+tagSize : PSKSize+2*tagSize])
	ack = bytes.Clone(out[PSKSize+2*tagSize:])
	clear(out)
	return
}

func (s *Static) transcript(wgI, wgR wireguard.PublicKey, spkI, spkR, init, ctE, ctI []byte) []byte {
	return s.suite.Hash("keyx transcript", wgI[:], wgR[:], spkI, spkR, init, ctE, ctI)
}

func (s *Static) header(msg []byte, t byte, size int) bool {
	return len(msg) == size && msg[0] == t && suite.ID(binary.BigEndian.Uint16(msg[1:])) == s.suite.ID()
}

// Respond answers an Init. The PSK is to be installed only once CheckConf
// accepts the initiator's Conf.
func (s *Static) Respond(msg []byte, lookup Lookup) ([]byte, *Confirmed, error) {
	initSize, _ := Sizes(s.suite)
	if !s.header(msg, TypeInit, initSize) {
		return nil, nil, ErrMalformed
	}
	k := s.suite.KEM()
	sid := msg[3:hdrSize]
	off := hdrSize
	epkI := msg[off : off+k.EncapsulationKeySize()]
	off += k.EncapsulationKeySize()
	ctR := msg[off : off+k.CiphertextSize()]
	off += k.CiphertextSize()

	ssR, err := s.dk.Decapsulate(ctR)
	if err != nil {
		return nil, nil, ErrMalformed
	}
	defer clear(ssR)
	a, err := s.suite.NewAEAD(s.idKey(ssR, sid))
	if err != nil {
		return nil, nil, err
	}
	id, err := a.Open(nil, make([]byte, a.NonceSize()), msg[off:], msg[:off])
	if err != nil {
		return nil, nil, ErrAuth
	}
	var who wireguard.PublicKey
	copy(who[:], id)
	spkB, ok := lookup(who)
	if !ok {
		return nil, nil, ErrUnknownPeer
	}
	spkI, err := k.NewEncapsulationKey(spkB)
	if err != nil {
		return nil, nil, ErrUnknownPeer
	}
	ekE, err := k.NewEncapsulationKey(epkI)
	if err != nil {
		return nil, nil, ErrMalformed
	}
	ssE, ctE, err := ekE.Encapsulate()
	if err != nil {
		return nil, nil, err
	}
	defer clear(ssE)
	ssI, ctI, err := spkI.Encapsulate()
	if err != nil {
		return nil, nil, err
	}
	defer clear(ssI)
	th := s.transcript(who, s.WG, spkI.Bytes(), s.pub, msg, ctE, ctI)
	psk, confirm, conf, ack := s.derive(ssE, ssR, ssI, th)
	c := &Confirmed{Peer: who, PSK: psk, suite: s.suite.ID(), conf: conf, ack: ack}
	copy(c.SessionID[:], sid)

	resp := header(TypeResp, s.suite.ID(), sid)
	resp = append(resp, ctE...)
	resp = append(resp, ctI...)
	resp = append(resp, confirm...)
	return resp, c, nil
}

// SessionOf returns the session id of a Resp.
func SessionOf(msg []byte) ([sidSize]byte, bool) {
	var sid [sidSize]byte
	if len(msg) != RespSize || msg[0] != TypeResp {
		return sid, false
	}
	copy(sid[:], msg[3:hdrSize])
	return sid, true
}

// ConfSession returns the session id of a Conf or Ack.
func ConfSession(msg []byte) ([sidSize]byte, bool) {
	var sid [sidSize]byte
	if len(msg) != ConfSize || (msg[0] != TypeConf && msg[0] != TypeAck) {
		return sid, false
	}
	copy(sid[:], msg[3:hdrSize])
	return sid, true
}

// Finish checks a Resp. On success send c.Conf() until c.CheckAck accepts an
// Ack, then install c.PSK. A forged Resp (the session id is in clear) does not
// cancel the exchange.
func (s *Static) Finish(p *Pending, resp []byte) (*Confirmed, error) {
	_, respSize := Sizes(s.suite)
	if !s.header(resp, TypeResp, respSize) {
		return nil, ErrMalformed
	}
	sid, _ := SessionOf(resp)
	if sid != p.SessionID {
		return nil, ErrSession
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.esk == nil {
		return nil, ErrSession
	}
	ct := s.suite.KEM().CiphertextSize()
	ctE := resp[hdrSize : hdrSize+ct]
	ctI := resp[hdrSize+ct : hdrSize+2*ct]
	ssE, err := p.esk.Decapsulate(ctE)
	if err != nil {
		return nil, ErrMalformed
	}
	defer clear(ssE)
	ssI, err := s.dk.Decapsulate(ctI)
	if err != nil {
		return nil, ErrMalformed
	}
	defer clear(ssI)
	th := s.transcript(s.WG, p.peerWG, s.pub, p.peerSPK, p.init, ctE, ctI)
	psk, confirm, conf, ack := s.derive(ssE, p.ssR, ssI, th)
	if subtle.ConstantTimeCompare(confirm, resp[hdrSize+2*ct:]) != 1 {
		clear(psk[:])
		return nil, ErrAuth
	}
	p.wipe()
	return &Confirmed{SessionID: sid, Peer: p.peerWG, PSK: psk, suite: s.suite.ID(), conf: conf, ack: ack}, nil
}

// Wipe ends the exchange; it can no longer be finished.
func (p *Pending) Wipe() {
	p.mu.Lock()
	p.wipe()
	p.mu.Unlock()
}

func (p *Pending) wipe() {
	clear(p.ssR)
	p.esk = nil
}

// Conf is the initiator's key confirmation (resent until acknowledged).
func (c *Confirmed) Conf() []byte {
	return append(header(TypeConf, c.suite, c.SessionID[:]), c.conf...)
}

// Ack is the responder's answer to a valid Conf.
func (c *Confirmed) Ack() []byte {
	return append(header(TypeAck, c.suite, c.SessionID[:]), c.ack...)
}

// CheckConf verifies a Conf (responder).
func (c *Confirmed) CheckConf(msg []byte) bool { return c.check(msg, TypeConf, c.conf) }

// CheckAck verifies an Ack (initiator).
func (c *Confirmed) CheckAck(msg []byte) bool { return c.check(msg, TypeAck, c.ack) }

func (c *Confirmed) check(msg []byte, t byte, tag []byte) bool {
	want := append(header(t, c.suite, c.SessionID[:]), tag...)
	return len(msg) == ConfSize && subtle.ConstantTimeCompare(msg, want) == 1
}

// Wipe overwrites the PSK copy.
func (c *Confirmed) Wipe() { clear(c.PSK[:]) }
