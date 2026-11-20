// SPDX-License-Identifier: BSD-2-Clause

// Package pqpsk is the post-quantum pre-shared-key exchange of
// docs/spec.md §2 (Rosenpass-style PSK injection into WireGuard).
//
// Each node has a static ML-KEM-768 key pair, used only for authentication,
// whose public half the coordinator distributes. Each exchange adds a fresh
// ephemeral key pair, discarded once the PSK is derived:
//
//	I -> R: epk_I, ct_R = Encaps(spk_R), AEAD_k0(I's WireGuard public key)
//	R -> I: ct_e = Encaps(epk_I), ct_I = Encaps(spk_I), confirm
//	psk = HKDF(ss_e || ss_R || ss_I, transcript_hash)
//
// ss_e gives forward secrecy; ss_R and ss_I give mutual authentication; the
// transcript binds both WireGuard keys and both static ML-KEM keys. The
// initiator's identity travels encrypted under a key from ss_R, so a passive
// observer can't tell which node started the exchange. The confirm tag lets
// the initiator check the responder derived the same PSK. The traffic keys
// never pass through the coordinator. WireGuard's ephemeral X25519 keeps the
// classical guarantee, so the combination is hybrid.
package pqpsk

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"

	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Message types and sizes. Types 1/2 are the v1 two-message exchange,
// kept only for peers still running a client older than v2 (the responder
// installs on Init, see the package comment). v2 (3..6) adds key
// confirmation from the initiator: the responder installs only on a valid
// InitConf, so replayed or forged Inits change nothing.
const (
	TypeInit     = 1
	TypeResp     = 2
	TypeInit2    = 3
	TypeResp2    = 4
	TypeInitConf = 5
	TypeAck      = 6

	sidSize  = 8
	ekSize   = mlkem.EncapsulationKeySize768 // 1184
	ctSize   = mlkem.CiphertextSize768       // 1088
	idCTSize = 32 + chacha20poly1305.Overhead
	tagSize  = 16

	InitSize = 1 + sidSize + ekSize + ctSize + idCTSize // 2329
	RespSize = 1 + sidSize + ctSize + ctSize + tagSize  // 2201
	ConfSize = 1 + sidSize + tagSize                    // InitConf and Ack: 25
)

const label = "subspace-pq-psk-v1"

// Errors.
var (
	ErrMalformed   = errors.New("pqpsk: malformed message")
	ErrUnknownPeer = errors.New("pqpsk: unknown peer")
	ErrDecrypt     = errors.New("pqpsk: authentication failed")
	ErrSession     = errors.New("pqpsk: response does not match a pending exchange")
)

// Static is a node's long-term identity for the exchange.
type Static struct {
	WG wireguard.PublicKey
	dk *mlkem.DecapsulationKey768
}

// GenerateStatic creates a new static ML-KEM-768 key pair.
func GenerateStatic(wg wireguard.PublicKey) (*Static, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &Static{WG: wg, dk: dk}, nil
}

// LoadStatic restores a static key from its 64-byte seed.
func LoadStatic(wg wireguard.PublicKey, seed []byte) (*Static, error) {
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, err
	}
	return &Static{WG: wg, dk: dk}, nil
}

// Seed returns the 64-byte seed to persist (secret).
func (s *Static) Seed() []byte { return s.dk.Bytes() }

// Public returns the static encapsulation key the coordinator publishes.
func (s *Static) Public() []byte { return s.dk.EncapsulationKey().Bytes() }

// Pending is an initiator's in-flight exchange.
type Pending struct {
	SessionID [sidSize]byte
	V2        bool
	peerWG    wireguard.PublicKey
	peerSPK   []byte
	esk       *mlkem.DecapsulationKey768
	ssR       []byte
	init      []byte
}

// Confirmed is a v2 exchange after Resp2 (initiator) or Init2
// (responder): the PSK both sides derived, not yet installed.
type Confirmed struct {
	SessionID [sidSize]byte
	Peer      wireguard.PublicKey
	PSK       wireguard.PresharedKey
	initConf  []byte // the initiator's key confirmation (I -> R)
	ack       []byte // the responder's acknowledgement (R -> I)
}

// InitConf is the message the initiator sends (and resends until acked).
func (c *Confirmed) InitConf() []byte { return confMsg(TypeInitConf, c.SessionID, c.initConf) }

// Ack is the responder's answer to a valid InitConf.
func (c *Confirmed) Ack() []byte { return confMsg(TypeAck, c.SessionID, c.ack) }

// CheckInitConf verifies an InitConf for this exchange (responder side).
func (c *Confirmed) CheckInitConf(msg []byte) bool {
	return checkConf(msg, TypeInitConf, c.SessionID, c.initConf)
}

// CheckAck verifies an Ack for this exchange (initiator side).
func (c *Confirmed) CheckAck(msg []byte) bool { return checkConf(msg, TypeAck, c.SessionID, c.ack) }

// Wipe drops the PSK copy.
func (c *Confirmed) Wipe() { clear(c.PSK[:]) }

func confMsg(t byte, sid [sidSize]byte, tag []byte) []byte {
	m := make([]byte, 0, ConfSize)
	m = append(m, t)
	m = append(m, sid[:]...)
	return append(m, tag...)
}

func checkConf(msg []byte, t byte, sid [sidSize]byte, tag []byte) bool {
	return len(msg) == ConfSize && msg[0] == t && subtle.ConstantTimeCompare(msg[1:1+sidSize], sid[:]) == 1 &&
		subtle.ConstantTimeCompare(msg[1+sidSize:], tag) == 1
}

// ConfSession returns the session id of an InitConf or Ack.
func ConfSession(msg []byte) ([sidSize]byte, bool) {
	var sid [sidSize]byte
	if len(msg) != ConfSize || (msg[0] != TypeInitConf && msg[0] != TypeAck) {
		return sid, false
	}
	copy(sid[:], msg[1:1+sidSize])
	return sid, true
}

// PeerWG returns the responder this exchange is with.
func (p *Pending) PeerWG() wireguard.PublicKey { return p.peerWG }

// Wipe drops secret state.
func (p *Pending) Wipe() {
	if p.ssR != nil {
		clear(p.ssR)
	}
	p.esk = nil
}

func idKey(ssR []byte, sid []byte) []byte {
	k, err := hkdf.Key(sha256.New, ssR, sid, label+" identity", 32)
	if err != nil {
		panic(err)
	}
	return k
}

// Initiate starts an exchange with a peer (its WireGuard key and static
// ML-KEM public key, both from the signed network map).
func (s *Static) Initiate(peerWG wireguard.PublicKey, peerSPK []byte) ([]byte, *Pending, error) {
	return s.initiate(peerWG, peerSPK, false)
}

// Initiate2 starts a v2 exchange (with key confirmation; see TypeInit2).
func (s *Static) Initiate2(peerWG wireguard.PublicKey, peerSPK []byte) ([]byte, *Pending, error) {
	return s.initiate(peerWG, peerSPK, true)
}

func (s *Static) initiate(peerWG wireguard.PublicKey, peerSPK []byte, v2 bool) ([]byte, *Pending, error) {
	ekR, err := mlkem.NewEncapsulationKey768(peerSPK)
	if err != nil {
		return nil, nil, ErrMalformed
	}
	esk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	ssR, ctR := ekR.Encapsulate()
	p := &Pending{peerWG: peerWG, peerSPK: bytes.Clone(peerSPK), esk: esk, ssR: ssR, V2: v2}
	rand.Read(p.SessionID[:])

	msg := make([]byte, 0, InitSize)
	if v2 {
		msg = append(msg, TypeInit2)
	} else {
		msg = append(msg, TypeInit)
	}
	msg = append(msg, p.SessionID[:]...)
	msg = append(msg, esk.EncapsulationKey().Bytes()...)
	msg = append(msg, ctR...)
	a, _ := chacha20poly1305.New(idKey(ssR, p.SessionID[:]))
	var nonce [chacha20poly1305.NonceSize]byte
	msg = a.Seal(msg, nonce[:], s.WG[:], msg[:1+sidSize+ekSize+ctSize])
	p.init = msg
	return msg, p, nil
}

func transcript(wgI, wgR wireguard.PublicKey, spkI, spkR, init, ctE, ctI []byte) []byte {
	h := sha256.New()
	h.Write([]byte(label))
	if init[0] == TypeInit2 {
		h.Write([]byte(" v2"))
	}
	for _, b := range [][]byte{wgI[:], wgR[:], spkI, spkR, init, ctE, ctI} {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		h.Write(l[:])
		h.Write(b)
	}
	return h.Sum(nil)
}

func derive(ssE, ssR, ssI, th []byte) (psk wireguard.PresharedKey, confirm []byte) {
	psk, confirm, _, _ = derive2(ssE, ssR, ssI, th)
	return psk, confirm
}

// derive2 also returns the v2 tags: initConf (I proves it derived the same
// key) and ack (R acknowledges the InitConf). Each tag uses its own label.
func derive2(ssE, ssR, ssI, th []byte) (psk wireguard.PresharedKey, confirm, initConf, ack []byte) {
	ikm := append(append(append([]byte{}, ssE...), ssR...), ssI...)
	defer clear(ikm)
	out, err := hkdf.Key(sha256.New, ikm, th, label+" psk+confirm", 64)
	if err != nil {
		panic(err)
	}
	copy(psk[:], out[:32])
	tag := func(what string) []byte {
		m := hmac.New(sha256.New, out[32:])
		m.Write([]byte(what))
		m.Write(th)
		return m.Sum(nil)[:tagSize]
	}
	m := hmac.New(sha256.New, out[32:])
	m.Write(th)
	confirm = m.Sum(nil)[:tagSize]
	initConf, ack = tag("initiator confirm"), tag("responder ack")
	clear(out)
	return psk, confirm, initConf, ack
}

// Respond answers an Init. lookup returns a known peer's static ML-KEM
// public key by WireGuard key. It returns the response, the derived PSK and
// the initiator's WireGuard key.
func (s *Static) Respond(msg []byte, lookup func(wireguard.PublicKey) ([]byte, bool)) ([]byte, wireguard.PresharedKey, wireguard.PublicKey, error) {
	var zero wireguard.PresharedKey
	if len(msg) != InitSize || msg[0] != TypeInit {
		return nil, zero, wireguard.PublicKey{}, ErrMalformed
	}
	resp, c, err := s.respond(msg, lookup)
	if err != nil {
		return nil, zero, c.Peer, err
	}
	return resp, c.PSK, c.Peer, nil
}

// Respond2 answers a v2 Init with a Resp2. The PSK is not to be installed
// yet: only once Confirmed.CheckInitConf accepts the initiator's InitConf.
func (s *Static) Respond2(msg []byte, lookup func(wireguard.PublicKey) ([]byte, bool)) ([]byte, *Confirmed, error) {
	if len(msg) != InitSize || msg[0] != TypeInit2 {
		return nil, &Confirmed{}, ErrMalformed
	}
	return s.respond(msg, lookup)
}

func (s *Static) respond(msg []byte, lookup func(wireguard.PublicKey) ([]byte, bool)) ([]byte, *Confirmed, error) {
	c := &Confirmed{}
	var who wireguard.PublicKey
	sid := msg[1 : 1+sidSize]
	epkI := msg[1+sidSize : 1+sidSize+ekSize]
	ctR := msg[1+sidSize+ekSize : 1+sidSize+ekSize+ctSize]
	ssR, err := s.dk.Decapsulate(ctR)
	if err != nil {
		return nil, c, ErrMalformed
	}
	defer clear(ssR)
	a, _ := chacha20poly1305.New(idKey(ssR, sid))
	var nonce [chacha20poly1305.NonceSize]byte
	id, err := a.Open(nil, nonce[:], msg[1+sidSize+ekSize+ctSize:], msg[:1+sidSize+ekSize+ctSize])
	if err != nil {
		return nil, c, ErrDecrypt
	}
	copy(who[:], id)
	c.Peer = who
	spkI, ok := lookup(who)
	if !ok {
		return nil, c, ErrUnknownPeer
	}
	ekI, err := mlkem.NewEncapsulationKey768(spkI)
	if err != nil {
		return nil, c, ErrUnknownPeer
	}
	ekE, err := mlkem.NewEncapsulationKey768(epkI)
	if err != nil {
		return nil, c, ErrMalformed
	}
	ssE, ctE := ekE.Encapsulate()
	ssI, ctI := ekI.Encapsulate()
	defer clear(ssE)
	defer clear(ssI)
	th := transcript(who, s.WG, spkI, s.Public(), msg, ctE, ctI)
	psk, confirm, initConf, ack := derive2(ssE, ssR, ssI, th)
	c.PSK, c.initConf, c.ack = psk, initConf, ack
	copy(c.SessionID[:], sid)

	resp := make([]byte, 0, RespSize)
	if msg[0] == TypeInit2 {
		resp = append(resp, TypeResp2)
	} else {
		resp = append(resp, TypeResp)
	}
	resp = append(resp, sid...)
	resp = append(resp, ctE...)
	resp = append(resp, ctI...)
	resp = append(resp, confirm...)
	return resp, c, nil
}

// SessionOf returns the session id a response refers to.
func SessionOf(resp []byte) ([sidSize]byte, bool) {
	var sid [sidSize]byte
	if len(resp) != RespSize || (resp[0] != TypeResp && resp[0] != TypeResp2) {
		return sid, false
	}
	copy(sid[:], resp[1:1+sidSize])
	return sid, true
}

// Finish completes a v1 exchange from the responder's reply and returns
// the PSK. The pending state is wiped only on success: a forged response
// (the session id travels in clear) must not cancel the exchange.
func (s *Static) Finish(p *Pending, resp []byte) (wireguard.PresharedKey, error) {
	c, err := s.finish(p, resp, TypeResp)
	if err != nil {
		return wireguard.PresharedKey{}, err
	}
	return c.PSK, nil
}

// Finish2 checks a v2 Resp2 and returns the confirmed exchange: send
// c.InitConf() (resend until c.CheckAck accepts an Ack) and install c.PSK
// on the Ack. The pending state is wiped only on success.
func (s *Static) Finish2(p *Pending, resp []byte) (*Confirmed, error) {
	return s.finish(p, resp, TypeResp2)
}

func (s *Static) finish(p *Pending, resp []byte, want byte) (*Confirmed, error) {
	var zero wireguard.PresharedKey
	_ = zero
	sid, ok := SessionOf(resp)
	if !ok || resp[0] != want {
		return nil, ErrMalformed
	}
	if sid != p.SessionID || p.esk == nil {
		return nil, ErrSession
	}
	ctE := resp[1+sidSize : 1+sidSize+ctSize]
	ctI := resp[1+sidSize+ctSize : 1+sidSize+2*ctSize]
	ssE, err := p.esk.Decapsulate(ctE)
	if err != nil {
		return nil, ErrMalformed
	}
	ssI, err := s.dk.Decapsulate(ctI)
	if err != nil {
		return nil, ErrMalformed
	}
	defer clear(ssE)
	defer clear(ssI)
	th := transcript(s.WG, p.peerWG, s.Public(), p.peerSPK, p.init, ctE, ctI)
	psk, confirm, initConf, ack := derive2(ssE, p.ssR, ssI, th)
	if subtle.ConstantTimeCompare(confirm, resp[1+sidSize+2*ctSize:]) != 1 {
		clear(psk[:])
		return nil, ErrDecrypt
	}
	p.Wipe()
	return &Confirmed{SessionID: sid, Peer: p.peerWG, PSK: psk, initConf: initConf, ack: ack}, nil
}
