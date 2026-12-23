// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/ahead"
	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
)

// Message types and sizes (whitepaper §5.4).
const (
	MessageInitiationType  = 1
	MessageResponseType    = 2
	MessageCookieReplyType = 3
	MessageTransportType   = 4

	MessageInitiationSize      = 148
	MessageResponseSize        = 92
	MessageCookieReplySize     = 64
	MessageTransportHeaderSize = 16
	MessageTransportMinSize    = MessageTransportHeaderSize + chacha20poly1305.Overhead
)

// Field offsets.
const (
	initEphemeral = 8
	initStatic    = initEphemeral + KeySize         // 40
	initTimestamp = initStatic + KeySize + 16       // 88
	initMAC1      = initTimestamp + tai64nSize + 16 // 116
	initMAC2      = initMAC1 + 16                   // 132

	respEphemeral = 12
	respEmpty     = respEphemeral + KeySize // 44
	respMAC1      = respEmpty + 16          // 60
	respMAC2      = respMAC1 + 16           // 76
)

// Errors returned by handshake processing. Callers should drop the packet
// silently on any of them; they exist for logging and tests.
var (
	ErrBadMessage       = errors.New("wireguard: malformed message")
	ErrBadMAC1          = errors.New("wireguard: bad mac1")
	ErrDecrypt          = errors.New("wireguard: decryption failed")
	ErrUnknownPeer      = errors.New("wireguard: unknown peer")
	ErrReplayedHS       = errors.New("wireguard: replayed or stale initiation timestamp")
	ErrFlood            = errors.New("wireguard: initiation rate exceeded")
	ErrUnexpectedState  = errors.New("wireguard: message does not match handshake state")
	ErrWrongReceiver    = errors.New("wireguard: receiver index mismatch")
	ErrNoCookieExpected = errors.New("wireguard: no mac1 sent to match cookie reply")
	ErrNoTimestamp      = errors.New("wireguard: no timestamp left that comes after the last one sent")
)

// Local is this node's static identity. It is safe for concurrent use.
type Local struct {
	private PrivateKey
	public  PublicKey
	static  *ecdh.PrivateKey

	// Responder-side precomputation: H after mixing our static public key,
	// and the mac1 / cookie-encryption keys others use towards us.
	responderHash [32]byte
	mac1Key       [32]byte
	cookieKey     [32]byte

	// Now and Rand may be replaced in tests; they default to time.Now and
	// crypto/rand.
	Now  func() time.Time
	Rand io.Reader
	// Date is the clock initiations are dated by, and held against: one
	// that the peers go by too (client/meshtime). Ages are counted on Now.
	// nil: Now.
	Date func() time.Time

	cookieMu       sync.Mutex
	cookieSecret   [32]byte
	cookieSecretAt time.Time
}

// NewLocal creates the static identity for a private key.
func NewLocal(priv PrivateKey) (*Local, error) {
	if priv.IsZero() {
		return nil, errors.New("wireguard: zero private key")
	}
	priv.clamp()
	s, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return nil, err
	}
	l := &Local{private: priv, static: s, Now: time.Now, Rand: rand.Reader}
	copy(l.public[:], s.PublicKey().Bytes())
	l.responderHash = initialHash
	mixHash(&l.responderHash, l.public[:])
	l.mac1Key = hashOf([]byte(labelMAC1), l.public[:])
	l.cookieKey = hashOf([]byte(labelCookie), l.public[:])
	return l, nil
}

// date is the time for initiations' timestamps.
func (l *Local) date() time.Time {
	if l.Date != nil {
		return l.Date()
	}
	return l.Now()
}

// Public returns the local static public key.
func (l *Local) Public() PublicKey { return l.public }

func (l *Local) ephemeral() (*ecdh.PrivateKey, error) {
	// Draw the scalar from l.Rand ourselves: crypto/ecdh.GenerateKey ignores
	// its reader in current Go, which would make tests non-deterministic.
	k, err := GeneratePrivateKey(l.Rand)
	if err != nil {
		return nil, err
	}
	defer clear(k[:]) // crypto/ecdh has a copy of its own
	return ecdh.X25519().NewPrivateKey(k[:])
}

type hsState int

const (
	hsZeroed hsState = iota
	hsInitiationCreated
	hsInitiationConsumed
)

// Peer is the handshake state towards one remote static key. It is safe for
// concurrent use.
type Peer struct {
	local  *Local
	remote PublicKey

	mu         sync.Mutex
	psk        PresharedKey
	ss         [KeySize]byte // DH(local static, remote static)
	ssErr      error
	state      hsState
	hash       [32]byte
	chainKey   [32]byte
	ephemeral  *ecdh.PrivateKey
	remoteEph  [KeySize]byte
	localIndex uint32
	remoteIdx  uint32

	// Initiator: the timestamp of the last initiation made.
	sentTimestamp [tai64nSize]byte

	// Responder: replay and flood protection for initiations (see
	// freshTimestamp). ahead has its timestamps as strings, for their order.
	latestTimestamp [tai64nSize]byte
	standIn         bool // no initiation carried latestTimestamp
	ahead           ahead.Times[string]
	lastInitiation  time.Time

	// Towards the remote: mac1/cookie keys derived from its public key, the
	// latest cookie it sent us, and the mac1 of our last handshake message.
	mac1Key    [32]byte
	cookieKey  [32]byte
	cookie     [16]byte
	cookieAt   time.Time
	lastMAC1   [16]byte
	hasLastMAC bool
}

// NewPeer creates handshake state towards remote.
func (l *Local) NewPeer(remote PublicKey) *Peer {
	p := &Peer{local: l, remote: remote}
	p.mac1Key = hashOf([]byte(labelMAC1), remote[:])
	p.cookieKey = hashOf([]byte(labelCookie), remote[:])
	p.ss, p.ssErr = dh(l.static, remote[:])
	return p
}

// Remote returns the peer's static public key.
func (p *Peer) Remote() PublicKey { return p.remote }

// SetPresharedKey replaces the PSK used by the next handshake. Sessions
// already established keep the keys they derived.
func (p *Peer) SetPresharedKey(k PresharedKey) {
	p.mu.Lock()
	p.psk = k
	p.mu.Unlock()
}

// aeadSeal and aeadOpen use key with the all-zero nonce, as every
// handshake AEAD does (each key is used once). dst is the field the result
// goes into and must be exactly its size: Seal and Open append, so a field
// of the wrong size would get a new slice and stay unfilled, with no error.
// The key copy lives on the stack and is wiped.
func aeadSeal(dst []byte, key *[32]byte, plaintext, ad []byte) {
	var k chacha20poly1305.Key
	k.SetKey(key)
	var nonce [chacha20poly1305.NonceSize]byte
	out := k.Seal(dst[:0], &nonce, plaintext, ad)
	k.Wipe()
	if len(out) != len(dst) || &out[0] != &dst[0] {
		panic("wireguard: handshake field of the wrong size")
	}
}

func aeadOpen(dst []byte, key *[32]byte, ciphertext, ad []byte) error {
	var k chacha20poly1305.Key
	k.SetKey(key)
	var nonce [chacha20poly1305.NonceSize]byte
	out, err := k.Open(dst[:0], &nonce, ciphertext, ad)
	k.Wipe()
	if err != nil {
		return ErrDecrypt
	}
	if len(out) != len(dst) || (len(out) > 0 && &out[0] != &dst[0]) {
		return ErrBadMessage
	}
	return nil
}

// CreateInitiation builds a handshake initiation using localIndex as the
// sender index. It resets any handshake in progress with this peer.
func (p *Peer) CreateInitiation(localIndex uint32) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ssErr != nil {
		return nil, p.ssErr
	}
	l := p.local
	// Later than the last one, whatever the clock says: a clock that was
	// ahead and has been set back would otherwise have every peer refuse
	// this node's initiations as replays until it gets there again.
	ts := tai64n(l.date())
	if !tai64nAfter(ts, p.sentTimestamp) {
		var ok bool
		if ts, ok = tai64nNext(p.sentTimestamp); !ok {
			return nil, ErrNoTimestamp
		}
	}
	p.sentTimestamp = ts
	eph, err := l.ephemeral()
	if err != nil {
		return nil, err
	}

	msg := make([]byte, MessageInitiationSize)
	msg[0] = MessageInitiationType
	binary.LittleEndian.PutUint32(msg[4:8], localIndex)

	c := initialChainKey
	h := initialHash
	mixHash(&h, p.remote[:])

	epub := eph.PublicKey().Bytes()
	copy(msg[initEphemeral:], epub)
	kdf(c[:], epub, &c)
	mixHash(&h, epub)

	es, err := dh(eph, p.remote[:])
	if err != nil {
		return nil, err
	}
	var key [32]byte
	kdf(c[:], es[:], &c, &key)
	aeadSeal(msg[initStatic:initTimestamp], &key, l.public[:], h[:])
	mixHash(&h, msg[initStatic:initTimestamp])

	kdf(c[:], p.ss[:], &c, &key)
	aeadSeal(msg[initTimestamp:initMAC1], &key, ts[:], h[:])
	mixHash(&h, msg[initTimestamp:initMAC1])
	clear(key[:])
	clear(es[:])

	p.addMACs(msg, initMAC1)

	p.state = hsInitiationCreated
	p.hash = h
	p.chainKey = c // by itself: assigned in pairs, arrays go through a copy
	clear(c[:])
	p.ephemeral = eph
	p.localIndex = localIndex
	return msg, nil
}

// ConsumeInitiation validates an initiation addressed to l, identifies the
// sender through lookup, and records the handshake on that peer. The caller
// checks mac1/mac2 (CheckMACs) before calling this when under load.
func (l *Local) ConsumeInitiation(msg []byte, lookup func(PublicKey) *Peer) (*Peer, error) {
	if len(msg) != MessageInitiationSize || msg[0] != MessageInitiationType || msg[1]|msg[2]|msg[3] != 0 {
		return nil, ErrBadMessage
	}
	if !l.checkMAC1(msg, initMAC1) {
		return nil, ErrBadMAC1
	}

	c := initialChainKey
	h := l.responderHash

	epub := msg[initEphemeral:initStatic]
	kdf(c[:], epub, &c)
	mixHash(&h, epub)

	es, err := dh(l.static, epub)
	if err != nil {
		return nil, err
	}
	var key [32]byte
	defer func() { // a replayed or unknown peer's initiation ends below too
		clear(c[:])
		clear(key[:])
		clear(es[:])
	}()
	kdf(c[:], es[:], &c, &key)
	var remote PublicKey
	if err := aeadOpen(remote[:], &key, msg[initStatic:initTimestamp], h[:]); err != nil {
		return nil, err
	}
	mixHash(&h, msg[initStatic:initTimestamp])

	p := lookup(remote)
	if p == nil {
		return nil, ErrUnknownPeer
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ssErr != nil {
		return nil, p.ssErr
	}
	kdf(c[:], p.ss[:], &c, &key)
	var ts [tai64nSize]byte
	if err := aeadOpen(ts[:], &key, msg[initTimestamp:initMAC1], h[:]); err != nil {
		return nil, err
	}
	mixHash(&h, msg[initTimestamp:initMAC1])

	// Only now, with the message fully authenticated, apply replay and flood
	// checks and touch the peer's state.
	now, date := l.Now(), l.date()
	if !p.freshTimestamp(ts, date) {
		return nil, ErrReplayedHS
	}
	if !p.lastInitiation.IsZero() && now.Sub(p.lastInitiation) < HandshakeInitiationRate {
		return nil, ErrFlood
	}
	p.noteTimestamp(ts, date)
	p.lastInitiation = now

	p.state = hsInitiationConsumed
	p.hash = h
	p.chainKey = c
	copy(p.remoteEph[:], epub)
	p.remoteIdx = binary.LittleEndian.Uint32(msg[4:8])
	p.ephemeral = nil
	return p, nil
}

// maxClockAhead is how far ahead of this node's clock the timestamp of an
// initiation may be for both clocks to pass for right. clockSetBack is how
// much further ahead of it one that passed is found when the clock was set
// back since, and not just put right by a second or a few.
const (
	maxClockAhead = 2 * time.Minute
	clockSetBack  = 10 * time.Second
)

// freshTimestamp reports whether an initiation with the timestamp ts may be
// taken: whether it is later than the latest taken before.
//
// Timestamps well ahead of this node's clock are the exception: one of the
// two clocks was wrong when they were taken. If it was the peer's, all that
// it sends once its clock is right comes before them, and it would be kept
// out until that time comes. So they are counted apart (core/ahead): each is
// refused a second time, and one that is not ahead is held against the latest
// of the others. One that is more than maxClockAhead ahead has to be later
// than all of them too, as from a clock that is wrong and runs on. If it was
// this node's clock, it gets to them when it is put right, and they count
// like any other.
//
// The third case is that both were wrong and are right again, which is one
// clock's doing where the nodes go by the same (Date). The latest timestamp
// is then itself ahead, by as much as the clock was, and a peer that has
// started again since, and forgotten it, would be kept out for that long. So
// it is moved to those ahead, and the end of the two minutes takes its
// place, which comes after all that was taken while the clock was right: the
// peer is heard two minutes after its first try. Only here can a timestamp be
// taken a second time, by an initiation from while the clocks were wrong,
// recorded and sent again when its time comes, if the peer has sent none
// later by then. It gets a response and nothing else, for the session can't
// be confirmed without the peer's keys, and it doesn't keep the peer's own
// out for more than ahead.Well. p.mu is held.
func (p *Peer) freshTimestamp(ts [tai64nSize]byte, now time.Time) bool {
	limit := tai64n(now.Add(maxClockAhead))
	if tai64nAfter(p.latestTimestamp, tai64n(now.Add(maxClockAhead+clockSetBack))) {
		if !p.standIn {
			p.ahead.Add(string(p.latestTimestamp[:]))
		}
		p.latestTimestamp, p.standIn = limit, true
	}
	date := tai64n(now)
	if last := p.ahead.Passed(string(date[:])); last > string(p.latestTimestamp[:]) {
		p.latestTimestamp, p.standIn = [tai64nSize]byte([]byte(last)), false
	}
	if !tai64nAfter(ts, p.latestTimestamp) || p.ahead.Has(string(ts[:])) {
		return false
	}
	return !tai64nAfter(ts, limit) || string(ts[:]) > p.ahead.Last()
}

// noteTimestamp records that an initiation with the timestamp ts, which
// freshTimestamp let through, was taken. p.mu is held.
func (p *Peer) noteTimestamp(ts [tai64nSize]byte, now time.Time) {
	if !tai64nAfter(ts, tai64n(now.Add(ahead.Well))) {
		p.latestTimestamp, p.standIn = ts, false
		return
	}
	p.ahead.Add(string(ts[:]))
	// What the peer sent before is old: all of it if this is the first from
	// it, else (for its clock may be put right the next moment, to a little
	// behind this one) what is no longer about now. After one that is far
	// ahead nothing is known of when the peer sends the next.
	old := tai64n(now)
	if p.latestTimestamp != ([tai64nSize]byte{}) {
		if tai64nAfter(ts, tai64n(now.Add(maxClockAhead))) {
			return
		}
		old = tai64n(now.Add(-ahead.Well))
	}
	if tai64nAfter(old, p.latestTimestamp) {
		p.latestTimestamp, p.standIn = old, true
	}
}

// CreateResponse answers a consumed initiation, using localIndex as the
// sender index, and returns the response and the new session. The session
// cannot send until it has received a packet from the initiator.
func (p *Peer) CreateResponse(localIndex uint32) ([]byte, *Keypair, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != hsInitiationConsumed {
		return nil, nil, ErrUnexpectedState
	}
	l := p.local
	eph, err := l.ephemeral()
	if err != nil {
		return nil, nil, err
	}

	msg := make([]byte, MessageResponseSize)
	msg[0] = MessageResponseType
	binary.LittleEndian.PutUint32(msg[4:8], localIndex)
	binary.LittleEndian.PutUint32(msg[8:12], p.remoteIdx)

	c, h := p.chainKey, p.hash
	epub := eph.PublicKey().Bytes()
	copy(msg[respEphemeral:], epub)
	kdf(c[:], epub, &c)
	mixHash(&h, epub)

	ee, err := dh(eph, p.remoteEph[:])
	if err != nil {
		return nil, nil, err
	}
	kdf(c[:], ee[:], &c)
	se, err := dh(eph, p.remote[:])
	if err != nil {
		return nil, nil, err
	}
	kdf(c[:], se[:], &c)
	clear(ee[:])
	clear(se[:])

	var tau, key [32]byte
	kdf(c[:], p.psk[:], &c, &tau, &key)
	mixHash(&h, tau[:])
	aeadSeal(msg[respEmpty:respMAC1], &key, nil, h[:])
	mixHash(&h, msg[respEmpty:respMAC1])
	clear(tau[:])
	clear(key[:])

	p.addMACs(msg, respMAC1)

	// Responder: receive with T_send_i, send with T_recv_i. (newKeypair
	// overwrites ti and tr.)
	var ti, tr [32]byte
	kdf(c[:], nil, &ti, &tr)
	noteSleeps()
	kp := newKeypair(&tr, &ti, false, localIndex, p.remoteIdx, l.Now())
	clear(c[:])
	p.reset()
	return msg, kp, nil
}

// ConsumeResponse completes a handshake this peer initiated and returns the
// new session, which may send immediately.
func (p *Peer) ConsumeResponse(msg []byte) (*Keypair, error) {
	if len(msg) != MessageResponseSize || msg[0] != MessageResponseType || msg[1]|msg[2]|msg[3] != 0 {
		return nil, ErrBadMessage
	}
	if !p.local.checkMAC1(msg, respMAC1) {
		return nil, ErrBadMAC1
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != hsInitiationCreated {
		return nil, ErrUnexpectedState
	}
	if binary.LittleEndian.Uint32(msg[8:12]) != p.localIndex {
		return nil, ErrWrongReceiver
	}
	l := p.local
	c, h := p.chainKey, p.hash

	epub := msg[respEphemeral:respEmpty]
	kdf(c[:], epub, &c)
	mixHash(&h, epub)

	ee, err := dh(p.ephemeral, epub)
	if err != nil {
		return nil, err
	}
	kdf(c[:], ee[:], &c)
	se, err := dh(l.static, epub)
	if err != nil {
		return nil, err
	}
	kdf(c[:], se[:], &c)
	clear(ee[:])
	clear(se[:])

	var tau, key [32]byte
	kdf(c[:], p.psk[:], &c, &tau, &key)
	mixHash(&h, tau[:])
	err = aeadOpen(nil, &key, msg[respEmpty:respMAC1], h[:])
	clear(tau[:])
	clear(key[:])
	if err != nil {
		clear(c[:])
		return nil, err
	}

	var ti, tr [32]byte
	kdf(c[:], nil, &ti, &tr)
	noteSleeps()
	kp := newKeypair(&ti, &tr, true, p.localIndex, binary.LittleEndian.Uint32(msg[4:8]), l.Now())
	clear(c[:])
	p.reset()
	return kp, nil
}

// reset wipes the in-progress handshake: the hash, the chaining key and the
// peer's ephemeral key are overwritten. Our own ephemeral key is a
// crypto/ecdh value, which can only be dropped for the garbage collector
// (spec §2, zeroization caveat). Caller holds p.mu.
func (p *Peer) reset() {
	p.state = hsZeroed
	clear(p.hash[:])
	clear(p.chainKey[:])
	clear(p.remoteEph[:])
	p.ephemeral = nil
}

// Forget gives up the initiation p made and still waits for an answer to, if
// there is one: what the handshake left is wiped (see reset), and a response
// that comes after all is refused.
func (p *Peer) Forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state == hsInitiationCreated {
		p.reset()
	}
}

// addMACs fills mac1 (and mac2 if we hold a fresh cookie) at offset off.
// Caller holds p.mu.
func (p *Peer) addMACs(msg []byte, off int) {
	m1 := macOf(p.mac1Key[:], msg[:off])
	copy(msg[off:], m1[:])
	p.lastMAC1, p.hasLastMAC = m1, true
	if !p.cookieAt.IsZero() && p.local.Now().Sub(p.cookieAt) < CookieRefreshTime {
		m2 := macOf(p.cookie[:], msg[:off+16])
		copy(msg[off+16:], m2[:])
	}
}

func (l *Local) checkMAC1(msg []byte, off int) bool {
	want := macOf(l.mac1Key[:], msg[:off])
	return subtle.ConstantTimeCompare(want[:], msg[off:off+16]) == 1
}

// CheckMAC1 reports whether msg is a handshake message with a valid mac1:
// its sender knows our public key. Callers count only such messages when
// they decide whether they are under load; anyone can send bytes that
// merely look like an initiation (findings #99).
func (l *Local) CheckMAC1(msg []byte) bool {
	off := macOffset(msg)
	return off >= 0 && l.checkMAC1(msg, off)
}

// CheckMAC2 reports whether msg, whose mac1 the caller has checked, carries
// a valid mac2 for src (the cookie we would hand that address).
func (l *Local) CheckMAC2(msg, src []byte) bool {
	off := macOffset(msg)
	if off < 0 {
		return false
	}
	tau := l.cookieFor(src)
	want := macOf(tau[:], msg[:off+16])
	return subtle.ConstantTimeCompare(want[:], msg[off+16:off+32]) == 1
}

// MAC1Key is the key of mac1 on handshake messages to one peer. Unlike the
// handshake state, it says nothing secret: it is derived from the peer's
// public key alone.
type MAC1Key [32]byte

// NewMAC1Key returns the mac1 key of messages to remote.
func NewMAC1Key(remote PublicKey) MAC1Key {
	return MAC1Key(hashOf([]byte(labelMAC1), remote[:]))
}

// Initiates reports whether msg is a handshake initiation made for the peer
// whose key k is (its mac1 is right for k). A socket that sees initiations
// go out can tell by it which peer each is for, where several peers share
// an address.
func (k *MAC1Key) Initiates(msg []byte) bool {
	if len(msg) != MessageInitiationSize || msg[0] != MessageInitiationType {
		return false
	}
	want := macOf(k[:], msg[:initMAC1])
	return subtle.ConstantTimeCompare(want[:], msg[initMAC1:initMAC1+16]) == 1
}

// macOffset returns the mac1 offset for a handshake message, or -1.
func macOffset(msg []byte) int {
	switch {
	case len(msg) == MessageInitiationSize && msg[0] == MessageInitiationType:
		return initMAC1
	case len(msg) == MessageResponseSize && msg[0] == MessageResponseType:
		return respMAC1
	}
	return -1
}

// CheckMACs verifies mac1 of a handshake message and, when underLoad, also
// mac2 against a cookie bound to src (the sender's address bytes, e.g. IP
// followed by port). If it returns needCookie, the caller should answer with
// CreateCookieReply instead of processing the message.
func (l *Local) CheckMACs(msg, src []byte, underLoad bool) (ok, needCookie bool) {
	off := macOffset(msg)
	if off < 0 || !l.checkMAC1(msg, off) {
		return false, false
	}
	if !underLoad || l.CheckMAC2(msg, src) {
		return true, false
	}
	return false, true
}

// cookieFor returns MAC(R_secret, src), rotating the secret every
// CookieRefreshTime.
func (l *Local) cookieFor(src []byte) [16]byte {
	l.cookieMu.Lock()
	defer l.cookieMu.Unlock()
	now := l.Now()
	if l.cookieSecretAt.IsZero() || now.Sub(l.cookieSecretAt) >= CookieRefreshTime {
		if _, err := io.ReadFull(l.Rand, l.cookieSecret[:]); err != nil {
			panic(err)
		}
		l.cookieSecretAt = now
	}
	return macOf(l.cookieSecret[:], src)
}

// CreateCookieReply builds a cookie reply to a handshake message received
// from src while under load.
func (l *Local) CreateCookieReply(msg, src []byte) ([]byte, error) {
	off := macOffset(msg)
	if off < 0 {
		return nil, ErrBadMessage
	}
	tau := l.cookieFor(src)
	out := make([]byte, MessageCookieReplySize)
	out[0] = MessageCookieReplyType
	copy(out[4:8], msg[4:8]) // receiver = the sender index of msg
	if _, err := io.ReadFull(l.Rand, out[8:32]); err != nil {
		return nil, err
	}
	a, _ := chacha20poly1305.NewX(l.cookieKey[:])
	a.Seal(out[32:32], out[8:32], tau[:], msg[off:off+16])
	return out, nil
}

// ConsumeCookieReply stores the cookie from a reply to our last handshake
// message, so the next one carries a valid mac2.
func (p *Peer) ConsumeCookieReply(msg []byte) error {
	if len(msg) != MessageCookieReplySize || msg[0] != MessageCookieReplyType {
		return ErrBadMessage
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.hasLastMAC {
		return ErrNoCookieExpected
	}
	a, _ := chacha20poly1305.NewX(p.cookieKey[:])
	var cookie [16]byte
	if _, err := a.Open(cookie[:0], msg[8:32], msg[32:], p.lastMAC1[:]); err != nil {
		return ErrDecrypt
	}
	p.cookie = cookie
	p.cookieAt = p.local.Now()
	return nil
}

// AddMAC2 fills msg, the initiation p made last and still waits for an
// answer to, with a mac2 from the cookie p holds, and reports whether it
// did: msg can then be sent again as it is. The MACs are outside what the
// handshake hashes, so it stays the same handshake, and a response to
// either copy completes it. A caller that answered a cookie reply with a
// new initiation instead would abandon the state the first one's response
// needs, and a cookie reply can be made by anyone who saw the initiation
// and knows the responder's public key.
func (p *Peer) AddMAC2(msg []byte) bool {
	if len(msg) != MessageInitiationSize || msg[0] != MessageInitiationType {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != hsInitiationCreated || binary.LittleEndian.Uint32(msg[4:8]) != p.localIndex ||
		!p.hasLastMAC || subtle.ConstantTimeCompare(msg[initMAC1:initMAC2], p.lastMAC1[:]) != 1 {
		return false // not the initiation in flight
	}
	if p.cookieAt.IsZero() || p.local.Now().Sub(p.cookieAt) >= CookieRefreshTime {
		return false
	}
	m2 := macOf(p.cookie[:], msg[:initMAC2])
	copy(msg[initMAC2:], m2[:])
	return true
}
