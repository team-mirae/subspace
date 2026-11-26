// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
)

// Errors returned by transport processing.
var (
	ErrNotConfirmed = errors.New("wireguard: responder session not yet confirmed by initiator")
	ErrExhausted    = errors.New("wireguard: session message limit reached")
	ErrReplay       = errors.New("wireguard: replayed or too old counter")
	ErrWiped        = errors.New("wireguard: session keys wiped")
)

// Keypair is one established session: a pair of transport keys plus the
// send counter and the receive replay window. Seal, Open and Wipe are safe
// for concurrent use.
type Keypair struct {
	// keys guards the two keys against Wipe: sealing or opening with a key
	// that is being overwritten would use a partly zero key. Seal and Open
	// hold it shared, Wipe exclusively.
	keys       sync.RWMutex
	send, recv chacha20poly1305.Key
	wiped      bool

	// LocalIndex is our receiver index for this session (incoming transport
	// messages carry it); RemoteIndex is the peer's, written into outgoing
	// transport messages.
	LocalIndex, RemoteIndex uint32
	// Initiator is true on the side that sent the initiation.
	Initiator bool
	// Created is when the session was derived, for RejectAfterTime and
	// RekeyAfterTime decisions by the caller (measured with Elapsed).
	Created time.Time

	sendCounter atomic.Uint64
	confirmed   atomic.Bool // responder may send only after receiving

	replayMu sync.Mutex
	replay   ReplayFilter
}

// newKeypair takes the two transport keys and overwrites the caller's
// copies.
func newKeypair(send, recv *[32]byte, initiator bool, local, remote uint32, now time.Time) *Keypair {
	kp := &Keypair{LocalIndex: local, RemoteIndex: remote, Initiator: initiator, Created: now}
	kp.send.SetKey(send)
	kp.recv.SetKey(recv)
	clear(send[:])
	clear(recv[:])
	kp.confirmed.Store(initiator)
	return kp
}

// SendCounter returns the number of messages sealed so far.
func (k *Keypair) SendCounter() uint64 { return k.sendCounter.Load() }

// Confirmed reports whether the session may send. The initiator's session
// is confirmed at once; the responder's after its first successful Open.
func (k *Keypair) Confirmed() bool { return k.confirmed.Load() }

// Wipe overwrites both transport keys. The session is over: Seal and Open
// return ErrWiped from then on. Callers wipe a session when it expires, is
// replaced or its peer goes (findings #48); until then the keys of a
// session the protocol considers finished would sit in memory.
func (k *Keypair) Wipe() {
	k.keys.Lock()
	k.send.Wipe()
	k.recv.Wipe()
	k.wiped = true
	k.keys.Unlock()
}

// Seal encrypts an IP packet (or nil for a keepalive) into a transport
// message appended to dst. The plaintext is zero-padded to a multiple of 16
// bytes, as the whitepaper specifies; the receiver recovers the real length
// from the IP header. A caller that knows the tunnel's MTU uses SealMTU.
func (k *Keypair) Seal(dst, packet []byte) ([]byte, error) { return k.SealMTU(dst, packet, 0) }

// SealMTU is Seal for a tunnel interface with the given MTU (0: unknown):
// the padding never grows a packet past the MTU, as in the Linux and Go
// implementations of WireGuard (see PaddedSize). Padding a full 1420-byte
// packet to 1424 made a 1504-byte datagram on an IPv6 path (findings P4).
//
// dst may be a buffer the caller reuses (dst[:0]); nothing is allocated
// when it has room for the message. It must not overlap packet.
func (k *Keypair) SealMTU(dst, packet []byte, mtu int) ([]byte, error) {
	if !k.confirmed.Load() {
		return nil, ErrNotConfirmed
	}
	k.keys.RLock()
	if k.wiped {
		k.keys.RUnlock()
		return nil, ErrWiped
	}
	n := k.sendCounter.Add(1) - 1
	if n >= RejectAfterMessages {
		k.sendCounter.Store(RejectAfterMessages)
		k.keys.RUnlock()
		return nil, ErrExhausted
	}
	padded := PaddedSize(len(packet), mtu)
	total := MessageTransportHeaderSize + padded + chacha20poly1305.Overhead
	ret, out := grow(dst, total)
	out[0] = MessageTransportType
	out[1], out[2], out[3] = 0, 0, 0
	binary.LittleEndian.PutUint32(out[4:8], k.RemoteIndex)
	binary.LittleEndian.PutUint64(out[8:16], n)
	body := out[MessageTransportHeaderSize : MessageTransportHeaderSize+padded]
	copy(body, packet)
	clear(body[len(packet):])
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], n)
	k.send.Seal(body[:0], &nonce, body, nil)
	k.keys.RUnlock()
	return ret, nil
}

// PaddedSize is the plaintext size of a transport message carrying a packet
// of n bytes on a tunnel with the given MTU (0: unknown): n rounded up to a
// multiple of 16, but not past the MTU. It is the rule of the Linux and Go
// implementations, including for a packet that is itself longer than the
// MTU (an interface set larger than the device was told): what is beyond
// the last whole MTU is rounded up the same way.
func PaddedSize(n, mtu int) int {
	if mtu <= 0 {
		return (n + 15) &^ 15
	}
	last := n
	if last > mtu {
		last %= mtu
	}
	return n - last + min((last+15)&^15, mtu)
}

// Open decrypts a transport message addressed to this session (the caller
// has already routed it by its receiver index) and returns the padded
// plaintext, appended to dst. An empty result is a keepalive.
//
// To decrypt in place, without allocating, pass the message's own
// ciphertext start as dst: msg[MessageTransportHeaderSize:][:0]. Nothing is
// written unless the message is authentic.
func (k *Keypair) Open(dst, msg []byte) ([]byte, error) {
	if len(msg) < MessageTransportMinSize || msg[0] != MessageTransportType || msg[1]|msg[2]|msg[3] != 0 {
		return nil, ErrBadMessage
	}
	if binary.LittleEndian.Uint32(msg[4:8]) != k.LocalIndex {
		return nil, ErrWrongReceiver
	}
	n := binary.LittleEndian.Uint64(msg[8:16])
	if n >= RejectAfterMessages {
		return nil, ErrReplay
	}
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], n)
	k.keys.RLock()
	if k.wiped {
		k.keys.RUnlock()
		return nil, ErrWiped
	}
	out, err := k.recv.Open(dst, &nonce, msg[MessageTransportHeaderSize:], nil)
	k.keys.RUnlock()
	if err != nil {
		return nil, ErrDecrypt
	}
	// Check the counter only after authentication, so forged packets cannot
	// advance the window.
	k.replayMu.Lock()
	ok := k.replay.Check(n)
	k.replayMu.Unlock()
	if !ok {
		return nil, ErrReplay
	}
	k.confirmed.Store(true)
	return out, nil
}

// ReceiverIndex returns the receiver index of a transport, response or
// cookie-reply message, which callers use to find the session or peer.
func ReceiverIndex(msg []byte) (uint32, bool) {
	switch {
	case len(msg) >= MessageTransportMinSize && msg[0] == MessageTransportType,
		len(msg) == MessageCookieReplySize && msg[0] == MessageCookieReplyType:
		return binary.LittleEndian.Uint32(msg[4:8]), true
	case len(msg) == MessageResponseSize && msg[0] == MessageResponseType:
		return binary.LittleEndian.Uint32(msg[8:12]), true
	}
	return 0, false
}

func grow(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	return head, head[len(in):]
}

// Replay window (RFC 6479 style), the same geometry as the Linux driver: a
// ring of 128 64-bit words, of which the newest 127 words' worth of
// counters (8128) are accepted out of order.
const (
	replayWords      = 128
	replayWindowSize = (replayWords - 1) * 64
)

// ReplayFilter tracks which counters have been received. The zero value is
// ready to use. It is not safe for concurrent use.
type ReplayFilter struct {
	last uint64
	ring [replayWords]uint64
}

// Check reports whether counter n is new and inside the window, and if so
// records it.
func (f *ReplayFilter) Check(n uint64) bool {
	idx := n / 64
	if n > f.last {
		cur := f.last / 64
		diff := min(idx-cur, replayWords)
		for i := uint64(1); i <= diff; i++ {
			f.ring[(cur+i)%replayWords] = 0
		}
		f.last = n
	} else if f.last-n > replayWindowSize {
		return false
	}
	w := &f.ring[idx%replayWords]
	bit := uint64(1) << (n % 64)
	if *w&bit != 0 {
		return false
	}
	*w |= bit
	return true
}
