// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Sealed frames. A frame in the clear (frag.go) shows what it carries, and
// only the message it is part of is authenticated, once it is whole. A
// sealed frame is made for one peer: it shows nothing but its length, each
// fragment is known for the peer's on its own, before it is put with
// others, and whose it is costs next to nothing to find out.
//
//	"SQ" | 2 | nonce (12) | hint (4) | ChaCha20-Poly1305(fragment)
//
// The nonce is 11 random bytes, the same for every fragment of a message
// and its id, and a byte with the fragment's index and count (4 bits
// each). The keys come from the X25519 secret of the two WireGuard keys,
// as the Init MAC's does, with one pair of keys for each direction: a frame
// that comes back to its sender is nobody's. The hint is the start of the
// AES-256 encryption of the nonce under the direction's second key: it tells
// the receiver whose frame it is at the cost of one block per peer, before
// anything is computed over the rest. It protects nothing: a frame is taken
// only if the AEAD opens.
//
// What the fragments make up is the same message as in the clear, checked
// in the same way: sealing hides and guards the exchange from everyone but
// the pair, and adds nothing to what the PSK rests on. A recorded frame can
// still be sent again, and is then a copy of the message, as before.
//
// Sealed frames go to peers the signed map lists the capability for
// (Peer.Sealed), and to nobody else; what arrives sealed is answered
// sealed. Frames in the clear are taken from anyone, as they always were:
// they are put together apart from the sealed ones, and nothing of an
// exchange that is sealed (its ids, its session id) is known to whoever
// would forge them.
const (
	sealedVersion  = 2
	sealedNonce    = chacha20poly1305.NonceSize
	sealedHeader   = 3 + sealedNonce + 4
	sealedOverhead = sealedHeader + chacha20poly1305.Overhead
	// sealedFragPayload is the larger fragment of a sealed message: three to
	// an Init or a response, as largeFragPayload makes, and still within
	// IPv6's minimum MTU (a frame of 1215 bytes, 1263 on IPv6). A retry uses
	// fragPayload, as in the clear.
	sealedFragPayload = 1180
	// hintTries is how many hints are compared per second, over all frames
	// whose sender is not known at the address they come from, and
	// hintBurst how many at once: a few hundredths of a core. With 20 peers
	// that is 100000 such frames a second, with 500 it is 4000.
	hintTries = 2000000
	hintBurst = hintTries / 4
	// Reassembly of sealed frames holds more than that of frames in the
	// clear: only the pair can make one, so what these bound is recorded
	// frames sent again, each of full size, between two fragments of a real
	// message. (Per source: of one peer's from there, see fragSrc.)
	maxSealedPerSrc = 128
	maxSealedKnown  = 512
	maxSealedOther  = 256
)

// msgIDSize is the size of a message's id in a sealed frame.
const msgIDSize = sealedNonce - 1

// frameKey seals the frames of one direction.
type frameKey struct {
	aead chacha20poly1305.Key
	hint cipher.Block
}

// frameKeys are a peer's: out for what goes to it, in for what comes.
type frameKeys struct {
	peer    wireguard.PublicKey
	out, in frameKey
}

// pairKeys derives what this node shares with a peer: the Init MAC key and
// the frame keys (nil without an identity, or for a key that is no point).
func (m *Manager) pairKeys(peer wireguard.PublicKey) (initKey []byte, frames *frameKeys) {
	if m.wgPriv == nil {
		return nil, nil
	}
	pub, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return nil, nil
	}
	ss, err := m.wgPriv.ECDH(pub)
	if err != nil {
		return nil, nil
	}
	defer clear(ss)
	lo, hi := m.static.WG[:], peer[:]
	lower := bytes.Compare(lo, hi) <= 0
	if !lower {
		lo, hi = hi, lo
	}
	salt := append(append([]byte{}, lo...), hi...)
	initKey, err = hkdf.Key(sha256.New, ss, salt, "subspace-pq-init-auth", 32)
	if err != nil {
		return nil, nil
	}
	// The lower key's direction first: AEAD key, hint key; then the other's.
	k, err := hkdf.Key(sha256.New, ss, salt, "subspace-pq-frames", 128)
	if err != nil {
		return nil, nil
	}
	defer clear(k)
	frames = &frameKeys{peer: peer}
	first, second := &frames.out, &frames.in
	if !lower {
		first, second = second, first
	}
	for i, d := range []*frameKey{first, second} {
		d.aead.SetKey((*[32]byte)(k[64*i:]))
		if d.hint, err = aes.NewCipher(k[64*i+32 : 64*i+64]); err != nil {
			return nil, nil
		}
	}
	return initKey, frames
}

// hintOf is the hint of a frame with nonce under k. buf is two blocks of
// scratch space.
func (k *frameKey) hintOf(nonce []byte, buf *[2 * aes.BlockSize]byte) uint32 {
	in, out := buf[:aes.BlockSize], buf[aes.BlockSize:]
	clear(in)
	copy(in, nonce)
	k.hint.Encrypt(out, in)
	return binary.BigEndian.Uint32(out)
}

// newMsgID is a random message id.
func newMsgID() (id [msgIDSize]byte) {
	rand.Read(id[:])
	return id
}

// seal makes the frame of one fragment.
func (k *frameKeys) seal(id [msgIDSize]byte, idx, count int, part []byte) []byte {
	f := make([]byte, 0, sealedOverhead+len(part))
	f = append(f, 'S', 'Q', sealedVersion)
	f = append(f, id[:]...)
	f = append(f, byte(idx<<4|count))
	nonce := [sealedNonce]byte(f[3:])
	var buf [2 * aes.BlockSize]byte
	f = binary.BigEndian.AppendUint32(f, k.out.hintOf(nonce[:], &buf))
	return k.out.aead.Seal(f, &nonce, part, f[:sealedHeader:sealedHeader])
}

// open opens a frame of the peer's.
func (k *frameKeys) open(f []byte) ([]byte, bool) {
	nonce := [sealedNonce]byte(f[3:])
	part, err := k.in.aead.Open(nil, &nonce, f[sealedHeader:], f[:sealedHeader:sealedHeader])
	return part, err == nil
}

// isSealed reports whether f says it is a sealed frame.
func isSealed(f []byte) bool {
	return len(f) > 3 && f[0] == 'S' && f[1] == 'Q' && f[2] == sealedVersion
}

// openFrame finds who sealed a frame, among the peers known at the address
// it came from and then among all of them, and opens it. It takes no lock
// that a handler holds.
func (m *Manager) openFrame(f []byte, from netip.AddrPort, relayed bool) (fragment, *frameKeys, bool) {
	if !isSealed(f) || len(f) <= sealedOverhead || len(f) > sealedOverhead+maxFragPayload {
		return fragment{}, nil, false
	}
	nonce := f[3 : 3+sealedNonce]
	idx, count := int(nonce[msgIDSize]>>4), int(nonce[msgIDSize]&15)
	if !validCount(count) || idx >= count {
		return fragment{}, nil, false
	}
	hint := binary.BigEndian.Uint32(f[3+sealedNonce:])
	buf := new([2 * aes.BlockSize]byte)
	search := func(l []authKey) (fragment, *frameKeys, bool) {
		for _, k := range l {
			if k.frames == nil || k.frames.in.hintOf(nonce, buf) != hint {
				continue
			}
			if part, ok := k.frames.open(f); ok {
				return fragment{id: [msgIDSize]byte(nonce), peer: k.wg, idx: idx, count: count, payload: part}, k.frames, true
			}
		}
		return fragment{}, nil, false
	}
	if known := m.knownSrc.Load(); known != nil {
		if fr, k, ok := search((*known)[sourceOf(from, relayed)]); ok {
			return fr, k, true
		}
	}
	all := m.allPeers.Load()
	if all == nil || len(*all) == 0 || !m.hints.allow(len(*all), m.now()) {
		return fragment{}, nil, false
	}
	return search(*all)
}

// hintBudget bounds the searches over every peer.
type hintBudget struct {
	mu sync.Mutex
	b  bucket
}

// allow takes one search over n peers from the budget.
func (h *hintBudget) allow(n int, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.b.take(now, hintTries/float64(n), hintBurst/float64(n))
}

// form is how a message travels.
type form struct {
	// large: in the larger fragments, which its sender takes as well.
	large bool
	// keys: sealed, with these; nil: in the clear.
	keys *frameKeys
}

// receive takes one frame and returns the messages it completes, with the
// form they came in: at most one that is sealed, and in the clear possibly
// several, of which the caller's checks find the real one (see addAll).
func (m *Manager) receive(f []byte, from netip.AddrPort, relayed bool) ([][]byte, form) {
	if !isSealed(f) {
		msgs, large := m.frags.addAll(f, from, relayed, m.now())
		return msgs, form{large: large}
	}
	fr, keys, ok := m.openFrame(f, from, relayed)
	if !ok || m.before || m.unsealed {
		return nil, form{}
	}
	msgs := m.sealedFrags.place(fr, from, relayed, m.now())
	return msgs, form{large: len(msgs) > 0 && fr.count < fragCount(len(msgs[0]), fragPayload), keys: keys}
}

// frames cuts msg into frames of form f.
func (f form) frames(msg []byte) [][]byte {
	size := fragPayload
	switch {
	case f.large && f.keys != nil:
		size = sealedFragPayload
	case f.large:
		size = largeFragPayload
	}
	id := newMsgID()
	count := fragCount(len(msg), size)
	out := make([][]byte, 0, count)
	for i := range count {
		part := msg[i*size : min((i+1)*size, len(msg))]
		if f.keys != nil {
			out = append(out, f.keys.seal(id, i, count, part))
			continue
		}
		frame := make([]byte, 0, frameHeader+len(part))
		frame = append(frame, 'S', 'Q', 1)
		frame = append(frame, id[:4]...)
		frame = append(frame, byte(i), byte(count))
		out = append(out, append(frame, part...))
	}
	return out
}
