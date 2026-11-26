// SPDX-License-Identifier: BSD-2-Clause

// Package wireguard implements the WireGuard protocol engine: the
// Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s handshake, mac1/mac2 and cookie
// replies, transport-data encryption and the anti-replay window, as specified
// in the WireGuard whitepaper (Donenfeld, NDSS 2017, rev. e2da747).
//
// The engine does no I/O and keeps no timers. Callers own the sockets, the
// receiver-index tables and the rekey schedule (the timer constants below are
// exported for them). This is the userspace path of docs/spec.md §2; on Linux
// with kernel WireGuard only the PSK is injected and this package is unused on
// the datapath.
//
// The pre-shared key slot is where subspace injects its post-quantum PSK.
package wireguard

import (
	"crypto/hmac"
	"encoding/binary"
	"hash"
	"time"

	"github.com/team-mirae/subspace/core/crypto/blake2s"
)

// Protocol strings (whitepaper §5.4).
const (
	construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	identifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	labelMAC1    = "mac1----"
	labelCookie  = "cookie--"
)

// Timer and limit constants (whitepaper §6.1), for callers that drive rekeying.
const (
	RekeyAfterMessages  = 1 << 60
	RejectAfterMessages = 1<<64 - 1<<13 - 1
	RekeyAfterTime      = 120 * time.Second
	RejectAfterTime     = 180 * time.Second
	RekeyAttemptTime    = 90 * time.Second
	RekeyTimeout        = 5 * time.Second
	KeepaliveTimeout    = 10 * time.Second
	CookieRefreshTime   = 120 * time.Second

	// DefaultMTU is the tunnel interface MTU (v0.5.8; 1420 before). 1280
	// fits a full packet in one datagram through a relay and over an IPv6
	// or small-MTU underlay: 1280 + 32 (transport message) + 77 (relay
	// Data frame) + 48 (IPv6, UDP) = 1437. Transport padding never grows a
	// packet past it.
	DefaultMTU = 1280
	// HandshakeInitiationRate is the minimum spacing between initiations
	// accepted from one peer (flood protection, as in wireguard-go).
	HandshakeInitiationRate = time.Second / 50
)

// Precomputed initial chain key and hash: C = HASH(construction),
// H = HASH(C || identifier).
var initialChainKey, initialHash = func() ([32]byte, [32]byte) {
	c := hashOf([]byte(construction))
	h := hashOf(c[:], []byte(identifier))
	return c, h
}()

func newBLAKE2s256() hash.Hash {
	d, _ := blake2s.New256(nil)
	return d
}

// hashOf is HASH(parts...) = BLAKE2s-256 over the concatenation.
func hashOf(parts ...[]byte) (out [32]byte) {
	d, _ := blake2s.New256(nil)
	for _, p := range parts {
		d.Write(p)
	}
	d.Sum(out[:0])
	return
}

// macOf is MAC(key, parts...) = keyed BLAKE2s-128.
func macOf(key []byte, parts ...[]byte) (out [16]byte) {
	d, err := blake2s.New128(key)
	if err != nil {
		panic(err) // keys here are always 16 or 32 bytes
	}
	for _, p := range parts {
		d.Write(p)
	}
	d.Sum(out[:0])
	return
}

func hmacOf(key []byte, parts ...[]byte) (out [32]byte) {
	m := hmac.New(newBLAKE2s256, key)
	for _, p := range parts {
		m.Write(p)
	}
	m.Sum(out[:0])
	return
}

// kdf returns the first n outputs of the HKDF-like KDF_n(key, input).
func kdf(n int, key, input []byte) [3][32]byte {
	var out [3][32]byte
	t0 := hmacOf(key, input)
	prev := []byte{}
	for i := 0; i < n; i++ {
		out[i] = hmacOf(t0[:], prev, []byte{byte(i + 1)})
		prev = out[i][:]
	}
	clear(t0[:])
	return out
}

func kdf1(key, input []byte) [32]byte { return kdf(1, key, input)[0] }

func kdf2(key, input []byte) ([32]byte, [32]byte) {
	o := kdf(2, key, input)
	return o[0], o[1]
}

func kdf3(key, input []byte) ([32]byte, [32]byte, [32]byte) {
	o := kdf(3, key, input)
	return o[0], o[1], o[2]
}

// mixHash sets h = HASH(h || data).
func mixHash(h *[32]byte, data []byte) { *h = hashOf(h[:], data) }

// tai64nSize is the size of a TAI64N timestamp.
const tai64nSize = 12

// tai64n encodes t as TAI64N, with the nanoseconds rounded down to about
// 16 ms so the timestamp leaks less about the sender's clock (as in
// wireguard-go and the kernel).
func tai64n(t time.Time) (out [tai64nSize]byte) {
	const base = uint64(0x400000000000000a) // 2^62 + 10
	const whitener = uint32(0x1000000 - 1)
	binary.BigEndian.PutUint64(out[0:8], base+uint64(t.Unix()))
	binary.BigEndian.PutUint32(out[8:12], uint32(t.Nanosecond())&^whitener)
	return
}

// tai64nAfter reports whether a is strictly later than b. Both are big-endian
// so byte order equals time order.
func tai64nAfter(a, b [tai64nSize]byte) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}
