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
	"encoding/binary"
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

// Elapsed is how long ago then was, as of now. Whoever judges the age of a
// key uses this, not Sub. Go's monotonic clock stops while the system
// sleeps, so after a sleep now.Sub(then) leaves the sleep out, and a
// session or a PSK looks as young as when the lid closed although the peer
// dropped it long ago (findings P1). The wall clock counts the sleep, so
// the wall clock's answer is taken where it is the larger, but only as far
// as the sleep the boot clock saw in between explains it (clock.go): a wall
// clock set forward used to age every key at once, and a node whose clock
// was stepped failed closed with every peer within a minute (round 10,
// R10-02). Set back, the wall clock can't make a key younger than the
// monotonic clock says. Without a boot clock, or for a time without a
// monotonic reading (read back from storage, or a test's), the wall clock
// is taken as it is.
func Elapsed(now, then time.Time) time.Duration {
	d, wall := now.Sub(then), now.Round(0).Sub(then.Round(0))
	if d >= wall {
		return d
	}
	if slept, ok := sleptBetween(then, now); ok {
		return min(wall, d+slept)
	}
	return wall
}

// Lasted is Elapsed by the clocks that can't be set alone, the monotonic one
// and the boot clock: for whoever keeps a time that setting the system's
// clock must not move, not even back over a sleep, which Elapsed then leaves
// out. Without a boot clock it is Elapsed. Both times need a monotonic
// reading.
//
// It errs long: a sleep that was not in the log yet when then was taken
// counts, although it came before (Elapsed is bounded by the wall clock
// there). Every call brings the log up to date. If there were more sleeps
// since then than the log holds, it is Elapsed too: the log would count
// those before.
func Lasted(now, then time.Time) time.Duration {
	if slept, ok := sleptBetween(then, now); ok && sleepsKnownSince(then) {
		return now.Sub(then) + slept
	}
	return Elapsed(now, then)
}

// Passed reports whether limit or more has passed since then, as of now: the
// same as Elapsed(now, then) >= limit, for whoever asks for every packet.
//
// Elapsed is never less than the monotonic clock's answer and never more
// than the larger of the two clocks', so where both are on the same side of
// the limit, that settles it. The sleep log, which has a lock that every
// packet of every peer would take, is asked only while the limit lies
// between them: after a sleep, or a step of the wall clock, for a key that
// is over by one clock and not by the other. (The two always differ by a
// little, so Elapsed itself asks the log most of the time.)
func Passed(now, then time.Time, limit time.Duration) bool {
	if now.Sub(then) >= limit {
		return true
	}
	if now.Round(0).Sub(then.Round(0)) < limit {
		return false
	}
	return Elapsed(now, then) >= limit
}

// Precomputed initial chain key and hash: C = HASH(construction),
// H = HASH(C || identifier).
var initialChainKey, initialHash = func() ([32]byte, [32]byte) {
	c := hashOf([]byte(construction))
	h := hashOf(c[:], []byte(identifier))
	return c, h
}()

// The digests below are values on the stack, wiped before returning: what
// they hash is mostly secret (chaining keys, DH results), and a digest made
// with New, or an HMAC from crypto/hmac, leaves its state on the heap for
// the garbage collector (findings #48). What comes out of the KDF is secret
// too, so hmacOf and kdf write it to where the caller keeps it, and the
// caller wipes that: an array returned by value stays behind in the stack
// frames it was passed through, where nothing wipes it.

// hashOf is HASH(parts...) = BLAKE2s-256 over the concatenation.
func hashOf(parts ...[]byte) (out [32]byte) {
	var d blake2s.Digest
	d.Init(blake2s.Size, nil)
	for _, p := range parts {
		d.Write(p)
	}
	d.Sum(out[:0])
	d.Wipe()
	return
}

// macOf is MAC(key, parts...) = keyed BLAKE2s-128.
func macOf(key []byte, parts ...[]byte) (out [16]byte) {
	var d blake2s.Digest
	if err := d.Init(blake2s.Size128, key); err != nil {
		panic(err) // keys here are always 16 or 32 bytes
	}
	for _, p := range parts {
		d.Write(p)
	}
	d.Sum(out[:0])
	d.Wipe()
	return
}

// hmacOf sets out to HMAC-BLAKE2s-256(key, parts...) (RFC 2104), which is
// what WireGuard's KDF is built on. Every key here is 32 bytes, shorter than
// a block, so it is used as it is.
func hmacOf(out *[32]byte, key []byte, parts ...[]byte) {
	if len(key) > blake2s.BlockSize {
		panic("wireguard: HMAC key longer than a block")
	}
	var ipad, opad [blake2s.BlockSize]byte
	copy(ipad[:], key)
	copy(opad[:], key)
	for i := range ipad {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	var d blake2s.Digest
	var inner [32]byte
	d.Init(blake2s.Size, nil)
	d.Write(ipad[:])
	for _, p := range parts {
		d.Write(p)
	}
	d.Sum(inner[:0])
	d.Init(blake2s.Size, nil)
	d.Write(opad[:])
	d.Write(inner[:])
	d.Sum(out[:0])
	d.Wipe()
	clear(ipad[:])
	clear(opad[:])
	clear(inner[:])
}

// kdf sets the arrays of out to the outputs of the HKDF-like KDF_n(key,
// input), n being how many there are. key and input are read before the
// first is written, so one of them may be the chaining key they replace:
// kdf(c[:], x, &c, &k) is (C, k) = KDF_2(C, x).
func kdf(key, input []byte, out ...*[32]byte) {
	var t0 [32]byte
	hmacOf(&t0, key, input)
	var prev []byte
	for i := range out {
		hmacOf(out[i], t0[:], prev, []byte{byte(i + 1)})
		prev = out[i][:]
	}
	clear(t0[:])
}

// mixHash sets h = HASH(h || data).
func mixHash(h *[32]byte, data []byte) { *h = hashOf(h[:], data) }

// tai64nSize is the size of a TAI64N timestamp.
const tai64nSize = 12

// tai64nStep is what the nanoseconds of a timestamp are rounded down to:
// about 16 ms, so that it says less about the sender's clock (as in
// wireguard-go and the kernel).
const tai64nStep = 1 << 24

// tai64Max is the last second TAI64 has a label for: those from 2^63 on are
// reserved.
const tai64Max = 1<<63 - 1

// tai64n encodes t as TAI64N, rounded down to tai64nStep. A time TAI64 has
// no label for becomes its first or last one, never one from the other end.
func tai64n(t time.Time) (out [tai64nSize]byte) {
	const base = 1<<62 + 10
	binary.BigEndian.PutUint64(out[0:8], uint64(base+min(max(t.Unix(), -base), tai64Max-base)))
	binary.BigEndian.PutUint32(out[8:12], uint32(t.Nanosecond())&^(tai64nStep-1))
	return
}

// tai64nNext is the first timestamp tai64n can make after ts; ok is false
// after the last one there is.
func tai64nNext(ts [tai64nSize]byte) (next [tai64nSize]byte, ok bool) {
	sec, ns := binary.BigEndian.Uint64(ts[0:8]), uint64(binary.BigEndian.Uint32(ts[8:12]))+tai64nStep
	if ns >= 1e9 {
		if sec >= tai64Max {
			return ts, false
		}
		sec, ns = sec+1, 0
	}
	binary.BigEndian.PutUint64(next[0:8], sec)
	binary.BigEndian.PutUint32(next[8:12], uint32(ns))
	return next, true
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
