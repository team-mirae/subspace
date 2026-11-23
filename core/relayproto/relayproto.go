// SPDX-License-Identifier: BSD-2-Clause

// Package relayproto is the wire format between nodes and relays, and
// between nodes for hole punching (docs/relay.md, spec §3f).
//
// Control: a node holds a mutually authenticated TLS connection to every
// relay in its map (node cert ↔ relay cert, both from the mesh CA). Over it
// the node registers (presenting its coordinator-signed ticket bundle) and
// receives a session id and key. Data then flows over UDP, every frame in
// either direction carrying a counter and a MAC with the session key (only
// that node and the relay know it), or over the TLS stream when UDP is
// blocked. Relays only ever carry WireGuard ciphertext and PQ exchange
// messages, both authenticated end to end; the session MAC authenticates
// the hop, so spoofed relay frames (Status, Deliver) are dropped.
//
// Every UDP datagram of this protocol starts with Magic, which can't be
// mistaken for a WireGuard message (whose first byte is 1..4) or a PQ
// exchange frame ("SQ"), so all three can share a socket.
package relayproto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// Magic starts every datagram and stream frame: "SR" + version 2.
// Version 2 (counters and MACs on every UDP frame, authenticated punch
// probes) doesn't interoperate with version 1, whose frames a version-2
// node or relay doesn't recognise and drops.
var Magic = [3]byte{'S', 'R', 2}

// Frame types.
const (
	TypeEcho      byte = 0x01 // node → relay: txid; unauthenticated (like STUN)
	TypeEchoReply byte = 0x02 // relay → node: txid + observed source address
	TypeBind      byte = 0x10 // node → relay (UDP): attach this UDP source to a session
	TypeKeepalive byte = 0x11 // node → relay (UDP): keep the NAT mapping and binding alive
	TypeData      byte = 0x20 // node → relay: forward payload to dst
	TypeDeliver   byte = 0x21 // relay → node: payload from src
	TypeStatus    byte = 0x22 // relay → node: why a Data frame wasn't forwarded
	TypePunch     byte = 0x30 // node → node: hole-punch probe (peer-authenticated)
	TypePunchAck  byte = 0x31 // node → node: probe answer (echoes txid, reports observed source)
)

// Channels inside Data/Deliver frames.
const (
	ChannelWG byte = 1 // WireGuard datagram
	ChannelPQ byte = 2 // PQ PSK exchange message (client/pq framing)
)

// Status codes.
const (
	StatusLimitReached  byte = 1 // daily egress cap reached; ResumeAt is when it resets
	StatusNotRegistered byte = 2 // dst has no registration on this relay
	StatusDenied        byte = 3 // no valid ticket for (src, dst), or src/dst denylisted
	StatusBadSession    byte = 4 // unknown session or bad MAC: re-register
)

const (
	KeyLen     = 32 // WireGuard public key
	SessionLen = 16
	MACLen     = 16
	TxIDLen    = 12
	CounterLen = 8
	header     = len(Magic) + 1
	// MaxPayload bounds a forwarded payload (WireGuard MTU + overhead, or a
	// PQ fragment).
	MaxPayload = 1500
)

var ErrMalformed = errors.New("relayproto: malformed frame")

// IsFrame reports whether b starts with the relay magic.
func IsFrame(b []byte) bool {
	return len(b) > header && b[0] == Magic[0] && b[1] == Magic[1] && b[2] == Magic[2]
}

// Type returns the frame type (call IsFrame first).
func Type(b []byte) byte { return b[3] }

func start(t byte, n int) []byte {
	b := make([]byte, 0, header+n)
	b = append(b, Magic[:]...)
	return append(b, t)
}

// ---- echo (endpoint discovery) ----

// echoPad pads an Echo to the size of the largest EchoReply, so the relay
// never answers an unauthenticated (spoofable) source with more bytes than
// it received.
const echoPad = 19

// Echo builds an echo request.
func Echo(txid [TxIDLen]byte) []byte {
	b := append(start(TypeEcho, TxIDLen+echoPad), txid[:]...)
	return append(b, make([]byte, echoPad)...)
}

// EchoReply builds the relay's answer: the source address it saw.
func EchoReply(txid [TxIDLen]byte, observed netip.AddrPort) []byte {
	b := append(start(TypeEchoReply, TxIDLen+19), txid[:]...)
	return appendAddrPort(b, observed)
}

// ParseEcho returns the txid of an echo request.
func ParseEcho(b []byte) (txid [TxIDLen]byte, err error) {
	if !IsFrame(b) || Type(b) != TypeEcho || len(b) != header+TxIDLen+echoPad {
		return txid, ErrMalformed
	}
	copy(txid[:], b[header:])
	return txid, nil
}

// ParseEchoReply returns the txid and observed address.
func ParseEchoReply(b []byte) (txid [TxIDLen]byte, observed netip.AddrPort, err error) {
	if !IsFrame(b) || Type(b) != TypeEchoReply || len(b) < header+TxIDLen {
		return txid, observed, ErrMalformed
	}
	copy(txid[:], b[header:])
	observed, _, err = readAddrPort(b[header+TxIDLen:])
	return txid, observed, err
}

// ---- session-authenticated node → relay frames ----
//
// Over UDP, Bind, Keepalive and Data carry the session id, a counter and a
// trailing MAC over everything before it:
//
//	magic | type | session (16) | counter (8) | body | MAC (16)
//
// The counter is per session and direction, starts at 1 and grows by one
// per frame; the receiver checks the MAC first, then rejects counters it
// has seen or that fell out of its Replay window, so a captured frame can't
// be replayed (from any address).

// MAC computes the frame MAC with the session key.
func MAC(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)[:MACLen]
}

func sealed(key []byte, b []byte) []byte { return append(b, MAC(key, b)...) }

func upHeader(t byte, session [SessionLen]byte, ctr uint64, n int) []byte {
	b := start(t, SessionLen+CounterLen+n+MACLen)
	b = append(b, session[:]...)
	return binary.BigEndian.AppendUint64(b, ctr)
}

// Bind attaches the sender's UDP source address to a session.
func Bind(session [SessionLen]byte, key []byte, ctr uint64) []byte {
	return sealed(key, upHeader(TypeBind, session, ctr, 0))
}

// Keepalive refreshes the binding and the NAT mapping.
func Keepalive(session [SessionLen]byte, key []byte, ctr uint64) []byte {
	return sealed(key, upHeader(TypeKeepalive, session, ctr, 0))
}

// Data asks the relay to forward payload to dst. Over UDP it carries the
// session id, counter and MAC; over the TLS stream (key == nil) none of
// them.
func Data(session [SessionLen]byte, key []byte, ctr uint64, dst [KeyLen]byte, channel byte, payload []byte) []byte {
	var b []byte
	if key != nil {
		b = upHeader(TypeData, session, ctr, KeyLen+1+len(payload))
	} else {
		b = start(TypeData, KeyLen+1+len(payload))
	}
	b = append(b, dst[:]...)
	b = append(b, channel)
	b = append(b, payload...)
	if key != nil {
		b = sealed(key, b)
	}
	return b
}

// SessionOf returns the session id and counter of a UDP Bind, Keepalive
// or Data frame (not yet authenticated: check the MAC with CheckMAC).
func SessionOf(b []byte) (s [SessionLen]byte, ctr uint64, ok bool) {
	if !IsFrame(b) || len(b) < header+SessionLen+CounterLen+MACLen {
		return s, 0, false
	}
	switch Type(b) {
	case TypeBind, TypeKeepalive, TypeData:
	default:
		return s, 0, false
	}
	copy(s[:], b[header:])
	return s, binary.BigEndian.Uint64(b[header+SessionLen:]), true
}

// CheckMAC verifies a UDP frame's trailing MAC.
func CheckMAC(key, b []byte) bool {
	if len(b) < header+MACLen || len(key) == 0 {
		return false
	}
	n := len(b) - MACLen
	return hmac.Equal(MAC(key, b[:n]), b[n:])
}

// DataFrame is a parsed Data frame.
type DataFrame struct {
	Dst     [KeyLen]byte
	Channel byte
	Payload []byte
}

// ParseData parses a Data frame; udp says whether it carries a session id,
// counter and MAC (check the MAC first with CheckMAC).
func ParseData(b []byte, udp bool) (DataFrame, error) {
	var f DataFrame
	if !IsFrame(b) || Type(b) != TypeData {
		return f, ErrMalformed
	}
	body := b[header:]
	if udp {
		if len(body) < SessionLen+CounterLen+MACLen {
			return f, ErrMalformed
		}
		body = body[SessionLen+CounterLen : len(body)-MACLen]
	}
	if len(body) < KeyLen+1 || len(body)-KeyLen-1 > MaxPayload {
		return f, ErrMalformed
	}
	copy(f.Dst[:], body)
	f.Channel = body[KeyLen]
	f.Payload = body[KeyLen+1:]
	if f.Channel != ChannelWG && f.Channel != ChannelPQ {
		return f, ErrMalformed
	}
	return f, nil
}

// ---- replay protection ----

// replayBits is the Replay window: counters this far behind the highest
// one seen are still accepted once (UDP reorders).
const replayBits = 1024

// Replay is a sliding-window replay filter for frame counters (like
// WireGuard's, RFC 6479). The zero value is ready; it is not safe for
// concurrent use.
type Replay struct {
	last uint64
	bits [replayBits / 64]uint64
}

// Accept reports whether ctr is new and marks it seen. Call it only for
// authenticated frames, so forgeries can't move the window. Counter 0 is
// never accepted.
func (w *Replay) Accept(ctr uint64) bool {
	if ctr == 0 {
		return false
	}
	if ctr > w.last {
		if ctr-w.last >= replayBits {
			clear(w.bits[:])
		} else {
			// Ends on i == ctr, not on i > ctr: at ctr = 2^64-1 the
			// increment wraps to 0 and "i <= ctr" would never be false.
			for i := w.last + 1; ; i++ {
				w.bits[(i%replayBits)/64] &^= 1 << (i % 64)
				if i == ctr {
					break
				}
			}
		}
		w.last = ctr
	} else if w.last-ctr >= replayBits {
		return false
	}
	word, bit := (ctr%replayBits)/64, uint64(1)<<(ctr%64)
	if w.bits[word]&bit != 0 {
		return false
	}
	w.bits[word] |= bit
	return true
}

// Last is the highest counter accepted so far.
func (w *Replay) Last() uint64 { return w.last }

// ---- relay → node ----
//
// Over UDP, Deliver and Status are authenticated the same way, with the
// receiving node's session key and the relay's own counter for that
// session (the node knows the relay by its address and has one session
// with it):
//
//	magic | type | counter (8) | body | MAC (16)
//
// so a spoofed Status or Deliver is dropped. Over the TLS stream
// (key == nil) neither counter nor MAC is present.

// ErrBadMAC means a frame failed authentication.
var ErrBadMAC = errors.New("relayproto: bad MAC")

func downHeader(t byte, key []byte, ctr uint64, n int) []byte {
	if key == nil {
		return start(t, n)
	}
	return binary.BigEndian.AppendUint64(start(t, CounterLen+n+MACLen), ctr)
}

func seal(key, b []byte) []byte {
	if key == nil {
		return b
	}
	return sealed(key, b)
}

// openDown checks a relay → node frame's MAC (when key != nil) and returns
// its counter and body.
func openDown(b, key []byte) (ctr uint64, body []byte, err error) {
	body = b[header:]
	if key == nil {
		return 0, body, nil
	}
	if len(body) < CounterLen+MACLen {
		return 0, nil, ErrMalformed
	}
	if !CheckMAC(key, b) {
		return 0, nil, ErrBadMAC
	}
	return binary.BigEndian.Uint64(body), body[CounterLen : len(body)-MACLen], nil
}

// Deliver carries a forwarded payload from src; key and ctr authenticate
// it over UDP (key == nil on the TLS stream).
func Deliver(key []byte, ctr uint64, src [KeyLen]byte, channel byte, payload []byte) []byte {
	b := downHeader(TypeDeliver, key, ctr, KeyLen+1+len(payload))
	b = append(b, src[:]...)
	b = append(b, channel)
	return seal(key, append(b, payload...))
}

// ParseDeliver parses a Deliver frame, checking its MAC with key (nil on
// the TLS stream). Check ctr against a Replay window.
func ParseDeliver(b, key []byte) (ctr uint64, src [KeyLen]byte, channel byte, payload []byte, err error) {
	if !IsFrame(b) || Type(b) != TypeDeliver {
		return 0, src, 0, nil, ErrMalformed
	}
	ctr, body, err := openDown(b, key)
	if err != nil {
		return 0, src, 0, nil, err
	}
	if len(body) < KeyLen+1 || len(body)-KeyLen-1 > MaxPayload {
		return 0, src, 0, nil, ErrMalformed
	}
	copy(src[:], body)
	return ctr, src, body[KeyLen], body[KeyLen+1:], nil
}

// Status tells a node why its Data frame for dst wasn't forwarded; key
// and ctr authenticate it over UDP (key == nil on the TLS stream).
func Status(key []byte, ctr uint64, code byte, dst [KeyLen]byte, resumeAt time.Time) []byte {
	b := downHeader(TypeStatus, key, ctr, 1+KeyLen+8)
	b = append(b, code)
	b = append(b, dst[:]...)
	var t uint64
	if !resumeAt.IsZero() {
		t = uint64(resumeAt.Unix())
	}
	return seal(key, binary.BigEndian.AppendUint64(b, t))
}

// ParseStatus parses a Status frame, checking its MAC with key (nil on the
// TLS stream).
func ParseStatus(b, key []byte) (ctr uint64, code byte, dst [KeyLen]byte, resumeAt time.Time, err error) {
	if !IsFrame(b) || Type(b) != TypeStatus {
		return 0, 0, dst, resumeAt, ErrMalformed
	}
	ctr, body, err := openDown(b, key)
	if err != nil {
		return 0, 0, dst, resumeAt, err
	}
	if len(body) != 1+KeyLen+8 {
		return 0, 0, dst, resumeAt, ErrMalformed
	}
	code = body[0]
	copy(dst[:], body[1:])
	if t := binary.BigEndian.Uint64(body[1+KeyLen:]); t != 0 && t < 1<<62 {
		resumeAt = time.Unix(int64(t), 0)
	}
	return ctr, code, dst, resumeAt, nil
}

// ---- node ↔ node hole punching ----
//
// Probes are authenticated with a key only the two peers can compute
// (PunchKey: from the X25519 static-static secret of their WireGuard keys),
// so a node answers only its peers and a scanner learns nothing, not even
// the node's WireGuard key:
//
//	Punch:    magic | type | sender WG key (32) | txid (12) | MAC (16)
//	PunchAck: magic | type | txid (12) | observed address | MAC (16)
//
// The answer names no key (the prober knows whom it probed by txid) and is
// never larger than the probe.

// PunchKey derives the punch MAC key between our WireGuard key pair and a
// peer's public key; both sides get the same key.
func PunchKey(priv [KeyLen]byte, self, peer [KeyLen]byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return nil, err
	}
	ss, err := k.ECDH(pub)
	if err != nil {
		return nil, err
	}
	defer clear(ss)
	if subtle.ConstantTimeCompare(ss, make([]byte, len(ss))) == 1 {
		return nil, errors.New("relayproto: low-order peer key")
	}
	a, b := self[:], peer[:]
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	return hkdf.Key(sha256.New, ss, append(append([]byte{}, a...), b...), "subspace-punch", 32)
}

// Punch is a probe from the node with WireGuard key from, MAC'd with the
// pair's PunchKey.
func Punch(key []byte, from [KeyLen]byte, txid [TxIDLen]byte) []byte {
	b := append(start(TypePunch, KeyLen+TxIDLen+MACLen), from[:]...)
	return sealed(key, append(b, txid[:]...))
}

// PunchAck answers a probe, reporting the source address it came from.
func PunchAck(key []byte, txid [TxIDLen]byte, observed netip.AddrPort) []byte {
	b := append(start(TypePunchAck, TxIDLen+19+MACLen), txid[:]...)
	return sealed(key, appendAddrPort(b, observed))
}

// ParsePunch parses a Punch (check its MAC with CheckMAC and the sender's
// PunchKey).
func ParsePunch(b []byte) (from [KeyLen]byte, txid [TxIDLen]byte, err error) {
	if !IsFrame(b) || Type(b) != TypePunch || len(b) != header+KeyLen+TxIDLen+MACLen {
		return from, txid, ErrMalformed
	}
	copy(from[:], b[header:])
	copy(txid[:], b[header+KeyLen:])
	return from, txid, nil
}

// ParsePunchAck parses a PunchAck (check its MAC with CheckMAC and the
// PunchKey of the peer probed with txid).
func ParsePunchAck(b []byte) (txid [TxIDLen]byte, observed netip.AddrPort, err error) {
	if !IsFrame(b) || Type(b) != TypePunchAck || len(b) < header+TxIDLen+MACLen {
		return txid, observed, ErrMalformed
	}
	copy(txid[:], b[header:])
	observed, rest, err := readAddrPort(b[header+TxIDLen : len(b)-MACLen])
	if err == nil && len(rest) != 0 {
		err = ErrMalformed
	}
	return txid, observed, err
}

// ---- TLS stream framing: 2-byte big-endian length + frame ----

// MaxStreamFrame bounds a frame on the TLS stream.
const MaxStreamFrame = 4096

// AppendStream frames b for the TLS stream.
func AppendStream(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b)))
	return append(dst, b...)
}

// ---- address encoding: 1 byte family (4|6) + addr + 2 byte port ----

func appendAddrPort(b []byte, ap netip.AddrPort) []byte {
	a := ap.Addr().Unmap()
	if a.Is4() {
		b = append(b, 4)
		x := a.As4()
		b = append(b, x[:]...)
	} else {
		b = append(b, 6)
		x := a.As16()
		b = append(b, x[:]...)
	}
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

func readAddrPort(b []byte) (netip.AddrPort, []byte, error) {
	if len(b) < 1 {
		return netip.AddrPort{}, nil, ErrMalformed
	}
	var a netip.Addr
	switch b[0] {
	case 4:
		if len(b) < 1+4+2 {
			return netip.AddrPort{}, nil, ErrMalformed
		}
		a = netip.AddrFrom4([4]byte(b[1:5]))
		b = b[5:]
	case 6:
		if len(b) < 1+16+2 {
			return netip.AddrPort{}, nil, ErrMalformed
		}
		a = netip.AddrFrom16([16]byte(b[1:17]))
		b = b[17:]
	default:
		return netip.AddrPort{}, nil, ErrMalformed
	}
	return netip.AddrPortFrom(a, binary.BigEndian.Uint16(b)), b[2:], nil
}
