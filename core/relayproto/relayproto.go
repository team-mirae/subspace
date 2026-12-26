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
// exchange frame ("SQ"), so all three can share a socket. The one exception
// is the compact Deliver (compact.go), whose first byte none of them has.
//
// Frame types added after v0.5.7 are used only with a peer that said it
// understands them: a relay and a node agree per session (api.RelayRegister
// Caps), two nodes go by the client version the map reports. A receiver
// ignores a type it doesn't know; it is never an error. That holds for what
// a relay delivers on the WireGuard channel too: a payload that starts with
// Magic is a frame of this protocol (a PunchCall), never the datapath's.
package relayproto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
)

// Magic starts every datagram and stream frame but the compact Deliver:
// "SR" + version 2.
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
	TypeBindCheck byte = 0x12 // node → relay (UDP): Bind that echoes the relay's last nonce (bind-check sessions)
	TypeBindAck   byte = 0x13 // relay → node (UDP): a nonce and the source address the relay saw
	TypeData      byte = 0x20 // node → relay: forward payload to dst
	TypeDeliver   byte = 0x21 // relay → node: payload from src
	TypeStatus    byte = 0x22 // relay → node: why a Data frame wasn't forwarded
	TypePunch     byte = 0x30 // node → node: hole-punch probe naming the sender's key (to peers before v0.5.8)
	TypePunchAck  byte = 0x31 // node → node: probe answer (echoes txid, reports observed source)
	TypePunch2    byte = 0x32 // node → node: hole-punch probe naming a per-pair tag, with a timestamp
	TypePunchCall byte = 0x33 // node → node, through a relay: "probe me at these addresses" (v0.5.16)
	TypePathMsg   byte = 0x34 // node → node: a ping, a test of a direct route and what came of it (pathmsg.go)
	TypePathData  byte = 0x35 // node → node: the load of such a test
	TypePack      byte = 0x36 // node → node: several WireGuard messages in one datagram (pack.go)
)

// TCPKeepAlive is the keep-alive both ends set on a node's TLS connection
// to a relay, and a relay on its connection to the coordinator: a probe
// after 45 s of silence and every 45 s after that, the connection given up
// after 4 unanswered ones (3 minutes). Go's default probes every 15 s, far
// more often than a NAT needs, on every idle node for every relay.
var TCPKeepAlive = net.KeepAliveConfig{Enable: true, Idle: 45 * time.Second, Interval: 45 * time.Second, Count: 4}

// Channels inside Data/Deliver frames.
const (
	ChannelWG byte = 1 // what a node would send to the peer's WireGuard port: a WireGuard datagram, or a PunchCall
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

// MACer computes frame MACs with one session key and keeps the keyed hash
// between frames: setting it up costs more than hashing a small frame, and
// a relay or node does it for every packet of a session. A MACer gives the
// same MACs as MAC and CheckMAC. It is not safe for concurrent use.
type MACer struct {
	h    hash.Hash
	sum  [sha256.Size]byte
	tail [CounterLen + KeyLen]byte // what a compact Deliver's MAC covers beyond the frame
}

// NewMACer returns a MACer for key.
func NewMACer(key []byte) *MACer { return &MACer{h: hmac.New(sha256.New, key)} }

func (m *MACer) mac(msg []byte) []byte {
	m.h.Reset()
	m.h.Write(msg)
	return m.h.Sum(m.sum[:0])[:MACLen]
}

// Seal appends b's MAC to b.
func (m *MACer) Seal(b []byte) []byte { return append(b, m.mac(b)...) }

// Check verifies a frame's trailing MAC, like CheckMAC.
func (m *MACer) Check(b []byte) bool {
	if len(b) < header+MACLen {
		return false
	}
	n := len(b) - MACLen
	return hmac.Equal(m.mac(b[:n]), b[n:])
}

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

// ---- confirmed bindings (api.RelayCapBindCheck) ----
//
// A Bind proves the session, not that its source address wants traffic: a
// node on a network without egress filtering could bind a spoofed address
// and have the relay send its deliveries there. In a session that agreed on
// bind-check, the node sends BindCheck instead of Bind and Keepalive, and
// the relay answers each with a BindAck sent to the address it came from:
//
//	BindCheck: magic | type | session (16) | counter (8) | nonce (8) | zero (4) | MAC (16)
//	BindAck:   magic | type | counter (8) | flags (1) | nonce (8) | observed address | MAC (16)
//
// A BindAck carries a fresh nonce; the next BindCheck echoes it (all zero
// before the first BindAck). The relay delivers to an address only once a
// BindCheck arrived from it with the nonce the relay last sent there, and
// only while that keeps happening, so a binding always belongs to someone
// who receives at that address. BindAck flag 1 says the BindCheck it
// answers confirmed the binding; without it the node sends a BindCheck with
// the new nonce at once. Both are authenticated like the other frames of
// their direction (counter and MAC over the whole frame). The observed
// address is the node's mapping as the relay sees it: unlike an EchoReply,
// nobody else can make it up.
//
// A BindCheck is padded to the size of the largest BindAck, so the relay
// never sends more than it received towards an address not yet confirmed.

// NonceLen is the size of a bind nonce.
const NonceLen = 8

const (
	bindPad      = 4
	bindCheckLen = header + SessionLen + CounterLen + NonceLen + bindPad + MACLen
	// BindConfirmed is the BindAck flag for "this address is now used for
	// deliveries".
	BindConfirmed byte = 1
)

// BindCheck attaches the sender's UDP source address to a session that
// confirms bindings; nonce is the one from the relay's last BindAck.
func BindCheck(session [SessionLen]byte, key []byte, ctr uint64, nonce [NonceLen]byte) []byte {
	b := append(upHeader(TypeBindCheck, session, ctr, NonceLen+bindPad), nonce[:]...)
	return sealed(key, append(b, make([]byte, bindPad)...))
}

// ParseBindCheck returns the nonce of a BindCheck (check its MAC and
// counter first, as for any frame SessionOf accepts).
func ParseBindCheck(b []byte) (nonce [NonceLen]byte, err error) {
	if !IsFrame(b) || Type(b) != TypeBindCheck || len(b) != bindCheckLen {
		return nonce, ErrMalformed
	}
	copy(nonce[:], b[header+SessionLen+CounterLen:])
	return nonce, nil
}

// Data asks the relay to forward payload to dst. Over UDP it carries the
// session id, counter and MAC; over the TLS stream (key == nil) none of
// them.
func Data(session [SessionLen]byte, key []byte, ctr uint64, dst [KeyLen]byte, channel byte, payload []byte) []byte {
	if key != nil {
		return NewMACer(key).Data(session, ctr, dst, channel, payload)
	}
	b := start(TypeData, KeyLen+1+len(payload))
	b = append(b, dst[:]...)
	b = append(b, channel)
	return append(b, payload...)
}

// Data is Data over UDP with m's session key.
func (m *MACer) Data(session [SessionLen]byte, ctr uint64, dst [KeyLen]byte, channel byte, payload []byte) []byte {
	return AppendData(make([]byte, 0, header+SessionLen+CounterLen+KeyLen+1+len(payload)+MACLen), m, session, ctr, dst, channel, payload)
}

// AppendData appends the frame that m's Data builds to b, which a node's
// send path reuses between packets. payload must not overlap b.
func AppendData(b []byte, m *MACer, session [SessionLen]byte, ctr uint64, dst [KeyLen]byte, channel byte, payload []byte) []byte {
	at := len(b)
	b = append(b, Magic[:]...)
	b = append(b, TypeData)
	b = append(b, session[:]...)
	b = binary.BigEndian.AppendUint64(b, ctr)
	b = append(b, dst[:]...)
	b = append(b, channel)
	b = append(b, payload...)
	return append(b, m.mac(b[at:])...)
}

// SessionOf returns the session id and counter of a UDP Bind, Keepalive,
// BindCheck or Data frame (not yet authenticated: check the MAC with
// CheckMAC).
func SessionOf(b []byte) (s [SessionLen]byte, ctr uint64, ok bool) {
	if !IsFrame(b) || len(b) < header+SessionLen+CounterLen+MACLen {
		return s, 0, false
	}
	switch Type(b) {
	case TypeBind, TypeKeepalive, TypeBindCheck, TypeData:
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

// Restart starts the window over, lower than it was: from now on only
// counters after last are accepted, each once. It is for counters that are
// times, after the clock they were held against had been ahead.
func (w *Replay) Restart(last uint64) {
	w.last = last
	for i := range w.bits {
		w.bits[i] = ^uint64(0)
	}
}

// Pass has every counter up to ctr count as accepted, those that never came
// too. It is for one that was accepted apart from the window.
func (w *Replay) Pass(ctr uint64) {
	if ctr >= w.last {
		w.Restart(ctr)
		return
	}
	for d := w.last - ctr; d < replayBits && d < w.last; d++ {
		c := w.last - d
		w.bits[(c%replayBits)/64] |= 1 << (c % 64)
	}
}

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

// DeliverLen is the size of a Deliver frame for a payload of n bytes: over
// UDP (counter and MAC) or on the TLS stream.
func DeliverLen(n int, udp bool) int {
	if udp {
		return header + CounterLen + KeyLen + 1 + n + MACLen
	}
	return header + KeyLen + 1 + n
}

// AppendDeliver appends the frame Deliver builds to dst, which a relay's
// hot path reuses between packets; m is the receiving node's MACer (nil on
// the TLS stream, where ctr isn't sent either).
func AppendDeliver(dst []byte, m *MACer, ctr uint64, src [KeyLen]byte, channel byte, payload []byte) []byte {
	at := len(dst)
	dst = append(dst, Magic[:]...)
	dst = append(dst, TypeDeliver)
	if m != nil {
		dst = binary.BigEndian.AppendUint64(dst, ctr)
	}
	dst = append(dst, src[:]...)
	dst = append(dst, channel)
	dst = append(dst, payload...)
	if m != nil {
		dst = append(dst, m.mac(dst[at:])...)
	}
	return dst
}

// BindAck answers a BindCheck (see there): flags (BindConfirmed), the
// nonce the next BindCheck must echo, and the source address the relay saw.
// Only ever sent over UDP.
func BindAck(key []byte, ctr uint64, flags byte, nonce [NonceLen]byte, observed netip.AddrPort) []byte {
	b := downHeader(TypeBindAck, key, ctr, 1+NonceLen+19)
	b = append(b, flags)
	b = append(b, nonce[:]...)
	return seal(key, appendAddrPort(b, observed))
}

// ParseBindAck parses a BindAck, checking its MAC with the session key.
// Check ctr against the Replay window Deliver and Status share.
func ParseBindAck(b, key []byte) (ctr uint64, flags byte, nonce [NonceLen]byte, observed netip.AddrPort, err error) {
	if !IsFrame(b) || Type(b) != TypeBindAck || key == nil {
		return 0, 0, nonce, observed, ErrMalformed
	}
	ctr, body, err := openDown(b, key)
	if err != nil {
		return 0, 0, nonce, observed, err
	}
	if len(body) < 1+NonceLen {
		return 0, 0, nonce, observed, ErrMalformed
	}
	copy(nonce[:], body[1:])
	observed, rest, err := readAddrPort(body[1+NonceLen:])
	if err == nil && len(rest) != 0 {
		err = ErrMalformed
	}
	return ctr, body[0], nonce, observed, err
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
	return parseDeliverBody(ctr, body)
}

// ParseDeliver is ParseDeliver over UDP, checking the MAC with m's session
// key.
func (m *MACer) ParseDeliver(b []byte) (ctr uint64, src [KeyLen]byte, channel byte, payload []byte, err error) {
	if !IsFrame(b) || Type(b) != TypeDeliver {
		return 0, src, 0, nil, ErrMalformed
	}
	body := b[header:]
	if len(body) < CounterLen+MACLen {
		return 0, src, 0, nil, ErrMalformed
	}
	if !m.Check(b) {
		return 0, src, 0, nil, ErrBadMAC
	}
	return parseDeliverBody(binary.BigEndian.Uint64(body), body[CounterLen:len(body)-MACLen])
}

func parseDeliverBody(ctr uint64, body []byte) (_ uint64, src [KeyLen]byte, channel byte, payload []byte, err error) {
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
//
// Punch still names the sender's static key in clear, on every network a
// probe crosses, and its MAC covers no time, so a captured probe draws an
// answer for as long as the keys last. Punch2 (v0.5.8) has neither fault:
//
//	Punch2: magic | type | tag (8) | time (8) | txid (12) | zero (4) | MAC (16)
//
// The tag stands for the sender: the first 8 bytes of HMAC(PunchKey,
// "subspace-punch-tag" | epoch (8) | sender WG key), epoch being the unix
// time divided by PunchEpoch. Only the receiver, which works out the tags
// its peers would use, can tell who sent the probe, and the tag changes
// with the epoch. time is the sender's clock in unix milliseconds; the
// receiver answers only within PunchWindow of its own clock, and each time
// value only once per peer (a Replay window), so a captured probe gets one
// answer at most. The answer is the same PunchAck.
//
// A node sends Punch2 only to a peer on v0.5.8 or later, and from then on
// no longer answers that peer's Punch; Punch remains for older peers.

// Punch2 timing.
const (
	// PunchEpoch is how long a punch tag stays the same.
	PunchEpoch = time.Hour
	// PunchWindow is how far a Punch2's time may be from the receiver's
	// clock (the PQ exchange asks the same of clocks).
	PunchWindow = 2 * time.Minute
	// PunchTagLen is the size of a punch tag.
	PunchTagLen = 8
)

const punchPad = 4

// PunchEpochOf is the tag epoch t falls in (the first for a time before 1970).
func PunchEpochOf(t time.Time) uint64 {
	return uint64(max(t.Unix(), 0)) / uint64(PunchEpoch/time.Second)
}

// PunchTag is the tag the node with WireGuard key from puts in its probes
// during epoch; key is the pair's PunchKey.
func PunchTag(key []byte, epoch uint64, from [KeyLen]byte) (tag [PunchTagLen]byte) {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("subspace-punch-tag"))
	m.Write(binary.BigEndian.AppendUint64(nil, epoch))
	m.Write(from[:])
	copy(tag[:], m.Sum(nil))
	return tag
}

// Punch2 is a probe carrying the sender's tag for the current epoch and
// its clock (unix milliseconds), MAC'd with the pair's PunchKey.
func Punch2(key []byte, tag [PunchTagLen]byte, ms uint64, txid [TxIDLen]byte) []byte {
	b := append(start(TypePunch2, PunchTagLen+8+TxIDLen+punchPad+MACLen), tag[:]...)
	b = binary.BigEndian.AppendUint64(b, ms)
	b = append(b, txid[:]...)
	return sealed(key, append(b, make([]byte, punchPad)...))
}

// ParsePunch2 parses a Punch2 (find the sender by its tag, then check the
// MAC with CheckMAC and that pair's PunchKey).
func ParsePunch2(b []byte) (tag [PunchTagLen]byte, ms uint64, txid [TxIDLen]byte, err error) {
	if !IsFrame(b) || Type(b) != TypePunch2 || len(b) != header+PunchTagLen+8+TxIDLen+punchPad+MACLen {
		return tag, 0, txid, ErrMalformed
	}
	copy(tag[:], b[header:])
	ms = binary.BigEndian.Uint64(b[header+PunchTagLen:])
	copy(txid[:], b[header+PunchTagLen+8:])
	return tag, ms, txid, nil
}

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

// ---- punch calls ----
//
// A punch probe only finds a path the prober can open. A peer behind a NAT
// that lets nothing in which it didn't begin (a container on a bridge
// network, a guest behind its host, a firewall that keeps state) is not
// reached at any address it reports, and a node that may only answer a
// peer is given none of that peer's addresses to probe (v0.5.8). Two such
// nodes on one switch, or on one machine, stayed on a relay for good.
//
// A PunchCall is how the node on the relay asks for the probes to come the
// other way. It goes to the peer through the relay, on the WireGuard
// channel, and lists the addresses the caller is at: its interfaces' and
// the mappings relays showed it. The peer probes them (Punch2); a probe
// that gets out of the peer's NAT and is answered is a direct path, which
// the peer moves to, and the caller's WireGuard follows it there. The peer
// answers a call with one of its own (CallAnswer), so that both ends probe
// the other's mapping at the same moment: that is a hole punch with
// addresses no map listed.
//
// The addresses are sealed for the peer (ChaCha20-Poly1305 under
// PunchCallKey, which only the pair can derive, one key per direction):
// the relay that carries a call learns nothing from it, and can't make one
// up or turn one round. Its time is checked like a Punch2's.

const (
	// MaxCallAddrs is how many addresses a PunchCall carries at the most.
	MaxCallAddrs = 8
	// CallAnswer marks a call sent in answer to one: it isn't answered.
	CallAnswer byte = 1

	callNonceLen = chacha20poly1305.NonceSize
	callFixed    = header + 8 + callNonceLen // what precedes the sealed part
)

// PunchCallKey is the key for the calls the node with WireGuard key from
// sends to the other node of the pair whose PunchKey is key.
func PunchCallKey(key []byte, from [KeyLen]byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("subspace-punch-call"))
	m.Write(from[:])
	return m.Sum(nil)
}

// PunchCall is a call carrying the sender's clock (unix milliseconds),
// flags (CallAnswer) and the addresses to probe, best first:
//
//	magic | type | time(8) | nonce(12) | sealed(flags(1) | count(1) | addresses) | tag(16)
//
// Addresses are encoded as in a PunchAck; magic, type and time are the
// additional data.
func PunchCall(callKey []byte, ms uint64, flags byte, addrs []netip.AddrPort) ([]byte, error) {
	if len(addrs) > MaxCallAddrs {
		return nil, ErrTooLong
	}
	aead, err := chacha20poly1305.New(callKey)
	if err != nil {
		return nil, err
	}
	b := binary.BigEndian.AppendUint64(start(TypePunchCall, 8+callNonceLen+2+19*len(addrs)+chacha20poly1305.Overhead), ms)
	var nonce [callNonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	pt := []byte{flags, byte(len(addrs))}
	for _, a := range addrs {
		if !a.IsValid() {
			return nil, ErrMalformed
		}
		pt = appendAddrPort(pt, a)
	}
	ad := b
	return aead.Seal(append(b, nonce[:]...), nonce[:], pt, ad), nil
}

// PunchCallTime is the time a PunchCall carries (check it before the
// work of opening the call).
func PunchCallTime(b []byte) (ms uint64, err error) {
	if !IsFrame(b) || Type(b) != TypePunchCall || len(b) < callFixed+2+chacha20poly1305.Overhead {
		return 0, ErrMalformed
	}
	return binary.BigEndian.Uint64(b[header:]), nil
}

// ParsePunchCall opens a PunchCall with the sender's PunchCallKey.
func ParsePunchCall(b, callKey []byte) (ms uint64, flags byte, addrs []netip.AddrPort, err error) {
	if ms, err = PunchCallTime(b); err != nil {
		return 0, 0, nil, err
	}
	aead, err := chacha20poly1305.New(callKey)
	if err != nil {
		return 0, 0, nil, err
	}
	pt, err := aead.Open(nil, b[header+8:callFixed], b[callFixed:], b[:header+8])
	if err != nil {
		return 0, 0, nil, ErrBadMAC
	}
	if len(pt) < 2 || int(pt[1]) > MaxCallAddrs {
		return 0, 0, nil, ErrMalformed
	}
	flags, rest := pt[0], pt[2:]
	for range int(pt[1]) {
		var a netip.AddrPort
		if a, rest, err = readAddrPort(rest); err != nil {
			return 0, 0, nil, err
		}
		addrs = append(addrs, a)
	}
	if len(rest) != 0 {
		return 0, 0, nil, ErrMalformed
	}
	return ms, flags, addrs, nil
}

// ---- TLS stream framing: 2-byte big-endian length + frame ----

// MaxStreamFrame bounds a frame on the TLS stream.
const MaxStreamFrame = 4096

// ErrTooLong means a frame is empty or longer than the stream framing's
// 2-byte length can say.
var ErrTooLong = errors.New("relayproto: frame doesn't fit the stream framing")

// AppendStream frames b for the TLS stream. A frame of more than 65535
// bytes (a registration naming over a thousand peers) is an error: its
// length used to be cut to 16 bits without a word, and the other end read
// the rest as frames.
func AppendStream(dst, b []byte) ([]byte, error) {
	if len(b) == 0 || len(b) > 0xffff {
		return dst, ErrTooLong
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b)))
	return append(dst, b...), nil
}

// StreamData is a Data frame for the TLS stream with its stream framing, as
// AppendStream frames what Data builds without a key, in one buffer.
func StreamData(dst [KeyLen]byte, channel byte, payload []byte) ([]byte, error) {
	n := header + KeyLen + 1 + len(payload)
	if n > 0xffff {
		return nil, ErrTooLong
	}
	b := make([]byte, 0, 2+n)
	b = binary.BigEndian.AppendUint16(b, uint16(n))
	b = append(b, Magic[:]...)
	b = append(b, TypeData)
	b = append(b, dst[:]...)
	b = append(b, channel)
	return append(b, payload...), nil
}

// StreamBatch bounds how many bytes of queued stream frames WriteQueued
// puts in one Write.
const StreamBatch = 16 << 10

var batchPool = sync.Pool{New: func() any { b := make([]byte, 0, StreamBatch); return &b }}

// WriteQueued writes frame, which carries its stream framing and was taken
// from q, to c along with the frames already waiting in q: as many as fit
// in StreamBatch bytes go out in one Write under one deadline, the rest in
// the next. It never waits for a frame to fill a batch, so a frame on its
// own goes out as before. A write error ends it.
func WriteQueued(c net.Conn, timeout time.Duration, frame []byte, q <-chan []byte) error {
	var bp *[]byte
	defer func() {
		if bp != nil {
			batchPool.Put(bp)
		}
	}()
	for frame != nil {
		out, batched := frame, false
		frame = nil
	fill:
		for len(out) < StreamBatch {
			var f []byte
			select {
			case f = <-q:
			default:
				break fill
			}
			if len(out)+len(f) > StreamBatch {
				frame = f // starts the next write
				break
			}
			if !batched {
				if bp == nil {
					bp = batchPool.Get().(*[]byte)
				}
				*bp, batched = append((*bp)[:0], out...), true
			}
			*bp = append(*bp, f...)
			out = *bp
		}
		c.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := c.Write(out); err != nil {
			return err
		}
	}
	return nil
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
