// SPDX-License-Identifier: BSD-2-Clause

// Package relayproto is the wire format between nodes and relays, and
// between nodes for hole punching (docs/relay.md, spec §3f).
//
// Control: a node holds a mutually authenticated TLS connection to every
// relay in its map (node cert ↔ relay cert, both from the mesh CA). Over it
// the node registers (presenting its coordinator-signed ticket bundle) and
// receives a session id and key. Data then flows over UDP, each node→relay
// frame MAC'd with the session key, or over the TLS stream when UDP is
// blocked. Relays only ever carry WireGuard ciphertext and PQ exchange
// messages, both authenticated end to end, so deliveries carry no MAC.
//
// Every UDP datagram of this protocol starts with Magic, which can't be
// mistaken for a WireGuard message (whose first byte is 1..4) or a PQ
// exchange frame ("SQ"), so all three can share a socket.
package relayproto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// Magic starts every datagram and stream frame: "SR" + version 1.
var Magic = [3]byte{'S', 'R', 1}

// Frame types.
const (
	TypeEcho      byte = 0x01 // node → relay: txid; unauthenticated (like STUN)
	TypeEchoReply byte = 0x02 // relay → node: txid + observed source address
	TypeBind      byte = 0x10 // node → relay (UDP): attach this UDP source to a session
	TypeKeepalive byte = 0x11 // node → relay (UDP): keep the NAT mapping and binding alive
	TypeData      byte = 0x20 // node → relay: forward payload to dst
	TypeDeliver   byte = 0x21 // relay → node: payload from src
	TypeStatus    byte = 0x22 // relay → node: why a Data frame wasn't forwarded
	TypePunch     byte = 0x30 // node → node: hole-punch probe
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

// Echo builds an echo request.
func Echo(txid [TxIDLen]byte) []byte { return append(start(TypeEcho, TxIDLen), txid[:]...) }

// EchoReply builds the relay's answer: the source address it saw.
func EchoReply(txid [TxIDLen]byte, observed netip.AddrPort) []byte {
	b := append(start(TypeEchoReply, TxIDLen+19), txid[:]...)
	return appendAddrPort(b, observed)
}

// ParseEcho returns the txid of an echo request.
func ParseEcho(b []byte) (txid [TxIDLen]byte, err error) {
	if !IsFrame(b) || Type(b) != TypeEcho || len(b) != header+TxIDLen {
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

// MAC computes the frame MAC with the session key.
func MAC(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)[:MACLen]
}

func sealed(key []byte, b []byte) []byte { return append(b, MAC(key, b)...) }

// Bind attaches the sender's UDP source address to a session.
func Bind(session [SessionLen]byte, key []byte) []byte {
	return sealed(key, append(start(TypeBind, SessionLen+MACLen), session[:]...))
}

// Keepalive refreshes the binding and the NAT mapping.
func Keepalive(session [SessionLen]byte, key []byte) []byte {
	return sealed(key, append(start(TypeKeepalive, SessionLen+MACLen), session[:]...))
}

// Data asks the relay to forward payload to dst. Over UDP it carries the
// session id and a MAC; over the TLS stream (key == nil) neither.
func Data(session [SessionLen]byte, key []byte, dst [KeyLen]byte, channel byte, payload []byte) []byte {
	b := start(TypeData, SessionLen+KeyLen+1+len(payload)+MACLen)
	if key != nil {
		b = append(b, session[:]...)
	}
	b = append(b, dst[:]...)
	b = append(b, channel)
	b = append(b, payload...)
	if key != nil {
		b = sealed(key, b)
	}
	return b
}

// SessionOf returns the session id of a UDP Bind, Keepalive or Data frame.
func SessionOf(b []byte) (s [SessionLen]byte, ok bool) {
	if !IsFrame(b) || len(b) < header+SessionLen+MACLen {
		return s, false
	}
	switch Type(b) {
	case TypeBind, TypeKeepalive, TypeData:
	default:
		return s, false
	}
	copy(s[:], b[header:])
	return s, true
}

// CheckMAC verifies a UDP frame's trailing MAC.
func CheckMAC(key, b []byte) bool {
	if len(b) < header+MACLen {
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

// ParseData parses a Data frame; udp says whether it carries a session id
// and MAC (check the MAC first with CheckMAC).
func ParseData(b []byte, udp bool) (DataFrame, error) {
	var f DataFrame
	if !IsFrame(b) || Type(b) != TypeData {
		return f, ErrMalformed
	}
	body := b[header:]
	if udp {
		if len(body) < SessionLen+MACLen {
			return f, ErrMalformed
		}
		body = body[SessionLen : len(body)-MACLen]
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

// ---- relay → node ----

// Deliver carries a forwarded payload from src.
func Deliver(src [KeyLen]byte, channel byte, payload []byte) []byte {
	b := start(TypeDeliver, KeyLen+1+len(payload))
	b = append(b, src[:]...)
	b = append(b, channel)
	return append(b, payload...)
}

// ParseDeliver parses a Deliver frame.
func ParseDeliver(b []byte) (src [KeyLen]byte, channel byte, payload []byte, err error) {
	if !IsFrame(b) || Type(b) != TypeDeliver || len(b) < header+KeyLen+1 || len(b)-header-KeyLen-1 > MaxPayload {
		return src, 0, nil, ErrMalformed
	}
	copy(src[:], b[header:])
	return src, b[header+KeyLen], b[header+KeyLen+1:], nil
}

// Status tells a node why its Data frame for dst wasn't forwarded.
func Status(code byte, dst [KeyLen]byte, resumeAt time.Time) []byte {
	b := start(TypeStatus, 1+KeyLen+8)
	b = append(b, code)
	b = append(b, dst[:]...)
	var t uint64
	if !resumeAt.IsZero() {
		t = uint64(resumeAt.Unix())
	}
	return binary.BigEndian.AppendUint64(b, t)
}

// ParseStatus parses a Status frame.
func ParseStatus(b []byte) (code byte, dst [KeyLen]byte, resumeAt time.Time, err error) {
	if !IsFrame(b) || Type(b) != TypeStatus || len(b) != header+1+KeyLen+8 {
		return 0, dst, resumeAt, ErrMalformed
	}
	code = b[header]
	copy(dst[:], b[header+1:])
	if t := binary.BigEndian.Uint64(b[header+1+KeyLen:]); t != 0 {
		resumeAt = time.Unix(int64(t), 0)
	}
	return code, dst, resumeAt, nil
}

// ---- node ↔ node hole punching ----

// Punch is a probe from the node with WireGuard key from.
func Punch(from [KeyLen]byte, txid [TxIDLen]byte) []byte {
	b := append(start(TypePunch, KeyLen+TxIDLen), from[:]...)
	return append(b, txid[:]...)
}

// PunchAck answers a probe, reporting the source address it came from.
func PunchAck(from [KeyLen]byte, txid [TxIDLen]byte, observed netip.AddrPort) []byte {
	b := append(start(TypePunchAck, KeyLen+TxIDLen+19), from[:]...)
	b = append(b, txid[:]...)
	return appendAddrPort(b, observed)
}

// ParsePunch parses a Punch or PunchAck frame.
func ParsePunch(b []byte) (from [KeyLen]byte, txid [TxIDLen]byte, observed netip.AddrPort, err error) {
	if !IsFrame(b) || (Type(b) != TypePunch && Type(b) != TypePunchAck) || len(b) < header+KeyLen+TxIDLen {
		return from, txid, observed, ErrMalformed
	}
	copy(from[:], b[header:])
	copy(txid[:], b[header+KeyLen:])
	if Type(b) == TypePunchAck {
		observed, _, err = readAddrPort(b[header+KeyLen+TxIDLen:])
	}
	return from, txid, observed, err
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
