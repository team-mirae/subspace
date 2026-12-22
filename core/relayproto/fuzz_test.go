// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
)

// FuzzParse feeds arbitrary bytes to every frame parser, as they arrive and
// with a right MAC under a key the parser knows, so that what follows the
// MAC check is reached too. None may panic, none may take a frame without
// its MAC, and a frame a parser takes is the one its builder makes of what
// was read, so that no two frames mean the same.
func FuzzParse(f *testing.F) {
	key := bytes.Repeat([]byte{7}, 32)
	var sess [SessionLen]byte
	var peer [KeyLen]byte
	var tx [TxIDLen]byte
	var nonce [NonceLen]byte
	var tag [PunchTagLen]byte
	v4, v6 := netip.MustParseAddrPort("192.0.2.1:9"), netip.MustParseAddrPort("[2001:db8::1]:9")
	call, err := PunchCall(key, 5, CallAnswer, []netip.AddrPort{v4, v6})
	if err != nil {
		f.Fatal(err)
	}
	for _, b := range [][]byte{
		Echo(tx), EchoReply(tx, v4), EchoReply(tx, v6),
		Bind(sess, key, 1), Keepalive(sess, key, 2), BindCheck(sess, key, 3, nonce), BindAck(key, 4, BindConfirmed, nonce, v6),
		Data(sess, key, 5, peer, ChannelPQ, []byte("x")), Data(sess, nil, 0, peer, ChannelWG, []byte("x")),
		Deliver(key, 6, peer, ChannelWG, []byte("x")), Deliver(nil, 0, peer, ChannelWG, nil),
		Status(key, 7, StatusLimitReached, peer, time.Unix(1_800_000_000, 0)), Status(nil, 0, StatusDenied, peer, time.Time{}),
		Punch(key, peer, tx), PunchAck(key, tx, v4), Punch2(key, tag, 8, tx), call,
	} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		same := func(what string, out, in []byte) {
			if !bytes.Equal(out, in) {
				t.Fatalf("%s: read from\n%x but written as\n%x", what, in, out)
			}
		}
		// written says whether an address can have come from a builder: they
		// write an IPv4 address as one, not mapped into IPv6.
		written := func(a netip.AddrPort) bool { return !a.Addr().Is4In6() }

		// Without a MAC: echoes, and frames on the TLS stream.
		if id, err := ParseEcho(in); err == nil {
			// Its padding is not read.
			same("echo", Echo(id)[:header+TxIDLen], in[:header+TxIDLen])
		}
		ParseEchoReply(in)
		if d, err := ParseData(in, false); err == nil {
			same("data (stream)", Data(sess, nil, 0, d.Dst, d.Channel, d.Payload), in)
		}
		if _, src, ch, p, err := ParseDeliver(in, nil); err == nil {
			same("deliver (stream)", Deliver(nil, 0, src, ch, p), in)
		}
		if _, code, dst, at, err := ParseStatus(in, nil); err == nil && !at.IsZero() {
			same("status (stream)", Status(nil, 0, code, dst, at), in)
		}
		if _, _, addrs, err := ParsePunchCall(in, key); err == nil && len(addrs) > MaxCallAddrs {
			t.Fatalf("a call with %d addresses", len(addrs))
		}

		// Under the MAC. in itself may be a seed, with a right one.
		m := NewMACer(key)
		if m.Check(in) != CheckMAC(key, in) {
			t.Fatal("MACer and CheckMAC disagree")
		}
		for _, b := range [][]byte{in, m.Seal(bytes.Clone(in))} {
			ok := CheckMAC(key, b)
			if s, ctr, known := SessionOf(b); known && ok {
				if d, err := ParseData(b, true); err == nil {
					same("data", Data(s, key, ctr, d.Dst, d.Channel, d.Payload), b)
				}
				if n, err := ParseBindCheck(b); err == nil {
					want := BindCheck(s, key, ctr, n)
					same("bind check", want[:len(want)-bindPad-MACLen], b[:len(b)-bindPad-MACLen])
				}
			}
			ctr, src, ch, p, err := ParseDeliver(b, key)
			ctr2, src2, ch2, p2, err2 := m.ParseDeliver(b)
			if ctr != ctr2 || src != src2 || ch != ch2 || !bytes.Equal(p, p2) || (err == nil) != (err2 == nil) {
				t.Fatal("MACer.ParseDeliver and ParseDeliver disagree")
			}
			if err == nil {
				same("deliver", Deliver(key, ctr, src, ch, p), b)
			}
			ackCtr, flags, n, seen, ackErr := ParseBindAck(b, key)
			if ackErr == nil && written(seen) {
				same("bind ack", BindAck(key, ackCtr, flags, n, seen), b)
			}
			stCtr, code, dst, at, stErr := ParseStatus(b, key)
			if stErr == nil && !at.IsZero() {
				same("status", Status(key, stCtr, code, dst, at), b)
			}
			if !ok && (err == nil || ackErr == nil || stErr == nil) {
				t.Fatal("a frame with a wrong MAC was taken")
			}
			if from, id, err := ParsePunch(b); err == nil && ok {
				same("punch", Punch(key, from, id), b)
			}
			if tag, ms, id, err := ParsePunch2(b); err == nil && ok {
				want := Punch2(key, tag, ms, id)
				same("punch2", want[:len(want)-punchPad-MACLen], b[:len(b)-punchPad-MACLen])
			}
			if id, seen, err := ParsePunchAck(b); err == nil && ok && written(seen) {
				same("punch ack", PunchAck(key, id, seen), b)
			}
		}
	})
}

// sealCall is PunchCall with a plaintext of any shape.
func sealCall(t *testing.T, callKey []byte, ms uint64, inside []byte) []byte {
	aead, err := chacha20poly1305.New(callKey)
	if err != nil {
		t.Fatal(err)
	}
	ad := binary.BigEndian.AppendUint64(start(TypePunchCall, 0), ms)
	var nonce [callNonceLen]byte
	return append(append(bytes.Clone(ad), nonce[:]...), aead.Seal(nil, nonce[:], inside, ad)...)
}

// FuzzPunchCall seals arbitrary bytes as the inside of a call, as a peer
// with the key could: the parser may not panic, and gives at most
// MaxCallAddrs addresses, those the bytes spell out and nothing after them.
func FuzzPunchCall(f *testing.F) {
	key := bytes.Repeat([]byte{7}, 32)
	f.Add(uint64(1), []byte{0, 0})
	f.Add(uint64(2), []byte{1, 1, 4, 192, 0, 2, 1, 0, 9})
	f.Add(uint64(3), []byte{1, 255, 6})
	f.Add(uint64(4), []byte{0, 1, 4, 192, 0, 2, 1, 0, 9, 0})
	f.Fuzz(func(t *testing.T, ms uint64, inside []byte) {
		ms2, flags, addrs, err := ParsePunchCall(sealCall(t, key, ms, inside), key)
		if err != nil {
			return
		}
		out := []byte{flags, byte(len(addrs))}
		mapped := false
		for _, a := range addrs {
			mapped = mapped || a.Addr().Is4In6()
			out = appendAddrPort(out, a)
		}
		if ms2 != ms || len(addrs) > MaxCallAddrs || !mapped && !bytes.Equal(out, inside) {
			t.Fatalf("a call holding %x at %d read as %d, flags %d, %v", inside, ms, ms2, flags, addrs)
		}
	})
}
