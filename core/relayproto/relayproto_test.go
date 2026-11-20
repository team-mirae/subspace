// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestRoundTrips(t *testing.T) {
	var tx [TxIDLen]byte
	copy(tx[:], "abcdefghijkl")
	obs := netip.MustParseAddrPort("121.157.62.64:41830")
	if got, err := ParseEcho(Echo(tx)); err != nil || got != tx {
		t.Fatal("echo")
	}
	if g, o, err := ParseEchoReply(EchoReply(tx, obs)); err != nil || g != tx || o != obs {
		t.Fatal("echo reply", o, err)
	}
	o6 := netip.MustParseAddrPort("[2001:db8::1]:9")
	if _, o, _ := ParseEchoReply(EchoReply(tx, o6)); o != o6 {
		t.Fatal("echo reply v6", o)
	}

	var s [SessionLen]byte
	copy(s[:], "session-id-12345")
	key := []byte("0123456789abcdef0123456789abcdef")
	var dst [KeyLen]byte
	dst[0] = 7
	payload := []byte{4, 0, 0, 0, 1, 2, 3}
	udp := Data(s, key, dst, ChannelWG, payload)
	if got, ok := SessionOf(udp); !ok || got != s || !CheckMAC(key, udp) {
		t.Fatal("udp data session/mac")
	}
	f, err := ParseData(udp, true)
	if err != nil || f.Dst != dst || f.Channel != ChannelWG || !bytes.Equal(f.Payload, payload) {
		t.Fatal("udp data", f, err)
	}
	udp[len(udp)-MACLen-1] ^= 1
	if CheckMAC(key, udp) {
		t.Fatal("tampered frame passed the MAC")
	}
	if CheckMAC([]byte("another key......................"), Data(s, key, dst, ChannelWG, payload)) {
		t.Fatal("wrong key passed the MAC")
	}
	stream := Data(s, nil, dst, ChannelPQ, payload)
	if f, err := ParseData(stream, false); err != nil || f.Channel != ChannelPQ || !bytes.Equal(f.Payload, payload) {
		t.Fatal("stream data", err)
	}
	if !CheckMAC(key, Bind(s, key)) || !CheckMAC(key, Keepalive(s, key)) {
		t.Fatal("bind/keepalive mac")
	}

	src, ch, p, err := ParseDeliver(Deliver(dst, ChannelWG, payload))
	if err != nil || src != dst || ch != ChannelWG || !bytes.Equal(p, payload) {
		t.Fatal("deliver")
	}
	at := time.Date(2026, 11, 21, 15, 0, 0, 0, time.UTC)
	if c, d, r, err := ParseStatus(Status(StatusLimitReached, dst, at)); err != nil || c != StatusLimitReached || d != dst || !r.Equal(at) {
		t.Fatal("status")
	}
	if _, _, r, _ := ParseStatus(Status(StatusDenied, dst, time.Time{})); !r.IsZero() {
		t.Fatal("status without resume time")
	}
	if fr, tid, _, err := ParsePunch(Punch(dst, tx)); err != nil || fr != dst || tid != tx {
		t.Fatal("punch")
	}
	if _, _, o, err := ParsePunch(PunchAck(dst, tx, obs)); err != nil || o != obs {
		t.Fatal("punch ack")
	}
}

func TestDistinctFromOtherProtocols(t *testing.T) {
	for _, b := range [][]byte{
		{1, 0, 0, 0, 9, 9, 9, 9},  // WireGuard initiation
		{4, 0, 0, 0, 9, 9, 9, 9},  // WireGuard data
		{'S', 'Q', 1, 0, 0, 0, 0}, // PQ exchange fragment
		{'S', 'R'},                // too short
	} {
		if IsFrame(b) {
			t.Errorf("%v taken for a relay frame", b)
		}
	}
}

func TestMalformedRejected(t *testing.T) {
	var dst [KeyLen]byte
	var s [SessionLen]byte
	bad := append(Data(s, nil, dst, 9, []byte{1}), 0) // unknown channel
	if _, err := ParseData(bad, false); err == nil {
		t.Error("unknown channel accepted")
	}
	if _, err := ParseData(Data(s, nil, dst, ChannelWG, make([]byte, MaxPayload+1)), false); err == nil {
		t.Error("oversized payload accepted")
	}
	for _, b := range [][]byte{Magic[:], append(Magic[:], TypeDeliver), append(Magic[:], TypeStatus, 1)} {
		if _, _, _, err := ParseDeliver(b); err == nil {
			t.Errorf("short deliver %v accepted", b)
		}
	}
}
