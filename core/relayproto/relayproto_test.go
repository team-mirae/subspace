// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"math"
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
	udp := Data(s, key, 7, dst, ChannelWG, payload)
	if got, ctr, ok := SessionOf(udp); !ok || got != s || ctr != 7 || !CheckMAC(key, udp) {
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
	if CheckMAC([]byte("another key......................"), Data(s, key, 1, dst, ChannelWG, payload)) {
		t.Fatal("wrong key passed the MAC")
	}
	stream := Data(s, nil, 0, dst, ChannelPQ, payload)
	if f, err := ParseData(stream, false); err != nil || f.Channel != ChannelPQ || !bytes.Equal(f.Payload, payload) {
		t.Fatal("stream data", err)
	}
	if !CheckMAC(key, Bind(s, key, 1)) || !CheckMAC(key, Keepalive(s, key, 2)) {
		t.Fatal("bind/keepalive mac")
	}
	if _, ctr, _ := SessionOf(Keepalive(s, key, 1<<40)); ctr != 1<<40 {
		t.Fatal("keepalive counter", ctr)
	}
	// The counter is under the MAC.
	b := Bind(s, key, 5)
	b[header+SessionLen+CounterLen-1] = 6
	if CheckMAC(key, b) {
		t.Fatal("changed counter passed the MAC")
	}
	if len(EchoReply(tx, o6)) > len(Echo(tx)) {
		t.Fatal("echo reply larger than the request")
	}

	for _, k := range [][]byte{nil, key} {
		ctr, src, ch, p, err := ParseDeliver(Deliver(k, 9, dst, ChannelWG, payload), k)
		if err != nil || src != dst || ch != ChannelWG || !bytes.Equal(p, payload) || (k != nil && ctr != 9) {
			t.Fatal("deliver", k != nil, err)
		}
	}
	at := time.Date(2026, 11, 21, 15, 0, 0, 0, time.UTC)
	for _, k := range [][]byte{nil, key} {
		ctr, c, d, r, err := ParseStatus(Status(k, 3, StatusLimitReached, dst, at), k)
		if err != nil || c != StatusLimitReached || d != dst || !r.Equal(at) || (k != nil && ctr != 3) {
			t.Fatal("status", k != nil, err)
		}
	}
	if _, _, _, r, _ := ParseStatus(Status(nil, 0, StatusDenied, dst, time.Time{}), nil); !r.IsZero() {
		t.Fatal("status without resume time")
	}
	// Relay → node frames over UDP: a spoof (no MAC, wrong key, tampered)
	// is rejected.
	other := []byte("another key......................")
	if _, _, _, _, err := ParseDeliver(Deliver(nil, 0, dst, ChannelWG, payload), key); err == nil {
		t.Fatal("unauthenticated deliver accepted over UDP")
	}
	if _, _, _, _, err := ParseDeliver(Deliver(other, 1, dst, ChannelWG, payload), key); err != ErrBadMAC {
		t.Fatal("deliver with another key accepted", err)
	}
	st := Status(key, 1, StatusLimitReached, dst, at)
	st[len(st)-MACLen-1] ^= 0x80 // push resume_at out
	if _, _, _, _, err := ParseStatus(st, key); err != ErrBadMAC {
		t.Fatal("tampered status accepted", err)
	}
	if _, _, _, _, err := ParseStatus(Status(nil, 0, StatusLimitReached, dst, at), key); err == nil {
		t.Fatal("unauthenticated status accepted over UDP")
	}
	if fr, tid, err := ParsePunch(Punch(key, dst, tx)); err != nil || fr != dst || tid != tx || !CheckMAC(key, Punch(key, dst, tx)) {
		t.Fatal("punch")
	}
	for _, o := range []netip.AddrPort{obs, o6} {
		ack := PunchAck(key, tx, o)
		if tid, got, err := ParsePunchAck(ack); err != nil || got != o || tid != tx || !CheckMAC(key, ack) {
			t.Fatal("punch ack", err)
		}
		if len(ack) > len(Punch(key, dst, tx)) {
			t.Fatal("punch ack larger than the probe")
		}
		if bytes.Contains(ack, dst[:]) {
			t.Fatal("punch ack carries a key")
		}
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
	bad := append(Data(s, nil, 0, dst, 9, []byte{1}), 0) // unknown channel
	if _, err := ParseData(bad, false); err == nil {
		t.Error("unknown channel accepted")
	}
	if _, err := ParseData(Data(s, nil, 0, dst, ChannelWG, make([]byte, MaxPayload+1)), false); err == nil {
		t.Error("oversized payload accepted")
	}
	for _, b := range [][]byte{Magic[:], append(Magic[:], TypeDeliver), append(Magic[:], TypeStatus, 1)} {
		if _, _, _, _, err := ParseDeliver(b, nil); err == nil {
			t.Errorf("short deliver %v accepted", b)
		}
	}
}

func TestReplay(t *testing.T) {
	var w Replay
	if w.Accept(0) {
		t.Fatal("counter 0 accepted")
	}
	for _, c := range []uint64{1, 2, 5, 3} {
		if !w.Accept(c) {
			t.Fatalf("fresh counter %d rejected", c)
		}
	}
	for _, c := range []uint64{1, 2, 3, 5} {
		if w.Accept(c) {
			t.Fatalf("replayed counter %d accepted", c)
		}
	}
	if !w.Accept(4) {
		t.Fatal("reordered counter 4 rejected")
	}
	// Far ahead: everything at least replayBits behind is too old.
	if !w.Accept(10_000) || w.Accept(10_000) {
		t.Fatal("jump")
	}
	if w.Accept(10_000 - replayBits) {
		t.Fatal("counter outside the window accepted")
	}
	if !w.Accept(10_000-replayBits+1) || w.Accept(10_000-replayBits+1) {
		t.Fatal("oldest counter inside the window")
	}
	// Bits reused after the window slides are cleared.
	for c := uint64(10_001); c < 10_000+3*replayBits; c++ {
		if !w.Accept(c) {
			t.Fatalf("sequential counter %d rejected", c)
		}
	}
	if w.Last() != 10_000+3*replayBits-1 {
		t.Fatal("last", w.Last())
	}
}

func x25519(t *testing.T) (priv, pub [KeyLen]byte) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	copy(priv[:], k.Bytes())
	copy(pub[:], k.PublicKey().Bytes())
	return priv, pub
}

// Both peers derive the same punch key; a third party can't.
func TestPunchKey(t *testing.T) {
	aPriv, aPub := x25519(t)
	bPriv, bPub := x25519(t)
	_, cPub := x25519(t)
	ka, err1 := PunchKey(aPriv, aPub, bPub)
	kb, err2 := PunchKey(bPriv, bPub, aPub)
	kc, err3 := PunchKey(aPriv, aPub, cPub)
	if err1 != nil || err2 != nil || err3 != nil || !bytes.Equal(ka, kb) || len(ka) != 32 || bytes.Equal(ka, kc) {
		t.Fatalf("punch keys: %v %v %v", err1, err2, err3)
	}
	var tx [TxIDLen]byte
	if CheckMAC(kc, Punch(ka, aPub, tx)) {
		t.Fatal("punch for another pair accepted")
	}
	if _, err := PunchKey(aPriv, aPub, [KeyLen]byte{}); err == nil {
		t.Fatal("low-order peer key accepted")
	}
}

// The last counter must not hang the window (the loop that clears skipped
// bits used to run "while i <= ctr", which 2^64-1 never ends).
func TestReplayLastCounter(t *testing.T) {
	var w Replay
	if !w.Accept(math.MaxUint64 - 5) {
		t.Fatal("jump refused")
	}
	if !w.Accept(math.MaxUint64-3) || !w.Accept(math.MaxUint64) {
		t.Fatal("counters near the end refused")
	}
	if w.Accept(math.MaxUint64) || w.Accept(math.MaxUint64-3) || w.Accept(math.MaxUint64-5) {
		t.Fatal("replay accepted")
	}
	for _, c := range []uint64{math.MaxUint64 - 4, math.MaxUint64 - 2, math.MaxUint64 - 1} {
		if !w.Accept(c) {
			t.Fatalf("skipped counter %d refused", c)
		}
	}
	if w.Last() != math.MaxUint64 {
		t.Fatal(w.Last())
	}
}
