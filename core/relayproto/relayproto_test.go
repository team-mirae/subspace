// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"math"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestRoundTrips(t *testing.T) {
	var tx [TxIDLen]byte
	copy(tx[:], "abcdefghijkl")
	obs := netip.MustParseAddrPort("203.0.113.62:41830")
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
// Pass has all counters up to one count as accepted, and no later one.
func TestReplayPass(t *testing.T) {
	for _, last := range []uint64{0, 1, 5, 63, 64, 1000, 1024, 5000, math.MaxUint64} {
		for _, back := range []uint64{0, 1, 2, 63, 64, 700, 1022, 1023, 1024, 3000} {
			if back > last {
				continue
			}
			var w Replay
			w.Accept(last)
			w.Pass(last - back)
			for d := range uint64(1100) {
				c := last - d
				if d > last || c == 0 {
					break
				}
				if got, want := w.Accept(c), c != last && c > last-back && d < 1024; got != want {
					t.Fatalf("at %d, passed %d: %d accepted %v, want %v", last, last-back, c, got, want)
				}
			}
			if w.Last() != last {
				t.Fatalf("the highest counter went from %d to %d", last, w.Last())
			}
		}
	}
	var w Replay
	w.Accept(100)
	w.Pass(200)
	if w.Accept(200) || w.Accept(150) || !w.Accept(201) {
		t.Fatal("passing a counter ahead of the window")
	}
}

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

// The stream framing can't describe a frame of more than 65535 bytes, or
// an empty one: both are errors, never a wrong length on the wire (finding
// #84).
func TestAppendStreamLength(t *testing.T) {
	if b, err := AppendStream([]byte{9}, []byte("ab")); err != nil || !bytes.Equal(b, []byte{9, 0, 2, 'a', 'b'}) {
		t.Fatalf("framing: %v %v", b, err)
	}
	if b, err := AppendStream(nil, make([]byte, 0xffff)); err != nil || len(b) != 2+0xffff || b[0] != 0xff || b[1] != 0xff {
		t.Fatalf("largest frame: %d bytes, %v", len(b), err)
	}
	for _, n := range []int{0, 0x10000, 0x10005, 200_000} {
		if b, err := AppendStream([]byte{9}, make([]byte, n)); err != ErrTooLong || len(b) != 1 {
			t.Fatalf("%d-byte frame: %d bytes out, %v", n, len(b), err)
		}
	}
}

// A MACer gives the MACs MAC does, frame after frame, and AppendDeliver the
// frame Deliver does.
func TestMACer(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	m := NewMACer(key)
	var src [KeyLen]byte
	src[3] = 9
	buf := make([]byte, 0, 2048)
	for i, n := range []int{0, 1, 31, 55, 56, 64, 119, 120, 1312, MaxPayload} {
		payload := bytes.Repeat([]byte{byte(n)}, n)
		want := Deliver(key, uint64(i+1), src, ChannelWG, payload)
		got := AppendDeliver(buf[:0], m, uint64(i+1), src, ChannelWG, payload)
		if !bytes.Equal(got, want) || len(got) != DeliverLen(n, true) {
			t.Fatalf("%d-byte payload: frames differ (%d and %d bytes, DeliverLen %d)", n, len(got), len(want), DeliverLen(n, true))
		}
		if !m.Check(want) || !CheckMAC(key, got) {
			t.Fatalf("%d-byte payload: MAC not accepted", n)
		}
		if !bytes.Equal(m.Seal(bytes.Clone(want[:len(want)-MACLen])), want) {
			t.Fatalf("%d-byte payload: Seal differs", n)
		}
		want[len(want)-1] ^= 1
		if m.Check(want) {
			t.Fatal("tampered MAC accepted")
		}
		// After a prefix, the MAC still covers the frame only.
		pre := AppendDeliver([]byte("xy"), m, uint64(i+1), src, ChannelWG, payload)
		if !bytes.Equal(pre[2:], got) {
			t.Fatal("frame after a prefix differs")
		}
		st := AppendDeliver(nil, nil, 0, src, ChannelPQ, payload)
		if !bytes.Equal(st, Deliver(nil, 0, src, ChannelPQ, payload)) || len(st) != DeliverLen(n, false) {
			t.Fatal("stream frame differs")
		}
	}
	if m.Check(Magic[:]) || NewMACer([]byte("another key......................")).Check(Deliver(key, 1, src, ChannelWG, nil)) {
		t.Fatal("short frame or wrong key accepted")
	}
}

func TestBindCheck(t *testing.T) {
	var s [SessionLen]byte
	copy(s[:], "session-id-12345")
	key := []byte("0123456789abcdef0123456789abcdef")
	nonce := [NonceLen]byte{1, 2, 3, 4, 5, 6, 7, 8}
	b := BindCheck(s, key, 7, nonce)
	if got, ctr, ok := SessionOf(b); !ok || got != s || ctr != 7 || !CheckMAC(key, b) {
		t.Fatal("bind check session/mac")
	}
	if got, err := ParseBindCheck(b); err != nil || got != nonce {
		t.Fatal("bind check nonce", got, err)
	}
	if _, err := ParseBindCheck(b[:len(b)-1]); err == nil {
		t.Fatal("short bind check accepted")
	}
	if _, err := ParseBindCheck(Bind(s, key, 1)); err == nil {
		t.Fatal("a Bind parsed as a BindCheck")
	}
	// The nonce is under the MAC.
	b[header+SessionLen+CounterLen] ^= 1
	if CheckMAC(key, b) {
		t.Fatal("changed nonce passed the MAC")
	}
	for _, o := range []netip.AddrPort{netip.MustParseAddrPort("203.0.113.62:41830"), netip.MustParseAddrPort("[2001:db8::1]:9")} {
		ack := BindAck(key, 3, BindConfirmed, nonce, o)
		ctr, flags, n, obs, err := ParseBindAck(ack, key)
		if err != nil || ctr != 3 || flags != BindConfirmed || n != nonce || obs != o {
			t.Fatal("bind ack", ctr, flags, n, obs, err)
		}
		// Never more towards an unconfirmed address than came from it.
		if len(ack) > len(BindCheck(s, key, 1, nonce)) {
			t.Fatalf("%d-byte BindAck for a %d-byte BindCheck", len(ack), len(BindCheck(s, key, 1, nonce)))
		}
		if _, _, _, _, err := ParseBindAck(ack, []byte("another key......................")); err != ErrBadMAC {
			t.Fatal("bind ack with another key accepted", err)
		}
		if _, _, _, _, err := ParseBindAck(ack, nil); err == nil {
			t.Fatal("bind ack accepted without a key")
		}
		ack[header+CounterLen+1+NonceLen+2] ^= 1 // the observed address
		if _, _, _, _, err := ParseBindAck(ack, key); err != ErrBadMAC {
			t.Fatal("changed address accepted", err)
		}
	}
	if _, f, _, _, _ := ParseBindAck(BindAck(key, 1, 0, nonce, netip.MustParseAddrPort("192.0.2.1:1")), key); f != 0 {
		t.Fatal("flags", f)
	}
}

// Punch2 names a tag only the two peers can compute, different in each
// direction and each epoch, and no key (finding #58).
func TestPunch2(t *testing.T) {
	aPriv, aPub := x25519(t)
	bPriv, bPub := x25519(t)
	_, cPub := x25519(t)
	k, _ := PunchKey(aPriv, aPub, bPub)
	kb, _ := PunchKey(bPriv, bPub, aPub)
	kc, _ := PunchKey(aPriv, aPub, cPub)
	at := time.Date(2026, 11, 26, 10, 30, 0, 0, time.UTC)
	e := PunchEpochOf(at)
	if PunchEpochOf(at.Add(29*time.Minute)) != e || PunchEpochOf(at.Add(30*time.Minute)) != e+1 || PunchEpochOf(at.Add(-31*time.Minute)) != e-1 {
		t.Fatal("epochs")
	}
	tag := PunchTag(k, e, aPub)
	if tag != PunchTag(kb, e, aPub) {
		t.Fatal("the peer computes another tag")
	}
	for name, other := range map[string][PunchTagLen]byte{
		"other direction": PunchTag(k, e, bPub),
		"next epoch":      PunchTag(k, e+1, aPub),
		"another pair":    PunchTag(kc, e, aPub),
	} {
		if other == tag {
			t.Fatalf("%s: same tag", name)
		}
	}
	var tx [TxIDLen]byte
	copy(tx[:], "abcdefghijkl")
	ms := uint64(at.UnixMilli())
	p := Punch2(k, tag, ms, tx)
	gt, gms, gtx, err := ParsePunch2(p)
	if err != nil || gt != tag || gms != ms || gtx != tx || !CheckMAC(kb, p) {
		t.Fatal("punch2", err)
	}
	if bytes.Contains(p, aPub[:]) || bytes.Contains(p, bPub[:]) {
		t.Fatal("probe carries a key")
	}
	// The time is under the MAC.
	p[header+PunchTagLen+7] ^= 1
	if CheckMAC(k, p) {
		t.Fatal("changed time passed the MAC")
	}
	if _, _, _, err := ParsePunch2(Punch(k, aPub, tx)); err == nil {
		t.Fatal("a Punch parsed as a Punch2")
	}
	if _, _, err := ParsePunch(Punch2(k, tag, ms, tx)); err == nil {
		t.Fatal("a Punch2 parsed as a Punch")
	}
	for _, o := range []netip.AddrPort{netip.MustParseAddrPort("203.0.113.62:41830"), netip.MustParseAddrPort("[2001:db8::1]:9")} {
		if ack := PunchAck(k, tx, o); len(ack) > len(Punch2(k, tag, ms, tx)) {
			t.Fatalf("%d-byte ack for a %d-byte probe", len(ack), len(Punch2(k, tag, ms, tx)))
		}
	}
}

// A punch call opens only under the key of its direction, carries what it
// was made with, and nothing about it can be changed on the way.
func TestPunchCall(t *testing.T) {
	pair := bytes.Repeat([]byte{7}, 32)
	var a, b [KeyLen]byte
	a[0], b[0] = 1, 2
	ka, kb := PunchCallKey(pair, a), PunchCallKey(pair, b)
	if bytes.Equal(ka, kb) || len(ka) != 32 {
		t.Fatal("the two directions of a pair share a call key")
	}
	addrs := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41820"), netip.MustParseAddrPort("[2001:db8::1]:41820"),
		netip.AddrPortFrom(netip.MustParseAddr("::ffff:198.51.100.7"), 9)}
	want := []netip.AddrPort{addrs[0], addrs[1], netip.MustParseAddrPort("198.51.100.7:9")}
	f, err := PunchCall(ka, 1234567, CallAnswer, addrs)
	if err != nil {
		t.Fatal(err)
	}
	if !IsFrame(f) || Type(f) != TypePunchCall {
		t.Fatal("not a PunchCall frame")
	}
	if ms, err := PunchCallTime(f); err != nil || ms != 1234567 {
		t.Fatalf("time %d, %v", ms, err)
	}
	ms, flags, got, err := ParsePunchCall(f, ka)
	if err != nil || ms != 1234567 || flags != CallAnswer || !slices.Equal(got, want) {
		t.Fatalf("parsed %d %d %v, %v", ms, flags, got, err)
	}
	// The addresses are not readable on the way.
	if bytes.Contains(f, []byte{192, 0, 2, 1}) {
		t.Fatal("an address is in the clear")
	}
	if _, _, _, err := ParsePunchCall(f, kb); err == nil {
		t.Fatal("opened under the other direction's key")
	}
	for i := range f {
		g := bytes.Clone(f)
		g[i] ^= 1
		if _, _, _, err := ParsePunchCall(g, ka); err == nil {
			t.Fatalf("opened with byte %d changed", i)
		}
	}
	for n := range len(f) {
		if _, _, _, err := ParsePunchCall(f[:n], ka); err == nil {
			t.Fatalf("opened cut to %d bytes", n)
		}
	}
	// Two calls with the same contents differ (the nonce), and none carries
	// more than MaxCallAddrs.
	g, _ := PunchCall(ka, 1234567, CallAnswer, addrs)
	if bytes.Equal(f, g) {
		t.Fatal("two calls are the same bytes")
	}
	if _, err := PunchCall(ka, 1, 0, make([]netip.AddrPort, MaxCallAddrs+1)); err == nil {
		t.Fatal("a call with too many addresses was made")
	}
	if _, err := PunchCall(ka, 1, 0, []netip.AddrPort{{}}); err == nil {
		t.Fatal("a call with an invalid address was made")
	}
	if f, err := PunchCall(ka, 1, 0, nil); err != nil {
		t.Fatal(err)
	} else if _, _, got, err := ParsePunchCall(f, ka); err != nil || len(got) != 0 {
		t.Fatalf("an empty call: %v, %v", got, err)
	}
	// It fits a relay's Data frame on either transport.
	full, _ := PunchCall(ka, 1, 0, slices.Repeat([]netip.AddrPort{addrs[1]}, MaxCallAddrs))
	if len(full) > 256 {
		t.Fatalf("a full call is %d bytes", len(full))
	}
	// A relay takes it on the WireGuard channel like any payload.
	d, err := ParseData(Data([SessionLen]byte{1}, pair, 1, b, ChannelWG, full), true)
	if err != nil || !bytes.Equal(d.Payload, full) {
		t.Fatalf("as a Data payload: %v", err)
	}
}

// Every authenticated frame opens as its receiver opens it, and as nothing
// else: not with any bit changed, cut or longer, not under another key or
// none, and not as a frame of another type or direction under the same key
// (a session has one key for both ways, a pair one for both ends' probes).
func TestFramesAuthenticated(t *testing.T) {
	key, other := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)
	session, node := [SessionLen]byte{1, 2, 3}, [KeyLen]byte{4, 5, 6}
	nonce, tx := [NonceLen]byte{9, 9}, [TxIDLen]byte{10, 11}
	v4, v6 := netip.MustParseAddrPort("192.0.2.1:41820"), netip.MustParseAddrPort("[2001:db8::1]:41820")
	at := time.Unix(1_800_000_000, 0)

	up := func(typ byte) func(b, key []byte) bool {
		return func(b, key []byte) bool {
			_, _, ok := SessionOf(b)
			checked := ok && CheckMAC(key, b)
			if len(key) > 0 && ok && checked != NewMACer(key).Check(b) {
				t.Fatalf("CheckMAC and MACer disagree on % x", b)
			}
			return checked && Type(b) == typ
		}
	}
	openers := map[string]func(b, key []byte) bool{
		"Bind":      up(TypeBind),
		"Keepalive": up(TypeKeepalive),
		"BindCheck": func(b, key []byte) bool {
			_, err := ParseBindCheck(b)
			return err == nil && up(TypeBindCheck)(b, key)
		},
		"Data": func(b, key []byte) bool {
			_, err := ParseData(b, true)
			return err == nil && up(TypeData)(b, key)
		},
		"BindAck": func(b, key []byte) bool {
			_, _, _, _, err := ParseBindAck(b, key)
			return err == nil
		},
		"Deliver": func(b, key []byte) bool {
			_, _, _, _, err := ParseDeliver(b, key)
			_, _, _, _, merr := NewMACer(key).ParseDeliver(b)
			if (err == nil) != (merr == nil) {
				t.Fatalf("ParseDeliver and MACer disagree on % x: %v, %v", b, err, merr)
			}
			return err == nil
		},
		"Status": func(b, key []byte) bool {
			_, _, _, _, err := ParseStatus(b, key)
			return err == nil
		},
		"Punch": func(b, key []byte) bool {
			_, _, err := ParsePunch(b)
			return err == nil && CheckMAC(key, b)
		},
		"Punch2": func(b, key []byte) bool {
			_, _, _, err := ParsePunch2(b)
			return err == nil && CheckMAC(key, b)
		},
		"PunchAck": func(b, key []byte) bool {
			_, _, err := ParsePunchAck(b)
			return err == nil && CheckMAC(key, b)
		},
	}
	for _, f := range []struct {
		opener string
		frame  []byte
	}{
		{"Bind", Bind(session, key, 1)},
		{"Keepalive", Keepalive(session, key, 1)},
		{"BindCheck", BindCheck(session, key, 1, nonce)},
		{"Data", Data(session, key, 1, node, ChannelWG, []byte("payload"))},
		{"Data", Data(session, key, 1, node, ChannelPQ, nil)},
		{"BindAck", BindAck(key, 1, BindConfirmed, nonce, v4)},
		{"BindAck", BindAck(key, 1, 0, nonce, v6)},
		{"Deliver", Deliver(key, 1, node, ChannelWG, []byte("payload"))},
		{"Deliver", Deliver(key, 1, node, ChannelPQ, nil)},
		{"Status", Status(key, 1, StatusLimitReached, node, at)},
		{"Punch", Punch(key, node, tx)},
		{"Punch2", Punch2(key, PunchTag(key, 1, node), uint64(at.UnixMilli()), tx)},
		{"PunchAck", PunchAck(key, tx, v4)},
		{"PunchAck", PunchAck(key, tx, v6)},
	} {
		for name, open := range openers {
			if got := open(f.frame, key); got != (name == f.opener) {
				t.Errorf("a %s frame opened as %s: %v", f.opener, name, got)
			}
			// A receiver has no other check than its own opener's, so none
			// may take a changed frame, whatever it became.
			for bit := range 8 * len(f.frame) {
				g := bytes.Clone(f.frame)
				g[bit/8] ^= 1 << (bit % 8)
				if open(g, key) {
					t.Errorf("a %s frame with bit %d changed opened as %s", f.opener, bit, name)
				}
			}
			for n := range len(f.frame) {
				if open(f.frame[:n:n], key) {
					t.Errorf("a %s frame cut to %d bytes opened as %s", f.opener, n, name)
				}
			}
			for _, tail := range [][]byte{{0}, {0, 0, 0, 0}, make([]byte, MACLen), f.frame} {
				if open(append(bytes.Clone(f.frame), tail...), key) {
					t.Errorf("a %s frame with %d more bytes opened as %s", f.opener, len(tail), name)
				}
			}
			if open(f.frame, other) {
				t.Errorf("a %s frame opened as %s under another key", f.opener, name)
			}
		}
		if CheckMAC(nil, f.frame) || CheckMAC([]byte{}, f.frame) {
			t.Errorf("a %s frame passed without a key", f.opener)
		}
	}
	// A frame MAC'd with the empty key passes nowhere either.
	if f := Bind(session, nil, 1); CheckMAC(nil, f) {
		t.Error("a frame made and checked without a key passed")
	}
}
