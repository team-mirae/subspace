// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import (
	"bytes"
	"testing"
)

// A MACer kept across frames builds and accepts exactly what the forms
// taking the key do, and costs fewer allocations per frame.
func TestMACerFramesMatchKeyed(t *testing.T) {
	key := bytes.Repeat([]byte{3}, 32)
	var session [SessionLen]byte
	session[0] = 9
	var dst [KeyLen]byte
	dst[1] = 7
	m := NewMACer(key)
	for i, payload := range [][]byte{{1}, bytes.Repeat([]byte{5}, 1400), {}} {
		ctr := uint64(i + 1)
		if a, b := Data(session, key, ctr, dst, 1, payload), m.Data(session, ctr, dst, 1, payload); !bytes.Equal(a, b) {
			t.Fatalf("Data %d differs", i)
		}
		f := Deliver(key, ctr, dst, 2, payload)
		c1, s1, ch1, p1, err1 := ParseDeliver(f, key)
		c2, s2, ch2, p2, err2 := m.ParseDeliver(f)
		if err1 != nil || err2 != nil || c1 != c2 || s1 != s2 || ch1 != ch2 || !bytes.Equal(p1, p2) || !bytes.Equal(p2, payload) {
			t.Fatalf("Deliver %d: %v %v", i, err1, err2)
		}
		f[len(f)-1] ^= 1
		if _, _, _, _, err := m.ParseDeliver(f); err != ErrBadMAC {
			t.Fatalf("a bad MAC gave %v", err)
		}
		other := Deliver(bytes.Repeat([]byte{4}, 32), ctr, dst, 2, payload)
		if _, _, _, _, err := m.ParseDeliver(other); err != ErrBadMAC {
			t.Fatalf("another key's frame gave %v", err)
		}
	}
	for _, f := range [][]byte{nil, Deliver(nil, 0, dst, 2, []byte{1}), Data(session, key, 1, dst, 1, []byte{1}), Magic[:]} {
		if _, _, _, _, err := m.ParseDeliver(f); err == nil {
			t.Fatalf("% x parsed", f)
		}
	}
	payload := bytes.Repeat([]byte{5}, 1400)
	keyed := testing.AllocsPerRun(200, func() { Data(session, key, 1, dst, 1, payload) })
	kept := testing.AllocsPerRun(200, func() { m.Data(session, 1, dst, 1, payload) })
	if kept > 1 || kept >= keyed {
		t.Errorf("%.0f allocations per frame with a kept MACer, %.0f without", kept, keyed)
	}
	f := Deliver(key, 1, dst, 2, payload)
	if a := testing.AllocsPerRun(200, func() { m.ParseDeliver(f) }); a > 0 {
		t.Errorf("%.0f allocations per Deliver checked", a)
	}
}

// AppendData builds what Data builds, after whatever the buffer holds
// already and into the room it has; StreamData builds what framing a Data
// frame for the stream does, and refuses what the framing can't say.
func TestAppendDataMatchesData(t *testing.T) {
	key := bytes.Repeat([]byte{3}, 32)
	session, dst := [SessionLen]byte{9}, [KeyLen]byte{0, 7}
	m := NewMACer(key)
	buf := make([]byte, 0, 2048)
	for i, payload := range [][]byte{bytes.Repeat([]byte{5}, MaxPayload), {1}, {}, bytes.Repeat([]byte{6}, 148)} {
		ctr := uint64(i + 1)
		want := Data(session, key, ctr, dst, 1, payload)
		buf = AppendData(buf[:0], m, session, ctr, dst, 1, payload)
		if !bytes.Equal(buf, want) {
			t.Fatalf("payload %d: AppendData into a used buffer differs from Data", i)
		}
		if got := AppendData([]byte("before"), m, session, ctr, dst, 1, payload); !bytes.Equal(got, append([]byte("before"), want...)) {
			t.Fatalf("payload %d: AppendData after other bytes differs from Data", i)
		}
		if f, err := ParseData(buf, true); err != nil || f.Dst != dst || !bytes.Equal(f.Payload, payload) || !CheckMAC(key, buf) {
			t.Fatalf("payload %d: the frame doesn't parse: %v", i, err)
		}
		framed, _ := AppendStream(nil, Data(session, nil, 0, dst, 1, payload))
		if got, err := StreamData(dst, 1, payload); err != nil || !bytes.Equal(got, framed) {
			t.Fatalf("payload %d: StreamData (%v) differs from AppendStream of Data", i, err)
		}
	}
	for _, n := range []int{0xffff - header - KeyLen - 1, 0xffff - header - KeyLen} {
		payload := make([]byte, n)
		framed, werr := AppendStream(nil, Data(session, nil, 0, dst, 1, payload))
		got, err := StreamData(dst, 1, payload)
		if err != werr || (err == nil && !bytes.Equal(got, framed)) {
			t.Fatalf("%d-byte payload: StreamData gives %v, AppendStream %v", n, err, werr)
		}
	}
	payload := make([]byte, 1312)
	if n := testing.AllocsPerRun(200, func() { buf = AppendData(buf[:0], m, session, 1, dst, 1, payload) }); n > 0 {
		t.Errorf("%.0f allocations per frame built into a buffer", n)
	}
}
