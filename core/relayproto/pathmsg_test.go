// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import (
	"bytes"
	"testing"
)

func TestPathMsg(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	a, b := [KeyLen]byte{1}, [KeyLen]byte{2}
	tag := [PunchTagLen]byte{3}
	m := PathMsg{Kind: PathReport, Code: 1, Down: true, Millis: 3000, ID: 1 << 63, Packets: 2, Seq: 3, Token: 4, Micros: 5}
	f, err := SealPathMsg(PathKey(key, a), tag, 99, m)
	if err != nil || Type(f) != TypePathMsg {
		t.Fatal(err)
	}
	if got, ms, err := PathMsgFrom(f); got != tag || ms != 99 || err != nil {
		t.Fatalf("from %v at %d: %v", got, ms, err)
	}
	if got, err := OpenPathMsg(f, PathKey(key, a)); got != m || err != nil {
		t.Fatalf("%+v, %v", got, err)
	}
	// Turned round, it isn't the other node's.
	if _, err := OpenPathMsg(f, PathKey(key, b)); err == nil {
		t.Error("opened as the other node's")
	}
	for i := range f {
		c := bytes.Clone(f)
		c[i] ^= 1
		if _, err := OpenPathMsg(c, PathKey(key, a)); err == nil {
			t.Fatalf("opened with byte %d changed", i)
		}
	}
	for _, n := range []int{0, header, len(f) - 1} {
		if _, err := OpenPathMsg(f[:n], PathKey(key, a)); err == nil {
			t.Errorf("opened %d bytes of it", n)
		}
	}
}

func TestPathData(t *testing.T) {
	key := PathKey(bytes.Repeat([]byte{7}, 32), [KeyLen]byte{1})
	d, err := NewPathData(PathTestKey(key, 5, 1), 5)
	if err != nil {
		t.Fatal(err)
	}
	f := d.Seal(nil, 42, 77)
	if len(f) != PathDataLen {
		t.Fatalf("%d bytes, want %d", len(f), PathDataLen)
	}
	if id, err := PathDataTest(f); id != 5 || err != nil {
		t.Fatal(id, err)
	}
	if seq, token, err := d.Open(f); seq != 42 || token != 77 || err != nil {
		t.Fatal(seq, token, err)
	}
	for _, k := range [][]byte{PathTestKey(key, 6, 1), PathTestKey(key, 5, 2)} {
		other, _ := NewPathData(k, 5)
		if _, _, err := other.Open(f); err == nil {
			t.Error("opened with another test's key")
		}
	}
	for _, i := range []int{4, 12, 19, 20, len(f) - 1} {
		c := bytes.Clone(f)
		c[i] ^= 1
		if _, _, err := d.Open(c); err == nil {
			t.Errorf("opened with byte %d changed", i)
		}
	}
}

func FuzzPathMsg(f *testing.F) {
	key := PathKey(bytes.Repeat([]byte{7}, 32), [KeyLen]byte{1})
	s, _ := SealPathMsg(key, [PunchTagLen]byte{3}, 99, PathMsg{Kind: PathPing, ID: 1})
	f.Add(s)
	d, _ := NewPathData(PathTestKey(key, 5, 1), 5)
	f.Add(d.Seal(nil, 1, 2))
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, err := OpenPathMsg(b, key); err == nil && len(b) != pathMsgLen {
			t.Fatal("a frame of another length opened")
		}
		if _, _, err := d.Open(b); err == nil && len(b) != PathDataLen {
			t.Fatal("data of another length opened")
		}
	})
}
