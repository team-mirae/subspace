// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import (
	"bytes"
	"testing"
)

func TestPack(t *testing.T) {
	msgs := [][]byte{bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 1312), bytes.Repeat([]byte{6}, 100)}
	b := Pack(nil)
	for _, m := range msgs {
		if !PackFits(len(b), len(m)) {
			t.Fatal("doesn't fit")
		}
		b = AppendPacked(b, m)
	}
	var got [][]byte
	each := func(m []byte) { got = append(got, bytes.Clone(m)) }
	if err := Unpack(b, each); err != nil || len(got) != len(msgs) {
		t.Fatalf("%d messages, %v", len(got), err)
	}
	for i := range msgs {
		if !bytes.Equal(got[i], msgs[i]) {
			t.Errorf("message %d is another", i)
		}
	}
	// One that is cut short has none, wherever it is cut but between two.
	got = nil
	for n := range b {
		if n == 4 || n == 4+34 || n == 4+34+1314 {
			continue
		}
		if Unpack(b[:n], each) == nil {
			t.Errorf("cut to %d", n)
		}
	}
	short := AppendPacked(Pack(nil), make([]byte, 31))
	many := Pack(nil)
	for range PackMost + 1 {
		many = AppendPacked(many, msgs[0])
	}
	long := AppendPacked(Pack(nil), make([]byte, PackLen))
	for name, b := range map[string][]byte{"a short message": short, "too many": many, "too long": long} {
		if Unpack(b, each) == nil {
			t.Error(name)
		}
	}
	if len(got) != 0 {
		t.Errorf("%d messages of packs that are none", len(got))
	}
	if PackFits(0, 31) || PackFits(PackLen-33, 32) || !PackFits(PackLen-34, 32) {
		t.Error("PackFits")
	}
	if a := PackAsk(make([]byte, pathMsgLen)); len(a) != PackLen || Unpack(a, func([]byte) {}) != nil {
		t.Errorf("an ask of %d bytes", len(a))
	}
}

func FuzzUnpack(f *testing.F) {
	f.Add(AppendPacked(Pack(nil), make([]byte, 40)))
	f.Add(PackAsk(make([]byte, pathMsgLen)))
	f.Fuzz(func(t *testing.T, b []byte) {
		n := 0
		if err := Unpack(b, func(m []byte) {
			if n++; len(m) < 32 {
				t.Fatal("a short one")
			}
		}); err != nil && n > 0 || n > PackMost {
			t.Fatalf("%d messages, %v", n, err)
		}
	})
}
