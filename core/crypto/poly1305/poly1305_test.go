// SPDX-License-Identifier: BSD-2-Clause

package poly1305

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type rfcVector struct {
	ID  int    `json:"id"`
	OTK string `json:"otk"`
	R   string `json:"r"`
	S   string `json:"s"`
	Msg string `json:"msg"`
	Tag string `json:"tag"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 8439 Appendix A.3, including the reduction edge cases #5–#11.
func TestRFC8439(t *testing.T) {
	b, err := os.ReadFile("../testdata/rfc8439.json")
	if err != nil {
		t.Fatal(err)
	}
	var all map[string][]rfcVector
	if err := json.Unmarshal(b, &all); err != nil {
		t.Fatal(err)
	}
	vs := all["A.3"]
	if len(vs) != 11 {
		t.Fatalf("expected 11 vectors, got %d", len(vs))
	}
	for _, v := range vs {
		var key [KeySize]byte
		if v.OTK != "" {
			copy(key[:], unhex(t, v.OTK))
		} else {
			copy(key[:16], unhex(t, v.R))
			copy(key[16:], unhex(t, v.S))
		}
		msg, want := unhex(t, v.Msg), unhex(t, v.Tag)
		for _, chunk := range []int{len(msg) + 1, 1, 3, 15, 16, 17} {
			m := New(&key)
			for i := 0; i < len(msg); i += chunk {
				m.Write(msg[i:min(i+chunk, len(msg))])
			}
			var tag [TagSize]byte
			m.Sum(&tag)
			if !bytes.Equal(tag[:], want) {
				t.Errorf("A.3 #%d chunk %d: got %x want %x", v.ID, chunk, tag, want)
			}
		}
		var tag [TagSize]byte
		copy(tag[:], want)
		if !Verify(&tag, msg, &key) {
			t.Errorf("A.3 #%d: Verify rejected a valid tag", v.ID)
		}
		tag[0] ^= 1
		if Verify(&tag, msg, &key) {
			t.Errorf("A.3 #%d: Verify accepted a bad tag", v.ID)
		}
	}
}
