// SPDX-License-Identifier: BSD-2-Clause

package dns

import (
	"net/netip"
	"slices"
	"testing"
)

// FuzzParse feeds arbitrary bytes to what reads queries and answers from
// the network. None may panic. A query that is taken gets a reply that is
// the answer to that query and holds the addresses put in, no others.
func FuzzParse(f *testing.F) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	for _, typ := range []uint16{TypeA, TypeAAAA} {
		q := BuildQuery(7, "a.example.com", typ)
		f.Add(q)
		p, err := ParseQuery(q)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(p.Reply(0, 60, []netip.Addr{v4, v6}))
	}
	f.Add(BuildQuery(8, "\x8f\x8f\xe2\x84\xaa.example.com", TypeA))
	f.Add([]byte{1, 'a', 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, TypeA, 0, ClassIN})
	f.Fuzz(func(t *testing.T, in []byte) {
		ParseAnswers(in)
		AnswersQuery(in, in)
		if names, err := Names(in); err == nil {
			// EachName stops when told to, at the same names.
			var got []string
			if err := EachName(in, func(n string) bool { got = append(got, n); return true }); err != nil || !slices.Equal(got, names) {
				t.Fatalf("EachName gives %q (%v), Names %q", got, err, names)
			}
		}
		q, err := ParseQuery(in)
		if err != nil {
			return
		}
		out := q.Reply(0, 60, []netip.Addr{v4, v6})
		if !AnswersQuery(out, in) {
			t.Fatalf("the reply to %x doesn't answer it: %x", in, out)
		}
		_, addrs, err := ParseAnswers(out)
		if err != nil {
			t.Fatalf("the reply to %x can't be read: %v", in, err)
		}
		for _, a := range addrs {
			if a != v4 && a != v6 {
				t.Fatalf("the reply to %x holds %v", in, a)
			}
		}
	})
}
