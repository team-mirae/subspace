// SPDX-License-Identifier: BSD-2-Clause

package dns

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// An IPv4-mapped IPv6 address is answered as the IPv4 address it is: an A
// record of 4 bytes, never an A record carrying 16, which resolvers refuse.
func TestReplyUnmapsIPv4MappedAddresses(t *testing.T) {
	q, err := ParseQuery(BuildQuery(1, "vps.cloud.mesh.test", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	resp := q.Reply(RcodeSuccess, 30, []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.7"), netip.MustParseAddr("2001:db8::7")})
	_, addrs, err := ParseAnswers(resp)
	if err != nil || len(addrs) != 2 || addrs[0].String() != "192.0.2.7" || addrs[1].String() != "2001:db8::7" {
		t.Fatalf("%v %v", addrs, err)
	}
}

func TestQueryAndReply(t *testing.T) {
	q, err := ParseQuery(BuildQuery(0x1234, "Vps.Cloud.Mesh.Test.", TypeA))
	if err != nil || q.ID != 0x1234 || q.Name != "vps.cloud.mesh.test" || q.Type != TypeA || q.Class != ClassIN {
		t.Fatalf("%+v, %v", q, err)
	}
	rc, addrs, err := ParseAnswers(q.Reply(RcodeSuccess, 30, []netip.Addr{netip.MustParseAddr("10.97.0.2")}))
	if err != nil || rc != RcodeSuccess || len(addrs) != 1 || addrs[0].String() != "10.97.0.2" {
		t.Fatalf("%d %v %v", rc, addrs, err)
	}
	// The root: an empty name.
	if q, err := ParseQuery(BuildQuery(7, "", TypeNS)); err != nil || q.Name != "" || q.Type != TypeNS {
		t.Fatalf("root query: %+v, %v", q, err)
	}
	// A response is not a query, and a query is not a response.
	if _, err := ParseQuery(q.Reply(RcodeSuccess, 0, nil)); err == nil {
		t.Fatal("a response parsed as a query")
	}
	if _, _, err := ParseAnswers(BuildQuery(1, "a.b", TypeA)); err == nil {
		t.Fatal("a query parsed as a response")
	}
}

// What a forwarder takes for the answer to the query it sent: the same id,
// a response, the same question. Anything else on the socket is not it.
func TestAnswersQuery(t *testing.T) {
	query := BuildQuery(0x1234, "www.example.org", TypeA)
	q, _ := ParseQuery(query)
	reply := q.Reply(RcodeSuccess, 60, []netip.Addr{netip.MustParseAddr("192.0.2.80")})
	if !AnswersQuery(reply, query) {
		t.Fatal("the answer was not recognised")
	}
	if !AnswersQuery(q.Reply(RcodeNXDomain, 0, nil), query) || !AnswersQuery(q.Reply(RcodeServFail, 0, nil), query) {
		t.Fatal("an error answer was not recognised")
	}
	// Servers that randomise or fold the case of the name still answer it.
	mixed, _ := ParseQuery(BuildQuery(0x1234, "www.example.org", TypeA))
	up := mixed.Reply(RcodeSuccess, 60, nil)
	for i := 12; i < len(up) && up[i] != 0; i++ {
		if up[i] >= 'a' && up[i] <= 'z' {
			up[i] -= 32
		}
	}
	if !AnswersQuery(up, query) {
		t.Fatal("a differently cased question was refused")
	}

	other := func(id uint16, name string, typ uint16) []byte {
		o, _ := ParseQuery(BuildQuery(id, name, typ))
		return o.Reply(RcodeSuccess, 60, []netip.Addr{netip.MustParseAddr("203.0.113.6")})
	}
	noQuestion := func(rcode byte) []byte {
		return []byte{0x12, 0x34, 0x81, 0x80 | rcode, 0, 0, 0, 0, 0, 0, 0, 0}
	}
	for name, resp := range map[string][]byte{
		"another id":           other(0x1235, "www.example.org", TypeA),
		"another name":         other(0x1234, "www.example.net", TypeA),
		"another type":         other(0x1234, "www.example.org", TypeAAAA),
		"a query, not answer":  query,
		"too short":            reply[:11],
		"cut in the question":  reply[:20],
		"empty":                nil,
		"success, no question": noQuestion(RcodeSuccess),
	} {
		if AnswersQuery(resp, query) {
			t.Errorf("%s: taken for the answer", name)
		}
	}
	// An error without a question section is still this query's answer.
	if !AnswersQuery(noQuestion(RcodeServFail), query) || !AnswersQuery(noQuestion(RcodeRefused), query) {
		t.Fatal("an error response without a question was refused")
	}
	if AnswersQuery(reply, reply[:8]) || AnswersQuery(reply, nil) {
		t.Fatal("a truncated query matched")
	}
}

// A label holding a dot would read as two labels: "\x07db.core\x04mesh" is
// not db.core.mesh, and is refused rather than answered as that name.
func TestDotInLabelRefused(t *testing.T) {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	q = append(q, 7, 'd', 'b', '.', 'c', 'o', 'r', 'e', 4, 'm', 'e', 's', 'h', 0, 0, TypeA, 0, ClassIN)
	if parsed, err := ParseQuery(q); err == nil {
		t.Fatalf("a label with a dot parsed as %q", parsed.Name)
	}
	if _, err := ParseQuery(BuildQuery(1, "db.core.mesh", TypeA)); err != nil {
		t.Fatal(err)
	}
}

// The name asked for is written out: a pointer in the question of a query
// has only the header to lead to.
func TestPointerInQuestionRefused(t *testing.T) {
	head := []byte{1, 'a', 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, name := range [][]byte{{0xc0, 0}, {0xc0, 2}, {4, 'm', 'e', 's', 'h', 0xc0, 0}, {4, 'm', 'e', 's', 'h', 0xc0, 2}} {
		q := append(append(append([]byte{}, head...), name...), 0, TypeA, 0, ClassIN)
		if parsed, err := ParseQuery(q); err == nil {
			t.Fatalf("% x parsed as %q", name, parsed.Name)
		}
	}
	for _, name := range []string{"", "a", "db.core.mesh"} {
		if q, err := ParseQuery(BuildQuery(1, name, TypeA)); err != nil || q.Name != name {
			t.Fatalf("%q parsed as %q (%v)", name, q.Name, err)
		}
	}
}

// Only A to Z have another case (RFC 4343). A byte outside ASCII stays as it
// is: not replaced, which made a name of another length of it, and not
// folded as part of a character, which read the three bytes of the Kelvin
// sign as k.
func TestOnlyASCIIChangesCase(t *testing.T) {
	const kelvin = "\xe2\x84\xaa"
	for wire, want := range map[string]string{
		"DB.Core.Mesh":         "db.core.mesh",
		kelvin + "E.core.mesh": kelvin + "e.core.mesh",
		"\xc3\x89.\x8f\xff.M":  "\xc3\x89.\x8f\xff.m",
		"a[]^_{|}~@Z.mesh":     "a[]^_{|}~@z.mesh",
	} {
		in := make([]byte, 12)
		in[5] = 1
		in = append(appendName(in, wire), 0, TypeA, 0, ClassIN)
		q, err := ParseQuery(in)
		if err != nil || q.Name != want {
			t.Fatalf("%q parsed as %q (%v), want %q", wire, q.Name, err, want)
		}
		out := q.Reply(0, 60, []netip.Addr{netip.MustParseAddr("192.0.2.1")})
		if names, err := Names(out); err != nil || !slices.Equal(names, []string{want}) {
			t.Fatalf("the reply for %q holds %q (%v)", wire, names, err)
		}
	}
}

// rr appends a record with the given owner, type and rdata.
func rr(b []byte, owner string, typ uint16, rdata []byte) []byte {
	b = appendName(b, owner)
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, ClassIN)
	b = binary.BigEndian.AppendUint32(b, 60)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

func TestNames(t *testing.T) {
	q, _ := ParseQuery(BuildQuery(9, "printer", TypeA))
	resp := q.Reply(RcodeSuccess, 60, nil)
	binary.BigEndian.PutUint16(resp[6:8], 2)  // answers
	binary.BigEndian.PutUint16(resp[8:10], 1) // authority
	binary.BigEndian.PutUint16(resp[10:12], 1)
	resp = rr(resp, "printer", TypeCNAME, appendName(nil, "db.core.mesh"))
	resp = rr(resp, "db.core.mesh", TypeA, []byte{203, 0, 113, 9})
	resp = rr(resp, "example", TypeDNAME, []byte{0xc0, 12}) // compressed: the question's name
	resp = rr(resp, "", 41, nil)                            // OPT
	got, err := Names(resp)
	want := []string{"printer", "db.core.mesh", "db.core.mesh", "example", "printer", ""}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%q, %v; want %q", got, err, want)
	}
	if _, err := Names(resp[:len(resp)-3]); err == nil {
		t.Fatal("a cut response parsed")
	}
	if _, err := Names(BuildQuery(1, "a", TypeA)); err == nil {
		t.Fatal("a query parsed as a response")
	}
}

// chain appends parts of names to b, each a run of one-letter labels that
// ends in a pointer to the part before it (the first ends the name), and
// returns the offset of the last part: a name of labels[0]+labels[1]+...
// labels starts there.
func chain(b []byte, labels ...int) ([]byte, int) {
	prev := -1
	for _, n := range labels {
		at := len(b)
		for range n {
			b = append(b, 1, 'a')
		}
		if prev < 0 {
			b = append(b, 0)
		} else {
			b = append(b, 0xc0|byte(prev>>8), byte(prev))
		}
		prev = at
	}
	return b, prev
}

// A name's 255 bytes are counted over all of it, the parts its compression
// pointers lead to included: counted for each part, two
// bytes of a message stood for a name of two thousand, and a 64 KiB answer
// of them took its reader 140 ms and 170 MiB to check.
func TestNameBudgetSpansPointers(t *testing.T) {
	head := make([]byte, 12)
	b, at := chain(head, 27, 100)
	name, end, err := readName(append(b, 0xc0|byte(at>>8), byte(at)), len(b))
	if err != nil || strings.Count(name, ".") != 126 || end != len(b)+2 {
		t.Fatalf("a name of 254 bytes in two parts: %d labels, ends at %d (of %d), %v", strings.Count(name, ".")+1, end, len(b)+2, err)
	}
	b, at = chain(head, 100, 28)
	if _, _, err := readName(b, at); err == nil {
		t.Fatal("a name of 256 bytes in two parts was read")
	}
	b, at = chain(head, 127, 126, 126, 126, 126, 126, 126, 126)
	if _, _, err := readName(b, at); err == nil {
		t.Fatal("a name of eight parts of 254 bytes each was read")
	}
	// Pointers to pointers add no bytes; they are counted themselves.
	b = append(head, 1, 'a', 0)
	for range maxPointers {
		at := len(b) - 2
		if len(b) == 15 {
			at = 12
		}
		b = append(b, 0xc0, byte(at))
	}
	if name, _, err := readName(b, len(b)-2); err != nil || name != "a" {
		t.Fatalf("through %d pointers: %q, %v", maxPointers, name, err)
	}
	b = append(b, 0xc0, byte(len(b)-2))
	if _, _, err := readName(b, len(b)-2); err == nil {
		t.Fatalf("a name was read through %d pointers", maxPointers+1)
	}
}

// EachName reads at most MaxRecords records, keeps nothing, and stops when
// it is told to.
func TestEachNameBounds(t *testing.T) {
	response := func(records int) []byte {
		q, _ := ParseQuery(BuildQuery(9, "www.example.org", TypeA))
		resp := q.Reply(RcodeSuccess, 60, nil)
		binary.BigEndian.PutUint16(resp[6:8], uint16(records))
		for range records {
			resp = append(resp, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
		}
		return resp
	}
	seen := 0
	if err := EachName(response(MaxRecords), func(n string) bool { seen++; return n == "www.example.org" }); err != nil || seen != MaxRecords {
		t.Fatalf("%d records: %d names, %v", MaxRecords, seen, err)
	}
	seen = 0
	if err := EachName(response(MaxRecords+1), func(string) bool { seen++; return true }); !errors.Is(err, ErrTooManyRecords) || seen != 0 {
		t.Fatalf("%d records: %d names, %v", MaxRecords+1, seen, err)
	}
	if _, err := Names(response(MaxRecords + 1)); err == nil {
		t.Fatal("Names read more than MaxRecords records")
	}
	// Spread over the three sections.
	over := response(MaxRecords)
	binary.BigEndian.PutUint16(over[10:12], 1)
	if err := EachName(append(over, 0, 0, 41, 0, 0, 0, 0, 0, 0, 0, 0), func(string) bool { return true }); !errors.Is(err, ErrTooManyRecords) {
		t.Fatalf("%d records in two sections: %v", MaxRecords+1, err)
	}
	seen = 0
	if err := EachName(response(100), func(string) bool { seen++; return seen < 3 }); err != nil || seen != 3 {
		t.Fatalf("told to stop at the third name: %d names, %v", seen, err)
	}
	full := response(MaxRecords)
	if n := testing.AllocsPerRun(10, func() { EachName(full, func(string) bool { return true }) }); n > 2*MaxRecords+8 {
		t.Errorf("%v allocations for a response of %d records", n, MaxRecords)
	}
}
