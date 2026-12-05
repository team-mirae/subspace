// SPDX-License-Identifier: BSD-2-Clause

package dns

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
)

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
