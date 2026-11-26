// SPDX-License-Identifier: BSD-2-Clause

package dns

import (
	"net/netip"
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
