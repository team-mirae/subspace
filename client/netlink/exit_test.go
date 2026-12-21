// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

func testExitSpec() ExitSpec {
	return ExitSpec{Interface: "subspace0", Local: netip.MustParseAddr("10.99.0.1"),
		Clients: []netip.Addr{netip.MustParseAddr("10.96.0.1"), netip.MustParseAddr("10.96.0.7")},
		Blocked: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3")}}
}

// The exit table: for the host itself only its mesh address is reachable
// through the tunnel; only the granted clients are forwarded and NATed,
// and not to a blocked or rewritten destination; into the tunnel only
// replies.
func TestExitTableBatch(t *testing.T) {
	spec := testExitSpec()
	if err := spec.validate(); err != nil {
		t.Fatal(err)
	}
	rs := exitTableRequests("subspace_exit", &spec)
	var ops []string
	for _, r := range rs {
		if r.typ>>8 != nfnlSubsysNFTables {
			t.Fatalf("message type %#x outside nf_tables", r.typ)
		}
		ops = append(ops, r.op)
	}
	want := []string{
		"add table inet subspace_exit", "delete table inet subspace_exit", "add table inet subspace_exit",
		"add set clients", "add elements to set clients", "add set blocked", "add elements to set blocked",
		"add chain input", "add chain forward", "add chain postrouting (nat)",
		"add rule: iifname subspace0 ip daddr != 10.99.0.1 counter drop",
		"add rule: iifname subspace0 meta nfproto ipv6 counter drop",
		"add rule: iifname subspace0 oifname subspace0 counter drop",
		"add rule: iifname subspace0 meta nfproto ipv6 counter drop",
		"add rule: iifname subspace0 ip daddr @blocked counter drop",
		"add rule: iifname subspace0 ct status dnat counter drop",
		"add rule: iifname subspace0 ct state invalid counter drop",
		"add rule: iifname subspace0 ip saddr @clients accept",
		"add rule: iifname subspace0 counter drop",
		"add rule: oifname subspace0 ct state established,related accept",
		"add rule: oifname subspace0 counter drop",
		"add rule: iifname subspace0 ip saddr @clients masquerade",
	}
	if strings.Join(ops, "\n") != strings.Join(want, "\n") {
		t.Fatalf("batch:\n%s", strings.Join(ops, "\n"))
	}
	if rs[1].flags != 0 || rs[0].flags != flagCreate {
		t.Fatal("replace idiom flags")
	}
	byOp := func(op string, nth int) request {
		for _, r := range rs {
			if r.op == op {
				if nth == 0 {
					return r
				}
				nth--
			}
		}
		t.Fatalf("no %q in the batch", op)
		return request{}
	}
	enc := func(f func(x *exprList)) []byte {
		x := exprList{&encoder{}}
		f(&x)
		return x.e.b
	}
	iif := enc(func(x *exprList) { x.meta(nftMetaIifname); x.cmp(nftCmpEq, ifnameBytes("subspace0")) })
	oif := enc(func(x *exprList) { x.meta(nftMetaOifname); x.cmp(nftCmpEq, ifnameBytes("subspace0")) })
	dropV := enc(func(x *exprList) { x.verdict(nfDrop, "") })
	acceptV := enc(func(x *exprList) { x.verdict(nfAccept, "") })

	// Every rule but the two for what goes into the tunnel is about what
	// came from it, and nothing else.
	for _, r := range rs {
		if !strings.HasPrefix(r.op, "add rule: ") {
			continue
		}
		if strings.HasPrefix(r.op, "add rule: iifname") != bytes.Contains(r.data, iif) || strings.Contains(r.op, "oifname") != bytes.Contains(r.data, oif) {
			t.Errorf("%s: interface matches differ from its description", r.op)
		}
	}
	// The input rule: IPv4, destination not the mesh address, drop.
	input := byOp("add rule: iifname subspace0 ip daddr != 10.99.0.1 counter drop", 0)
	notLocal := enc(func(x *exprList) {
		x.nfproto(true)
		x.daddr(true)
		x.cmp(nftCmpNeq, []byte{10, 99, 0, 1})
	})
	if !bytes.Contains(input.data, notLocal) || !bytes.Contains(input.data, dropV) || !bytes.Contains(input.data, []byte("input\x00")) {
		t.Errorf("input rule: %x", input.data)
	}
	// The clients, as single addresses, in their set, which the forward
	// accept and the masquerade both look the source up in.
	elems := byOp("add elements to set clients", 0)
	for _, key := range [][]byte{{10, 96, 0, 1}, {10, 96, 0, 2}, {10, 96, 0, 7}, {10, 96, 0, 8}} {
		if !bytes.Contains(elems.data, key) {
			t.Errorf("clients set lacks the interval edge %v", key)
		}
	}
	fromClient := func(id uint32) []byte {
		return enc(func(x *exprList) { x.nfproto(true); x.saddr(true); x.lookup(setExitClients, id) })
	}
	accept := byOp("add rule: iifname subspace0 ip saddr @clients accept", 0)
	masq := byOp("add rule: iifname subspace0 ip saddr @clients masquerade", 0)
	if !bytes.Contains(accept.data, fromClient(1)) || !bytes.Contains(accept.data, acceptV) {
		t.Errorf("forward accept is not held to the clients: %x", accept.data)
	}
	if !bytes.Contains(masq.data, fromClient(1)) || !bytes.Contains(masq.data, []byte("masq\x00")) || !bytes.Contains(masq.data, []byte("postrouting\x00")) {
		t.Errorf("masquerade is not held to the clients: %x", masq.data)
	}
	// Blocked destinations and rewritten ones are dropped before that
	// accept, and everything else from the tunnel after it.
	toBlocked := byOp("add rule: iifname subspace0 ip daddr @blocked counter drop", 0)
	if !bytes.Contains(toBlocked.data, enc(func(x *exprList) { x.nfproto(true); x.daddr(true); x.lookup(setExitBlocked, 2) })) || !bytes.Contains(toBlocked.data, dropV) {
		t.Errorf("blocked destinations: %x", toBlocked.data)
	}
	dnat := byOp("add rule: iifname subspace0 ct status dnat counter drop", 0)
	if !bytes.Contains(dnat.data, enc(func(x *exprList) { x.ctStatus(ctStatusDstNAT) })) || !bytes.Contains(dnat.data, dropV) {
		t.Errorf("rewritten destinations: %x", dnat.data)
	}
	// Invalid packets have no conntrack entry, so no NAT: dropped before
	// the clients' accept, or they would leave with mesh source addresses.
	invalid := byOp("add rule: iifname subspace0 ct state invalid counter drop", 0)
	if !bytes.Contains(invalid.data, iif) || !bytes.Contains(invalid.data, enc(func(x *exprList) { x.ctState(ctStateInvalid) })) || !bytes.Contains(invalid.data, dropV) {
		t.Errorf("invalid packets from the tunnel: %x", invalid.data)
	}
	if rest := byOp("add rule: iifname subspace0 counter drop", 0); !bytes.Contains(rest.data, dropV) || bytes.Contains(rest.data, []byte("lookup\x00")) {
		t.Errorf("the rest from the tunnel: %x", rest.data)
	}
}

func TestExitSpecValidate(t *testing.T) {
	for name, mutate := range map[string]func(s *ExitSpec){
		"no interface":    func(s *ExitSpec) { s.Interface = "" },
		"no local":        func(s *ExitSpec) { s.Local = netip.Addr{} },
		"IPv6 local":      func(s *ExitSpec) { s.Local = netip.MustParseAddr("fd00::1") },
		"no clients":      func(s *ExitSpec) { s.Clients = nil },
		"IPv6 client":     func(s *ExitSpec) { s.Clients = append(s.Clients, netip.MustParseAddr("fd00::2")) },
		"invalid client":  func(s *ExitSpec) { s.Clients = append(s.Clients, netip.Addr{}) },
		"nothing blocked": func(s *ExitSpec) { s.Blocked = nil },
		"IPv6 blocked":    func(s *ExitSpec) { s.Blocked = append(s.Blocked, netip.MustParsePrefix("fd00::/8")) },
	} {
		s := testExitSpec()
		mutate(&s)
		if s.validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := &Client{}
	if err := c.ApplyExitTable("sub space", testExitSpec()); err == nil {
		t.Error("a bad table name was accepted")
	}
}

// Round 11: forwarding is one switch for the whole host, and an exit node
// that turned it on for its clients routed between the host's other
// networks too. With the other interfaces named, nothing is forwarded from
// one of them to one of them; without, the table is as before.
func TestExitTableOthers(t *testing.T) {
	spec := testExitSpec()
	spec.Others = []string{"eth1", "eth0", "eth1"}
	if err := spec.validate(); err != nil {
		t.Fatal(err)
	}
	var ops []string
	rs := exitTableRequests("subspace_exit", &spec)
	for _, r := range rs {
		ops = append(ops, r.op)
	}
	got := strings.Join(ops, "\n")
	for _, w := range []string{
		"add set blocked\nadd elements to set blocked\nadd set others\nadd elements to set others\nadd chain input",
		"add rule: oifname subspace0 counter drop\nadd rule: iifname @others oifname @others counter drop\nadd rule: iifname subspace0 ip saddr @clients masquerade",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("the batch lacks\n%s\nin\n%s", w, got)
		}
	}
	for _, r := range rs {
		if r.op == "add elements to set others" {
			eth0, eth1 := ifnameBytes("eth0"), ifnameBytes("eth1")
			if bytes.Count(r.data, eth0) != 1 || bytes.Count(r.data, eth1) != 1 {
				t.Errorf("others' elements: %x", r.data)
			}
		}
	}
	plain := testExitSpec()
	for _, r := range exitTableRequests("subspace_exit", &plain) {
		if strings.Contains(r.op, "others") {
			t.Errorf("a host that forwarded already got %q", r.op)
		}
	}
	for _, bad := range [][]string{{"subspace0"}, {"eth0; flush ruleset"}, {""}} {
		s := testExitSpec()
		s.Others = bad
		if s.validate() == nil {
			t.Errorf("others %q accepted", bad)
		}
	}
}
