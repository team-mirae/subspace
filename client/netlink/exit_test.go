// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"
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
	rs := exitTableRequests("subspace_exit", &spec, false)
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

// The clients' UDP packets leave from none of the node's own ports, and from
// the port they came with where that is another. All of it holds for
// whatever port the node is configured with.
func TestExitTableOwnPorts(t *testing.T) {
	spec := testExitSpec()
	spec.OwnPorts = PortRange{41820, 41821}
	if err := spec.validate(); err != nil {
		t.Fatal(err)
	}
	var nat []request
	for _, r := range exitTableRequests("subspace_exit", &spec, false) {
		if strings.HasSuffix(r.op, "masquerade") || strings.Contains(r.op, "masquerade to") {
			nat = append(nat, r)
		}
	}
	var ops []string
	for _, r := range nat {
		ops = append(ops, r.op)
		if !bytes.Contains(r.data, []byte("clients\x00")) || !bytes.Contains(r.data, ifnameBytes("subspace0")) {
			t.Errorf("%s: not held to the clients", r.op)
		}
	}
	const from = "add rule: iifname subspace0 ip saddr @clients "
	if got, want := strings.Join(ops, "\n"), from+"udp sport 1024-41819 masquerade to :1024-41819\n"+
		from+"udp sport 41820-65535 masquerade to :41822-65535\n"+from+"masquerade"; got != want {
		t.Fatalf("NAT rules:\n%s\nwant\n%s", got, want)
	}
	x := exprList{&encoder{}}
	x.udpSource(PortRange{41820, 65535})
	x.masqueradeTo(PortRange{41822, 65535})
	if !bytes.Contains(nat[1].data, x.e.b) {
		t.Errorf("the rule for the node's own ports: %x", nat[1].data)
	}

	for own := 1; own < 65535; own++ {
		s := ExitSpec{OwnPorts: PortRange{uint16(own), uint16(own) + 1}}
		maps := s.udpPorts()
		next := 1024 // the first source port not looked at yet
		if own < 1024 {
			next = 0
		}
		for _, m := range maps {
			if int(m.from.From) != next || m.from.To < m.from.From {
				t.Fatalf("own port %d: source ports %v follow %d", own, m.from, next)
			}
			next = int(m.from.To) + 1
			if m.to.From < 1024 || int(m.to.To)-int(m.to.From) < 4000 {
				t.Fatalf("own port %d: %v leave from %v", own, m.from, m.to)
			}
			if int(m.to.From) <= own+1 && own <= int(m.to.To) {
				t.Fatalf("own port %d: %v leave from %v, with the node's own ports", own, m.from, m.to)
			}
		}
		if next != 65536 {
			t.Fatalf("own port %d: source ports from %d on are left out", own, next)
		}
	}
	if maps := new(ExitSpec).udpPorts(); maps != nil {
		t.Errorf("without own ports: %v", maps)
	}
	spec.OwnPorts = PortRange{41821, 41820}
	if spec.validate() == nil {
		t.Error("own ports that end before they begin were accepted")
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
	rs := exitTableRequests("subspace_exit", &spec, false)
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
	for _, r := range exitTableRequests("subspace_exit", &plain, false) {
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

// With a limit, a client's new connections are counted before they are
// accepted, and only the clients': nothing else gets into the set of counts.
func TestExitTableLimit(t *testing.T) {
	spec := testExitSpec()
	spec.PerClientLimit = 100
	if err := spec.validate(); err != nil {
		t.Fatal(err)
	}
	const rule = "add rule: iifname subspace0 ct state new ip saddr @clients add saddr to newsrc4 ct count over 100 counter drop"
	const rate = "add rule: iifname subspace0 ct state new ip saddr @clients update saddr in newrate4 limit rate over 7/second burst 300 counter drop"
	const follow = "add rule: iifname subspace0 ct status confirmed ip saddr @clients accept"
	var ops []string
	for _, r := range exitTableRequests("subspace_exit", &spec, false) {
		ops = append(ops, r.op)
		if r.op == follow {
			x := exprList{&encoder{}}
			x.meta(nftMetaIifname)
			x.cmp(nftCmpEq, ifnameBytes("subspace0"))
			x.ctStatus(8)
			x.nfproto(true)
			x.saddr(true)
			x.lookup(setExitClients, 1)
			x.verdict(nfAccept, "")
			if !bytes.Contains(r.data, x.e.b) || !bytes.Contains(r.data, []byte("forward\x00")) {
				t.Errorf("the packets that follow the first: %x", r.data)
			}
		}
		if r.op == rule {
			x := exprList{&encoder{}}
			x.meta(nftMetaIifname)
			x.cmp(nftCmpEq, ifnameBytes("subspace0"))
			x.ctState(ctStateNew)
			x.nfproto(true)
			x.saddr(true)
			x.lookup(setExitClients, 1)
			x.countOver(setMeter4, 3, 100)
			x.counter()
			x.verdict(nfDrop, "")
			if !bytes.Contains(r.data, x.e.b) || !bytes.Contains(r.data, []byte("forward\x00")) {
				t.Errorf("the limit: %x", r.data)
			}
		}
	}
	got := strings.Join(ops, "\n")
	spec.PerClientRate, spec.PerClientBurst = 7, 300
	if err := spec.validate(); err != nil {
		t.Fatal(err)
	}
	ops = nil
	for _, r := range exitTableRequests("subspace_exit", &spec, false) {
		ops = append(ops, r.op)
		if r.op != rate {
			continue
		}
		x := exprList{&encoder{}}
		x.lookup(setExitClients, 1)
		x.rateOver(setRate4, 4, 7, 300, 5*time.Minute)
		x.counter()
		x.verdict(nfDrop, "")
		l := encoder{}
		l.be64(1, 7) // NFTA_LIMIT_RATE, _UNIT, _BURST, _TYPE (packets), _FLAGS (over)
		l.be64(2, 1)
		l.be32(3, 300)
		l.be32(4, 0)
		l.be32(5, 1)
		if !bytes.Contains(r.data, x.e.b) || !bytes.Contains(r.data, l.b) || !bytes.Contains(r.data, []byte("forward\x00")) {
			t.Errorf("the rate: %x", r.data)
		}
	}
	got += "\n\n" + strings.Join(ops, "\n")
	for _, w := range []string{
		"add elements to set blocked\nadd set newsrc4\nadd chain input",
		"ct state invalid counter drop\n" + follow + "\n" + rule + "\nadd rule: iifname subspace0 ip saddr @clients accept",
		"add elements to set blocked\nadd set newsrc4\nadd set newrate4\nadd chain input",
		"ct state invalid counter drop\n" + follow + "\n" + rule + "\n" + rate + "\nadd rule: iifname subspace0 ip saddr @clients accept",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("the batch lacks\n%s\nin\n%s", w, got)
		}
	}
	// Applied to a table that is there, the batch touches everything but
	// the sets that say what each client has, and says the same.
	fresh, kept := strings.Join(ops, "\n"), ""
	for _, r := range exitTableRequests("subspace_exit", &spec, true) {
		kept += r.op + "\n"
	}
	const table = "add table inet subspace_exit\n"
	anew, okAnew := strings.CutPrefix(fresh+"\n", table+"delete table inet subspace_exit\n"+table)
	kept, okKept := strings.CutPrefix(kept, table+"flush table inet subspace_exit\nadd set clients\ndelete set clients\nadd set blocked\ndelete set blocked\nadd set others\ndelete set others\n")
	if !okAnew || !okKept || anew != kept {
		t.Errorf("made anew:\n%s\nand with the counts kept:\n%s", anew, kept)
	}
	for _, n := range []int{-1, 1<<30 + 1} {
		spec.PerClientLimit = n
		if spec.validate() == nil {
			t.Errorf("a limit of %d was accepted", n)
		}
	}
	spec.PerClientLimit = 0
	for _, n := range [][2]int{{-1, 10}, {10, -1}, {10, 0}, {0, 10}, {1<<20 + 1, 10}, {10, 1<<20 + 1}} {
		spec.PerClientRate, spec.PerClientBurst = n[0], n[1]
		if spec.validate() == nil {
			t.Errorf("a rate of %d with burst %d was accepted", n[0], n[1])
		}
	}
}
