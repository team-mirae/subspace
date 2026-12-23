// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/netlink"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

// The fake netlink client is not safe for concurrent use: the tests drive
// the table check themselves (checkTable, GuardErr).
func init() { tableCheckEvery = 0 }

// Another program flushes the nftables ruleset ("nft flush ruleset", a
// reload of nftables.service). The kernel datapath notices on its next look
// (every few seconds, and whenever status asks) and installs its table
// again, without waiting for the next map.
func TestFlushedRulesetIsRestored(t *testing.T) {
	k, nl := testKernel(t)
	self := netip.MustParseAddr("10.97.0.1")
	if err := k.SetAddress(self); err != nil {
		t.Fatal(err)
	}
	if err := k.SetPeers([]Peer{peer(2, "192.0.2.2:41820"), peer(3, "192.0.2.3:41820")}); err != nil {
		t.Fatal(err)
	}
	rules := []api.InboundRule{{Sources: []netip.Prefix{netip.MustParsePrefix("10.96.0.2/32")},
		Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}}}
	if err := k.SetInbound(rules); err != nil {
		t.Fatal(err)
	}
	want := nl.tables[TableName]

	// Nothing changed: a look costs one generation read and installs nothing.
	applies := nl.applies
	k.checkTable()
	if nl.applies != applies {
		t.Fatal("an unchanged ruleset was installed again")
	}

	// The external flush: every table goes, the generation moves on.
	delete(nl.tables, TableName)
	nl.gen++
	k.checkTable()
	got, ok := nl.tables[TableName]
	if !ok || got.Interface != want.Interface || len(got.Allow) != len(want.Allow) {
		t.Fatalf("the table was not installed again: %+v", got)
	}
	if k.TableRestored() != 1 {
		t.Fatalf("restored %d times, want 1", k.TableRestored())
	}

	// Status asks: the same check runs first, so a table that is gone and
	// can't be put back is reported, never shown as in place.
	delete(nl.tables, TableName)
	nl.gen++
	nl.fail["ApplyTable"] = errFakeClosed
	if err := k.GuardErr(); err == nil {
		t.Fatal("GuardErr reports the table in place while it is gone")
	}
	delete(nl.fail, "ApplyTable")
	if err := k.GuardErr(); err != nil {
		t.Fatalf("GuardErr after the table was installed again: %v", err)
	}
	if _, ok := nl.tables[TableName]; !ok || k.TableRestored() != 2 {
		t.Fatalf("table present %v, restored %d times", ok, k.TableRestored())
	}

	// Another program's commit to its own table: installed again quietly.
	nl.gen++
	k.checkTable()
	if k.TableRestored() != 2 {
		t.Fatal("a commit to another table counted as a removal")
	}
}

// Any peer could open a connection to any port while the table was gone,
// and the restored table passes established connections: putting it back
// cuts what the rules don't allow, as a change of rules does. A commit to
// another table, which leaves this one in place, cuts nothing; a cut that
// fails is tried again on the next look.
func TestRestoredTableCutsConnectionsOpenedWithout(t *testing.T) {
	k, nl := testKernel(t)
	if err := k.SetAddress(netip.MustParseAddr("10.97.0.1")); err != nil {
		t.Fatal(err)
	}
	if err := k.SetPeers([]Peer{peer(2, "192.0.2.2:41820")}); err != nil {
		t.Fatal(err)
	}
	rules := []api.InboundRule{{Sources: []netip.Prefix{netip.MustParsePrefix("10.96.0.2/32")},
		Ports: []model.PortRange{{Proto: "tcp", From: 443, To: 443}}}}
	if err := k.SetInbound(rules); err != nil {
		t.Fatal(err)
	}
	cuts := func() int { return nl.called("MarkConntrack") + nl.called("DeleteConntrack") }

	n := cuts()
	nl.gen++ // another program's commit to its own table
	k.checkTable()
	if cuts() != n {
		t.Fatal("a commit to another table cut connections")
	}

	delete(nl.tables, TableName)
	nl.gen++
	k.checkTable()
	if _, ok := nl.tables[TableName]; !ok {
		t.Fatal("table not restored")
	}
	if cuts() == n {
		t.Fatal("the table was restored without judging the connections opened while it was gone")
	}

	// The cut fails: owed, and done on the next look even with nothing changed.
	nl.fail["MarkConntrack"] = errFakeClosed
	nl.fail["DeleteConntrack"] = errFakeClosed
	delete(nl.tables, TableName)
	nl.gen++
	k.checkTable()
	delete(nl.fail, "MarkConntrack")
	delete(nl.fail, "DeleteConntrack")
	n = nl.called("MarkConntrack")
	k.checkTable()
	if nl.called("MarkConntrack") != n+1 {
		t.Fatal("a failed cut was not tried again")
	}
	n = nl.called("MarkConntrack")
	k.checkTable()
	if nl.called("MarkConntrack") != n {
		t.Fatal("a cut that was done is done again")
	}
}

// While the table was gone a peer could also open a connection to another
// address of the host (its LAN address, a bridge's), or through the host to
// somewhere else where it forwards (containers, virtual machines). The
// table admits neither, yet passes what is established: the cut after a
// restore takes every connection a mesh source opened that the table would
// not admit, not only those to the mesh address.
func TestRestoredTableCutsWhatWasOpenedBeyondTheMeshAddress(t *testing.T) {
	k, nl := testKernel(t)
	if err := k.SetAddress(netip.MustParseAddr("10.97.0.1")); err != nil {
		t.Fatal(err)
	}
	if err := k.SetPeers([]Peer{peer(2, "192.0.2.2:41820")}); err != nil {
		t.Fatal(err)
	}
	rules := []api.InboundRule{{Sources: []netip.Prefix{netip.MustParsePrefix("10.96.0.2/32")},
		Ports: []model.PortRange{{Proto: "tcp", From: 443, To: 443}}}}
	if err := k.SetInbound(rules); err != nil {
		t.Fatal(err)
	}
	delete(nl.tables, TableName)
	nl.gen++
	nl.cut = nil
	k.checkTable()
	if nl.cut == nil {
		t.Fatal("no cut after the table was restored")
	}
	flow := func(src, dst string) netlink.Flow {
		return netlink.Flow{Proto: 6, Src: netip.MustParseAddrPort(src), Dst: netip.MustParseAddrPort(dst)}
	}
	for _, tc := range []struct {
		what string
		f    netlink.Flow
		cut  bool
	}{
		{"a peer to an allowed port of the mesh address", flow("10.96.0.2:40000", "10.97.0.1:443"), false},
		{"a peer to another port of the mesh address", flow("10.96.0.2:40000", "10.97.0.1:22"), true},
		{"a peer to the host's LAN address", flow("10.96.0.2:40000", "192.168.1.5:22"), true},
		{"a peer to the host's LAN address, on a port the rules allow on mesh", flow("10.96.0.2:40000", "192.168.1.5:443"), true},
		{"a peer through the host to a container", flow("10.96.0.2:40000", "172.17.0.2:80"), true},
		{"this node to a peer", flow("10.97.0.1:40000", "10.96.0.2:22"), false},
		{"a container through the host to a peer", flow("172.17.0.2:40000", "10.96.0.2:22"), false},
		{"nothing to do with the mesh", flow("198.51.100.7:40000", "192.168.1.5:22"), false},
	} {
		if got := nl.cut(tc.f); got != tc.cut {
			t.Errorf("%s: cut %v, want %v", tc.what, got, tc.cut)
		}
	}
}

// The kernel tracks no connections while no table asks it to. When one does
// again, the host's answer to a peer that connected meanwhile can be the first
// packet it sees, and the entry has the host as the one who opened it. After a
// restore what may be such an entry is deleted: TCP that conntrack saw from the
// middle, and all else from the host's side to a peer. A change of the rules
// alone deletes none.
func TestRestoredTableForgetsWhatWasTakenUp(t *testing.T) {
	k, nl := testKernel(t)
	if err := k.SetAddress(netip.MustParseAddr("10.97.0.1")); err != nil {
		t.Fatal(err)
	}
	if err := k.SetPeers([]Peer{peer(2, "192.0.2.2:41820")}); err != nil {
		t.Fatal(err)
	}
	if err := k.SetInbound([]api.InboundRule{{Sources: []netip.Prefix{netip.MustParsePrefix("10.96.0.2/32")},
		Ports: []model.PortRange{{Proto: "tcp", From: 443, To: 443}}}}); err != nil {
		t.Fatal(err)
	}
	if nl.forgot != nil {
		t.Fatal("a change of the rules forgets connections")
	}
	restore := func() {
		t.Helper()
		delete(nl.tables, TableName)
		nl.gen++
		k.checkTable()
		if _, ok := nl.tables[TableName]; !ok {
			t.Fatal("table not restored")
		}
	}
	restore()
	if nl.forgot == nil {
		t.Fatal("nothing taken up in the gap is looked for")
	}
	flow := func(proto uint8, src, dst string, mid bool) netlink.Flow {
		return netlink.Flow{Proto: proto, Src: netip.MustParseAddrPort(src), Dst: netip.MustParseAddrPort(dst), MidStream: mid}
	}
	for _, tc := range []struct {
		what string
		f    netlink.Flow
		gone bool
	}{
		{"the host's side of a TCP connection, from the middle", flow(6, "10.97.0.1:22", "10.96.0.2:40000", true), true},
		{"a container's side of one", flow(6, "172.17.0.2:80", "10.96.0.2:40000", true), true},
		{"a TCP connection the host opened", flow(6, "10.97.0.1:40000", "10.96.0.2:22", false), false},
		{"UDP from the host to a peer", flow(17, "10.97.0.1:53", "10.96.0.2:40000", false), true},
		{"what a peer opened (cut by its mark)", flow(6, "10.96.0.2:40000", "10.97.0.1:443", true), false},
		{"nothing to do with the mesh", flow(6, "192.168.1.5:22", "198.51.100.7:40000", true), false},
	} {
		if got := nl.forgot(tc.f); got != tc.gone {
			t.Errorf("%s: forgotten %v, want %v", tc.what, got, tc.gone)
		}
	}

	// It fails: owed, and done on the next look, once.
	nl.fail["DeleteConntrack"] = errFakeClosed
	restore()
	delete(nl.fail, "DeleteConntrack")
	n := nl.called("DeleteConntrack")
	k.checkTable()
	k.checkTable()
	if got := nl.called("DeleteConntrack"); got != n+1 {
		t.Fatalf("after a failure tried again %d times, want once", got-n)
	}
}

// The watch runs on its own and ends with Close.
func TestTableWatchEndsWithClose(t *testing.T) {
	tableCheckEvery = 5 * time.Millisecond
	defer func() { tableCheckEvery = 0 }()
	k, nl := testKernel(t)
	time.Sleep(30 * time.Millisecond)
	k.Close()
	if nl.called("Generation") < 2 {
		t.Fatal("the table was never looked at")
	}
}
