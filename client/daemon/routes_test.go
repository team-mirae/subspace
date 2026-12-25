// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core/api"
)

func routedPeer(t *testing.T) api.Peer {
	p := testPeer(t, "mini", "10.96.0.6")
	p.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9"), netip.MustParseAddrPort("198.51.100.2:41820"), netip.MustParseAddrPort("198.51.100.3:41820")}
	return p
}

func addrsOf(p PeerRoutes) (out []string) {
	for _, r := range p.Routes {
		out = append(out, r.Addr)
	}
	return out
}

func TestPathOrderIsKept(t *testing.T) {
	d, ts := runningSession(t)
	peer := routedPeer(t)
	ts.apply(testMap(1, peer))
	first := []string{"198.51.100.2:41820", "198.51.100.3:41820"}
	ps, err := d.Paths(PathRequest{})
	if err != nil || len(ps) != 1 || ps[0].Name != "mini" || !slices.Equal(addrsOf(ps[0]), first) {
		t.Fatalf("%+v, %v", ps, err)
	}
	ps, err = d.Paths(PathRequest{Peer: "10.96.0.6", SetOrder: true, Order: []string{"198.51.100.3"}})
	second := []string{"198.51.100.3:41820", "198.51.100.2:41820"}
	if err != nil || !slices.Equal(addrsOf(ps[0]), second) || ps[0].Routes[0].Order != 1 || ps[0].Routes[1].Order != 0 || !slices.Equal(ps[0].Order, []string{"198.51.100.3"}) {
		t.Fatalf("%+v, %v", ps, err)
	}
	// By the node, not by the map: another map, and another daemon.
	ts.apply(testMap(2, peer))
	if ps, _ = d.Paths(PathRequest{Peer: "10.96.0.6"}); !slices.Equal(addrsOf(ps[0]), second) {
		t.Fatalf("after another map: %+v", ps)
	}
	saved, err := state.Load(d.cfg.StateDir)
	if err != nil || !slices.Equal(saved.PathOrders[peer.NodeID], []string{"198.51.100.3"}) {
		t.Fatalf("saved: %v, %v", saved.PathOrders, err)
	}
	var again Daemon
	again.loadOrders(saved)
	if o := (*again.orders.Load())[peer.NodeID]; len(o) != 1 || o[0].String() != "198.51.100.3" {
		t.Fatalf("read back: %v", o)
	}
	for _, bad := range []PathRequest{
		{SetOrder: true, Order: []string{"198.51.100.3"}},
		{Peer: "10.96.0.7", SetOrder: true},
		{Peer: "mini"},
		{Peer: "10.96.0.6", SetOrder: true, Order: []string{"aws"}},
		{Peer: "10.96.0.6", SetOrder: true, Order: []string{"198.51.100.3", "198.51.100.3"}},
		{Peer: "10.96.0.6", SetOrder: true, Order: strings.Fields(strings.Repeat("198.51.100.3 ", relaynet.MaxOrder+1))},
		{Peer: "10.96.0.6", Test: "198.51.100.9:41820"}, // no address of the peer's
		{Peer: "10.96.0.6", Test: "198.51.100.3:41820", Millis: 60000},
	} {
		if _, err := d.Paths(bad); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
	if ps, err = d.Paths(PathRequest{Peer: "10.96.0.6", SetOrder: true}); err != nil || !slices.Equal(addrsOf(ps[0]), first) || len(ps[0].Order) != 0 {
		t.Fatalf("auto: %+v, %v", ps, err)
	}
	if saved, _ := state.Load(d.cfg.StateDir); len(saved.PathOrders) != 0 {
		t.Fatalf("saved after auto: %v", saved.PathOrders)
	}
}

// Only a peer the map lets open connections here may test its routes to this
// node.
func TestWhoMayTestARoute(t *testing.T) {
	_, ts := runningSession(t)
	in, out := routedPeer(t), testPeer(t, "other", "10.96.0.7")
	m := testMap(1, in, out)
	m.Inbound = []api.InboundRule{{Peer: in.NodeID, Sources: []netip.Prefix{netip.MustParsePrefix("10.96.0.6/32")}}}
	ts.apply(m)
	key := func(p api.Peer) (k relaynet.Key) { copy(k[:], p.WGPublicKey); return k }
	if !ts.links.mayTest(key(in)) || ts.links.mayTest(key(out)) || ts.links.mayTest(relaynet.Key{1}) {
		t.Error("not those that may open connections")
	}
	m = testMap(2, in, out)
	ts.apply(m)
	if ts.links.mayTest(key(in)) {
		t.Error("allowed after its rule is gone")
	}
}

func TestNoPathsOnKernelWireGuard(t *testing.T) {
	d, _ := runningSession(t)
	sock := d.sess.sock
	d.sess.sock = nil
	defer func() { d.sess.sock = sock }()
	if _, err := d.Paths(PathRequest{}); err != errNoRoutes {
		t.Fatal(err)
	}
}

// An order that was asked for before a logout is not saved into the state of
// after it.
func TestPathOrderAfterLogout(t *testing.T) {
	d, ts := runningSession(t)
	peer := routedPeer(t)
	ts.apply(testMap(1, peer))
	s, err := d.session()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Logout(); err != nil {
		t.Fatal(err)
	}
	err = d.setOrder(s, peer.NodeID, []string{"198.51.100.3"})
	saved, lerr := state.Load(d.cfg.StateDir)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if err == nil || len(saved.PathOrders) != 0 {
		t.Fatalf("taken after the logout (err %v), and saved in the new state: %v", err, saved.PathOrders)
	}
}

// Orders of nodes that are gone make room.
func TestPathOrdersOfGoneNodes(t *testing.T) {
	d, ts := runningSession(t)
	d.mu.Lock()
	d.st.PathOrders = map[string][]string{}
	for i := range maxPathOrders {
		d.st.PathOrders[fmt.Sprint("gone-", i)] = []string{"192.0.2.1"}
	}
	d.mu.Unlock()
	ts.apply(testMap(1, routedPeer(t)))
	if _, err := d.Paths(PathRequest{Peer: "10.96.0.6", SetOrder: true, Order: []string{"198.51.100.3"}}); err != nil {
		t.Fatal(err)
	}
}

// Nobody may test this node while it is quarantined or has failed closed.
func TestNobodyTestsAClosedNode(t *testing.T) {
	_, ts := runningSession(t)
	in := routedPeer(t)
	var key relaynet.Key
	copy(key[:], in.WGPublicKey)
	mk := func(v uint64) *api.NetMap {
		m := testMap(v, in)
		m.Inbound = []api.InboundRule{{Peer: in.NodeID, Sources: []netip.Prefix{netip.MustParsePrefix("10.96.0.6/32")}}}
		return m
	}
	ts.apply(mk(1))
	if !ts.links.mayTest(key) {
		t.Fatal("not allowed at first")
	}
	q := mk(2)
	q.Quarantined = true
	ts.apply(q)
	if ts.links.mayTest(key) {
		t.Error("allowed in quarantine")
	}
	ts.apply(mk(3))
	ts.failClosed()
	if ts.links.mayTest(key) {
		t.Error("allowed after failing closed")
	}
}
