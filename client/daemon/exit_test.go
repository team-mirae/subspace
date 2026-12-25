// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/meshdns"
	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/dns"
)

// exitNode is a peer that this node may use as an exit node.
func exitNode(t *testing.T, name, ip string) api.Peer {
	t.Helper()
	p := testPeer(t, name, ip)
	p.Exit = true
	return p
}

// runningSession is enrolledSession with the session started as the
// daemon's own, so that the daemon's commands act on it.
func runningSession(t *testing.T) (*Daemon, *testSession) {
	t.Helper()
	d, ts := enrolledSession(t)
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	if err := ts.newClient(); err != nil {
		t.Fatal(err)
	}
	return d, ts
}

func chooseExit(t *testing.T, d *Daemon, name string) Status {
	t.Helper()
	st, err := d.SetExit(name, true)
	if err != nil {
		t.Fatalf("subspace exit %s: %v", name, err)
	}
	return st
}

// covering are the peers of dp whose allowed IPs, or share of IPv4 as the
// exit, cover a.
func covering(dp *fakeDP, a netip.Addr) []datapath.Peer {
	dp.mu.Lock()
	defer dp.mu.Unlock()
	var out []datapath.Peer
	for _, p := range dp.peers {
		if slices.ContainsFunc(slices.Concat(p.AllowedIPs, p.ExitIPs), func(x netip.Prefix) bool { return x.Contains(a) }) {
			out = append(out, p)
		}
	}
	return out
}

// The exit node a node uses is given IPv4 without the mesh ranges, never
// all of it: every mesh address stays with the peer that holds it, and
// when that peer leaves the map its address is nobody's, not the exit's.
func TestExitPeerNeverCoversTheMesh(t *testing.T) {
	d, ts := runningSession(t)
	exit, db := exitNode(t, "exit1", "10.96.0.3"), testPeer(t, "db", "10.96.0.9")
	ts.apply(testMap(1, exit, db))
	chooseExit(t, d, "exit1")

	e, ok := ts.dp.peer(wgKey(exit))
	if !ok || len(e.ExitIPs) == 0 || !slices.Equal(e.AllowedIPs, []netip.Prefix{netip.MustParsePrefix("10.96.0.3/32")}) {
		t.Fatalf("the exit peer: allowed %v, %d exit prefixes", e.AllowedIPs, len(e.ExitIPs))
	}
	for _, x := range e.ExitIPs {
		if x.Bits() == 0 || !x.Addr().Is4() {
			t.Fatalf("the exit peer is given %v", x)
		}
		for _, r := range testRanges {
			if x.Overlaps(r) {
				t.Fatalf("the exit peer's %v reaches into the mesh range %v", x, r)
			}
		}
	}
	if p, _ := ts.dp.peer(wgKey(db)); len(p.ExitIPs) != 0 {
		t.Fatalf("a peer that is not the exit is given %v", p.ExitIPs)
	}
	a := netip.MustParseAddr
	if c := covering(ts.dp, a("198.51.100.80")); len(c) != 1 || c[0].PublicKey != wgKey(exit) {
		t.Fatalf("the internet goes to %d peers, want the exit alone", len(c))
	}
	if c := covering(ts.dp, a("10.96.0.9")); len(c) != 1 || c[0].PublicKey != wgKey(db) {
		t.Fatalf("db's address is covered by %d peers, want db alone", len(c))
	}
	for _, s := range []string{"10.96.0.77", testAddr.String(), "10.111.255.254", "192.168.1.1", "169.254.169.254"} {
		if c := covering(ts.dp, a(s)); len(c) != 0 {
			t.Errorf("%s, which no peer holds, goes to a peer", s)
		}
	}

	// db leaves the map while the exit is in use.
	ts.apply(testMap(2, exit))
	if st := d.Status(); !st.ExitActive {
		t.Fatalf("the exit is no longer in use: %+v", st)
	}
	if c := covering(ts.dp, a("10.96.0.9")); len(c) != 0 {
		t.Fatal("the address of a peer that left the map goes to the exit")
	}
}

// A node that chose an exit never sends its internet traffic out directly
// because the exit went away: the routes into the tunnel stay, the daemon's
// own sockets stay pinned, and status says the traffic is blocked and why.
// `subspace exit off` is the way out, always.
func TestChosenExitFailsClosed(t *testing.T) {
	d, ts := runningSession(t)
	exit := exitNode(t, "exit1", "10.96.0.3")
	live := testMap(1, exit)
	ts.apply(live)
	if st := d.Status(); st.Exit != "" || st.ExitActive || st.ExitBlocked {
		t.Fatalf("an exit without a choice: %+v", st)
	}
	st := chooseExit(t, d, "exit1")
	if routed, _ := ts.dp.exit(); !routed || ts.pinned() != "test0" || !st.ExitActive || st.ExitBlocked || st.Exit != "exit1" || st.ExitError != "" {
		t.Fatalf("exit chosen and in the map: routed %v, pinned %q, status %+v", routed, ts.pinned(), st)
	}
	eventually(t, 5*time.Second, "connections are made anew when traffic first goes into the tunnel", func() bool { return ts.kicks.Load() == 1 })

	blocked := func(when, why string) {
		t.Helper()
		st := d.Status()
		routed, _ := ts.dp.exit()
		if !routed || ts.pinned() != "test0" {
			t.Fatalf("%s: internet traffic left the tunnel (routed %v, pinned %q)", when, routed, ts.pinned())
		}
		if st.ExitActive || !st.ExitBlocked || st.Exit != "exit1" || !strings.Contains(st.ExitError, why) {
			t.Fatalf("%s: status %+v", when, st)
		}
		// (Without a default route the exit is still the peer for it; the
		// machine has no way to reach it.)
		if c := covering(ts.dp, netip.MustParseAddr("198.51.100.80")); len(c) != 0 && !strings.Contains(why, "default route") {
			t.Fatalf("%s: a peer still carries internet traffic", when)
		}
	}
	back := func(when string) {
		t.Helper()
		live.Version++
		live.Issued, live.LeaseExpires = time.Now(), time.Now().Add(time.Hour)
		ts.apply(live)
		if st := d.Status(); !st.ExitActive || st.ExitBlocked {
			t.Fatalf("%s, and the exit back in the map: %+v", when, st)
		}
	}

	// The operator ends the exit role, or takes this node's use of it away.
	plain := exit
	plain.Exit = false
	ts.apply(testMap(2, plain))
	blocked("the exit left the map", "no exit node exit1")
	back("the exit left the map")
	// The node's lease runs out.
	ts.apply(closedMap(live, time.Now()))
	blocked("the lease is over", "no current network map")
	back("the lease is over")
	// The node is quarantined.
	q := testMap(live.Version + 1)
	q.Quarantined = true
	ts.apply(q)
	blocked("quarantined", "quarantined")
	back("quarantined")
	// Two exits by one name: neither is taken for the one that was meant.
	twin := exitNode(t, "exit1", "10.97.0.3")
	twin.NodeID, twin.FQDN = "exit1-edge", "exit1.edge."+meshDomain
	ts.apply(testMap(live.Version+1, exit, twin))
	blocked("two exits share the name", "more than one exit node")
	if st := chooseExit(t, d, "exit1.edge."+meshDomain); !st.ExitActive || len(covering(ts.dp, netip.MustParseAddr("198.51.100.80"))) != 1 ||
		covering(ts.dp, netip.MustParseAddr("198.51.100.80"))[0].PublicKey != wgKey(twin) {
		t.Fatalf("chosen by its full name: %+v", st)
	}
	live.Version = live.Version + 2
	ts.apply(live)
	chooseExit(t, d, "exit1")
	back("two exits shared the name")
	// The machine has no default route to pin the daemon's sockets to.
	ts.setNoDefault(true)
	live.Version++
	ts.apply(live)
	blocked("no default route", "no IPv4 default route")
	ts.setNoDefault(false)
	back("no default route")
	if n := ts.kicks.Load(); n != 1 {
		t.Errorf("%d reconnects: the exit coming and going changes no route, and needs none", n)
	}

	// The way out, with the exit unavailable.
	ts.apply(testMap(live.Version+1, plain))
	blocked("before exit off", "no exit node exit1")
	st = chooseExit(t, d, "off")
	if routed, _ := ts.dp.exit(); routed || ts.pinned() != "" || st.Exit != "" || st.ExitActive || st.ExitBlocked || st.ExitError != "" {
		t.Fatalf("after exit off: routed %v, pinned %q, status %+v", routed, ts.pinned(), st)
	}
	eventually(t, 5*time.Second, "connections are made anew when traffic goes out directly again", func() bool { return ts.kicks.Load() == 2 })
}

// A session that starts with an exit chosen holds internet traffic in the
// tunnel from the start, before any map, and lets it go on `exit off`.
func TestChosenExitHoldsTrafficBeforeTheFirstMap(t *testing.T) {
	d, ts := enrolledSession(t)
	if _, err := d.SetExit("exit1", true); err != nil {
		t.Fatal(err)
	}
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	ts.holdExit() // as newSession does
	st := d.Status()
	if routed, _ := ts.dp.exit(); !routed || !st.ExitBlocked || st.ExitActive || st.Exit != "exit1" || st.ExitError == "" {
		t.Fatalf("before the first map: routed %v, status %+v", routed, st)
	}
	if st := chooseExit(t, d, "off"); st.ExitBlocked || st.Exit != "" {
		t.Fatalf("exit off before the first map: %+v", st)
	}
	if routed, _ := ts.dp.exit(); routed {
		t.Fatal("exit off before the first map left the routes in place")
	}
}

// An IPv6 route that can't be added does not turn the exit off: IPv4 goes
// through it, status carries the warning, and nothing is reconnected or
// tried again because of it. An IPv4 route that can't be added leaves
// traffic going out directly, which status says in so many words.
func TestExitRouteFailures(t *testing.T) {
	d, ts := runningSession(t)
	ts.apply(testMap(1, exitNode(t, "exit1", "10.96.0.3")))
	ts.dp.mu.Lock()
	ts.dp.exitWarn = errors.New("::/1 is not routed into the tunnel: permission denied")
	ts.dp.mu.Unlock()
	st := chooseExit(t, d, "exit1")
	if !st.ExitActive || !strings.Contains(st.ExitWarning, "::/1 is not routed into the tunnel") || st.ExitError != "" || strings.Contains(st.Error, "trying again") {
		t.Fatalf("with an IPv6 route missing: %+v", st)
	}
	eventually(t, 5*time.Second, "the reconnect for the routes", func() bool { return ts.kicks.Load() == 1 })
	for v := uint64(2); v < 6; v++ {
		ts.apply(testMap(v, exitNode(t, "exit1", "10.96.0.3")))
	}
	never(t, 100*time.Millisecond, "a reconnect for every map while an IPv6 route is missing", func() bool { return ts.kicks.Load() != 1 })
	if routed, _ := ts.dp.exit(); !routed {
		t.Fatal("the exit was turned off over an IPv6 route")
	}

	chooseExit(t, d, "off")
	ts.dp.setFail("exitRoute", errors.New("adding the exit route 0.0.0.0/1: file exists"))
	st, err := d.SetExit("exit1", true)
	if err != nil {
		t.Fatal(err)
	}
	if st.ExitActive || st.ExitBlocked || st.Exit != "exit1" || !strings.Contains(st.ExitError, "can't be routed") || ts.pinned() != "" {
		t.Fatalf("with IPv4 not routed: pinned %q, status %+v", ts.pinned(), st)
	}
}

// The kernel datapath can neither use an exit nor hold traffic back for
// one, so a choice is refused there and nothing is saved; `exit off` is
// taken everywhere. A node with a choice uses the userspace datapath.
func TestExitChoiceNeedsADatapathThatCanHonourIt(t *testing.T) {
	d := testDaemon(t)
	newMeshPKI(t).enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(7*24*time.Hour))
	ts := newTestSessionOn(t, d, "kernel")
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	ts.apply(testMap(1, exitNode(t, "exit1", "10.96.0.3")))
	st, err := d.SetExit("exit1", true)
	if err == nil || st.Exit != "" {
		t.Fatalf("a choice of exit on the kernel datapath: %v, %+v", err, st)
	}
	if saved, _ := state.Load(d.cfg.StateDir); saved.ExitNode != "" {
		t.Fatalf("the refused choice was saved: %q", saved.ExitNode)
	}
	if _, err := d.SetExit("off", true); err != nil {
		t.Fatalf("exit off on the kernel datapath: %v", err)
	}
	if _, err := d.SetExit("not a name", true); err == nil {
		t.Fatal("an exit node name with a space was taken")
	}

	// A choice in the state decides the datapath of the next session,
	// unless the daemon was told to use the kernel's.
	d2 := testDaemon(t)
	d2.mu.Lock()
	if u, why := d2.useUserspaceWith(exitPick{name: "exit1", hold: true}); !u {
		t.Errorf("with traffic held to an exit: kernel datapath (%s)", why)
	}
	d2.cfg.ForceKernel = true
	u, _ := d2.useUserspaceWith(exitPick{name: "exit1", hold: true})
	d2.mu.Unlock()
	if u {
		t.Error("-kernel was overridden by a choice of exit")
	}
	if _, err := d2.SetExit("exit1", true); err == nil {
		t.Error("a choice of exit was taken by a daemon told to use the kernel datapath")
	}
}

// `subspace logout` forgets the exit choice in the running daemon as in
// the state: a later enrollment whose map names an exit by the same name
// does not send traffic through it, and status and the routes agree.
func TestLogoutForgetsTheExitChoice(t *testing.T) {
	d, ts := runningSession(t)
	exit := exitNode(t, "exit1", "10.96.0.3")
	ts.apply(testMap(1, exit))
	if st := chooseExit(t, d, "exit1"); !st.ExitActive {
		t.Fatalf("exit not in use: %+v", st)
	}
	st, _ := d.Logout()
	if st.Exit != "" || st.ExitActive || st.ExitBlocked {
		t.Fatalf("status after logout: %+v", st)
	}
	if routed, _ := ts.dp.exit(); routed || ts.pinned() != "" {
		t.Fatalf("after logout: routed %v, pinned %q", routed, ts.pinned())
	}
	if c := d.chosenExit(); c != (exitPick{}) {
		t.Fatalf("the running daemon still holds the choice %+v", c)
	}
	if saved, err := state.Load(d.cfg.StateDir); err != nil || saved.ExitNode != "" || saved.ExitHold {
		t.Fatalf("the saved state still holds the choice: %q, %v", saved.ExitNode, err)
	}

	// Enrolled again; the new network's map has an exit of that name.
	newMeshPKI(t).enroll(d, "https://other.example", "laptop", time.Now().Add(7*24*time.Hour))
	ts2 := newTestSession(t, d)
	ts2.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	ts2.apply(testMap(1, exit))
	st = d.Status()
	routed, _ := ts2.dp.exit()
	if routed || ts2.pinned() != "" || st.Exit != "" || st.ExitActive || st.ExitBlocked {
		t.Fatalf("after logout and a new enrollment: routed %v, pinned %q, status %+v", routed, ts2.pinned(), st)
	}
	if p, _ := ts2.dp.peer(wgKey(exit)); len(p.ExitIPs) != 0 {
		t.Fatalf("the peer is given %v without having been chosen", p.ExitIPs)
	}
}

// Status never says "no exit" while traffic goes into the tunnel for one:
// it reports what the session has in effect, whatever the saved choice.
func TestStatusReportsTheExitInEffect(t *testing.T) {
	d, ts := runningSession(t)
	ts.apply(testMap(1, exitNode(t, "exit1", "10.96.0.3")))
	chooseExit(t, d, "exit1")
	d.mu.Lock()
	d.st.ExitNode = "" // the state says none; the session was not told
	d.mu.Unlock()
	if st := d.Status(); st.Exit != "exit1" || !st.ExitActive {
		t.Fatalf("status with traffic through the exit: %+v", st)
	}
}

// `subspace exit off` takes effect even when the choice can't be saved; a
// new choice that can't be saved does not.
func TestExitOffWithoutASave(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	d, ts := runningSession(t)
	ts.apply(testMap(1, exitNode(t, "exit1", "10.96.0.3")))
	chooseExit(t, d, "exit1")
	if err := os.Chmod(d.cfg.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(d.cfg.StateDir, 0o700)
	st, err := d.SetExit("off", true)
	if routed, _ := ts.dp.exit(); err == nil || routed || st.Exit != "" || st.ExitBlocked {
		t.Fatalf("exit off with the state read-only: %v, routed %v, status %+v", err, routed, st)
	}
	st, err = d.SetExit("exit1", true)
	if routed, _ := ts.dp.exit(); err == nil || routed || st.Exit != "" {
		t.Fatalf("a choice that could not be saved: %v, routed %v, status %+v", err, routed, st)
	}
}

// While internet traffic goes into the tunnel for an exit node, the stub
// takes all of the system's DNS and asks only the resolvers the system
// reaches through the tunnel: the local network's resolver, reached
// directly, is not asked, whether the exit is in use or unavailable. With
// the exit off it is asked as before.
func TestExitDNSGoesWithTheExit(t *testing.T) {
	d, ts := runningSession(t)
	stub, err := meshdns.Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ts.dns = stub
	lan, public := localResolver(t), localResolver(t)
	ts.hook.upstreams = []netip.AddrPort{lan, public}
	// The system sends packets for "public" from the mesh address (it is
	// reached through the tunnel), and for the LAN's resolver from the
	// LAN's. (tunnel: whether anything is reached through the tunnel.)
	var tunnel atomic.Bool
	tunnel.Store(true)
	ts.mu.Lock()
	ts.sourceFor = func(u netip.AddrPort) netip.Addr {
		if u == public && tunnel.Load() {
			return testAddr
		}
		return netip.MustParseAddr("192.168.1.20")
	}
	ts.mu.Unlock()
	asked := func(name string) int {
		t.Helper()
		code, _ := resolve(t, stub.Addr(), name)
		return code
	}
	exit := exitNode(t, "exit1", "10.96.0.3")
	ts.apply(testMap(1, exit))
	if _, all := ts.hook.installed(); ts.hook.all || all == "" {
		t.Fatalf("without an exit and without fallback resolvers the stub takes only the mesh domain (all=%v)", ts.hook.all)
	}
	if asked("printer.lan") != dns.RcodeSuccess {
		t.Fatal("without an exit the local network's resolver is not asked")
	}

	chooseExit(t, d, "exit1")
	if !ts.hook.all {
		t.Fatal("with an exit chosen the stub did not take all of the system's DNS")
	}
	if st := d.Status(); st.ExitWarning != "" {
		t.Fatalf("warning with DNS taken over: %q", st.ExitWarning)
	}
	if code := asked("example.com"); code != dns.RcodeSuccess {
		t.Fatalf("through the resolver reached by the tunnel: rcode %d", code)
	}
	if code := asked("printer.lan"); code != dns.RcodeSuccess {
		t.Fatalf("a local name through the resolver reached by the tunnel: rcode %d", code)
	}
	tunnel.Store(false)
	if code := asked("example.com"); code != dns.RcodeServFail {
		t.Fatalf("with no resolver reached through the tunnel: rcode %d, want SERVFAIL", code)
	}
	if st := d.Status(); !strings.Contains(st.ExitWarning, "no resolver is reached through the exit node") {
		t.Fatalf("with no resolver reached through the tunnel, status does not say why names fail: %q", st.ExitWarning)
	}
	tunnel.Store(true)

	// The exit becomes unavailable: still nothing for the LAN's resolver.
	plain := exit
	plain.Exit = false
	ts.apply(testMap(2, plain))
	if st := d.Status(); !st.ExitBlocked {
		t.Fatalf("not blocked: %+v", st)
	}
	if !ts.hook.all {
		t.Fatal("with the exit unavailable the stub gave the system's DNS back")
	}

	chooseExit(t, d, "off")
	if ts.hook.all {
		t.Fatal("with the exit off the stub still takes all of the system's DNS")
	}
	if asked("printer.lan") != dns.RcodeSuccess {
		t.Fatal("with the exit off the local network's resolver is not asked")
	}
}

// As an exit node: the datapath is told the clients and the mesh ranges
// with every map, status counts them, and says when the node is not
// forwarding for them. The kernel datapath can't, which status says too.
func TestServingAsAnExitNode(t *testing.T) {
	d, ts := runningSession(t)
	clients := []netip.Addr{netip.MustParseAddr("10.96.0.21"), netip.MustParseAddr("10.96.0.22")}
	m := testMap(1, testPeer(t, "c1", "10.96.0.21"), testPeer(t, "c2", "10.96.0.22"))
	m.Self.Exit, m.ExitClients = true, clients
	ts.apply(m)
	_, got := ts.dp.exit()
	ts.dp.mu.Lock()
	mesh := ts.dp.exitMesh
	ts.dp.mu.Unlock()
	if !slices.Equal(got, clients) || !slices.Equal(mesh, testRanges) {
		t.Fatalf("the datapath was told clients %v, ranges %v", got, mesh)
	}
	if st := d.Status(); st.ExitClients != 2 || st.ExitServeError != "" {
		t.Fatalf("status: %+v", st)
	}
	// What the host does without is said while it forwards; if it doesn't, why
	// not.
	serve := func(err error, warn string) Status {
		ts.dp.mu.Lock()
		ts.dp.serveErr, ts.dp.serveWarn = err, warn
		ts.dp.mu.Unlock()
		return d.Status()
	}
	if st := serve(nil, "no limits"); st.ExitClients != 2 || st.ExitServeWarning != "no limits" || st.ExitServeError != "" {
		t.Fatalf("status without the limits: %+v", st)
	}
	if st := serve(errors.New("no table"), "no limits"); st.ExitServeWarning != "" || st.ExitServeError != "no table" {
		t.Fatalf("status while not forwarding: %+v", st)
	}
	if st := serve(nil, ""); st.ExitServeWarning != "" || st.ExitServeError != "" {
		t.Fatalf("status with nothing missing: %+v", st)
	}
	// A client address outside the mesh's ranges is no client, and is named
	// in status like every such address in a map.
	odd := testMap(1, testPeer(t, "c1", "10.96.0.21"))
	odd.Self.Exit, odd.ExitClients = true, []netip.Addr{clients[0], netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("fd7a:5ab::21")}
	ts.apply(odd)
	if _, got := ts.dp.exit(); !slices.Equal(got, clients[:1]) {
		t.Fatalf("clients with addresses outside the mesh: %v", got)
	}
	if st := d.Status(); !strings.Contains(st.Error, "203.0.113.9") {
		t.Fatalf("status does not name the client outside the mesh: %q", st.Error)
	}
	ts.apply(m)
	// Told again with every apply (this host's addresses may have changed).
	n := ts.dp.called("exitClients")
	ts.reapply()
	if ts.dp.called("exitClients") != n+1 {
		t.Fatal("the datapath was not told again")
	}
	// It can't forward: said, and tried again.
	ts.dp.setFail("exitClients", errors.New("turning on IPv4 forwarding: read-only file system"))
	ts.reapply()
	if st := d.Status(); st.ExitClients != 0 || !strings.Contains(st.ExitServeError, "forwarding") || !strings.Contains(st.Error, "serving as an exit node") {
		t.Fatalf("status with the role failing: %+v", st)
	}
	ts.dp.setFail("exitClients", nil)
	ts.reapply()
	if st := d.Status(); st.ExitClients != 2 || st.ExitServeError != "" {
		t.Fatalf("status with the role back: %+v", st)
	}
	// The role ends: the datapath is told so, once.
	ts.apply(testMap(2))
	if _, got := ts.dp.exit(); len(got) != 0 {
		t.Fatalf("clients after the role ended: %v", got)
	}
	n = ts.dp.called("exitClients")
	ts.reapply()
	if ts.dp.called("exitClients") != n {
		t.Fatal("a node that is no exit keeps telling the datapath")
	}

	dk := testDaemon(t)
	newMeshPKI(t).enroll(dk, "https://hyperspace.example", "server", time.Now().Add(7*24*time.Hour))
	tk := newTestSessionOn(t, dk, "kernel")
	tk.open(dk)
	dk.mu.Lock()
	dk.startLocked()
	dk.mu.Unlock()
	tk.apply(m)
	if st := dk.Status(); st.ExitClients != 0 || !strings.Contains(st.ExitServeError, "kernel WireGuard") || tk.dp.called("exitClients") != 0 {
		t.Fatalf("an exit node on the kernel datapath: %+v", st)
	}
}

// A choice that is not held (subspace exit --fallback NAME) sends traffic
// through the exit while the map has it, and out directly while it has
// not: the routes go, the sockets are unpinned, and status says the exit is
// not in use and why, never that there is none.
func TestExitNotHeldGoesOutDirectly(t *testing.T) {
	d, ts := runningSession(t)
	exit := exitNode(t, "exit1", "10.96.0.3")
	ts.apply(testMap(1, exit))
	st, err := d.SetExit("exit1", false)
	if routed, _ := ts.dp.exit(); err != nil || !routed || ts.pinned() != "test0" || !st.ExitActive || st.ExitHold || st.ExitBlocked {
		t.Fatalf("chosen without hold: %v, routed %v, pinned %q, status %+v", err, routed, ts.pinned(), st)
	}
	if saved, err := state.Load(d.cfg.StateDir); err != nil || saved.ExitNode != "exit1" || saved.ExitHold {
		t.Fatalf("saved: %q, held %v, %v", saved.ExitNode, saved.ExitHold, err)
	}
	plain := exit
	plain.Exit = false
	ts.apply(testMap(2, plain))
	st = d.Status()
	if routed, _ := ts.dp.exit(); routed || ts.pinned() != "" {
		t.Fatalf("with the exit gone: routed %v, pinned %q", routed, ts.pinned())
	}
	if st.Exit != "exit1" || st.ExitActive || st.ExitBlocked || !strings.Contains(st.ExitError, "no exit node exit1") {
		t.Fatalf("with the exit gone: %+v", st)
	}
	ts.apply(testMap(3, exit))
	if routed, _ := ts.dp.exit(); !routed || !d.Status().ExitActive {
		t.Fatalf("with the exit back: routed %v, %+v", routed, d.Status())
	}
	// Choosing it again holds the traffic to it.
	if st := chooseExit(t, d, "exit1"); !st.ExitHold || !st.ExitActive {
		t.Fatalf("chosen again: %+v", st)
	}
	ts.apply(testMap(4, plain))
	if routed, _ := ts.dp.exit(); !routed || !d.Status().ExitBlocked {
		t.Fatalf("held, with the exit gone: routed %v, %+v", routed, d.Status())
	}
}

// A choice saved by a version that held nothing back goes on as it was
// made when the node is updated: it is not held, so a node whose exit is
// not available keeps the direct path it had, and its datapath is chosen
// as before.
func TestExitChoiceSavedBeforeHoldIsNotHeld(t *testing.T) {
	dir := t.TempDir()
	st, err := state.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.ExitNode = "exit1"
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{StateDir: dir, Log: testDaemon(t).log})
	if err != nil {
		t.Fatal(err)
	}
	if c := d.chosenExit(); c != (exitPick{name: "exit1"}) {
		t.Fatalf("the choice as loaded: %+v", c)
	}
	newMeshPKI(t).enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(7*24*time.Hour))
	d.mu.Lock()
	d.st.ExitNode = "exit1" // (enrolling starts the state over)
	d.mu.Unlock()
	d.exitChoice.Store(&exitPick{name: "exit1"})
	ts := newTestSession(t, d)
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	ts.holdExit()
	if routed, _ := ts.dp.exit(); routed {
		t.Fatal("before the first map: a choice that is not held took the direct path away")
	}
	ts.apply(testMap(1, testPeer(t, "db", "10.96.0.9")))
	s := d.Status()
	if routed, _ := ts.dp.exit(); routed || s.ExitBlocked || s.Exit != "exit1" || s.ExitHold || s.ExitError == "" {
		t.Fatalf("with no such exit in the map: routed %v, %+v", routed, s)
	}
	d.mu.Lock()
	want := runtime.GOOS != "linux" // the platform's own rule, and no other
	if u, why := d.useUserspaceWith(exitPick{name: "exit1"}); u != want && !strings.Contains(why, "NAT") {
		t.Errorf("a choice that is not held decided the datapath: %v (%s)", u, why)
	}
	d.mu.Unlock()
}

// A choice is taken only for an exit node the map has for this node: a
// name it has not would hold all of the node's internet traffic back for
// a slip of the hand.
func TestExitChoiceMustBeInTheMap(t *testing.T) {
	d, ts := runningSession(t)
	ts.apply(testMap(1, exitNode(t, "exit1", "10.96.0.3"), testPeer(t, "db", "10.96.0.9")))
	for _, name := range []string{"exit2", "db"} {
		st, err := d.SetExit(name, true)
		if err == nil || !strings.Contains(err.Error(), "no exit node "+name) {
			t.Fatalf("subspace exit %s: %v", name, err)
		}
		if routed, _ := ts.dp.exit(); routed || st.Exit != "" || st.ExitBlocked {
			t.Fatalf("after the refused choice of %s: routed %v, %+v", name, routed, st)
		}
	}
	if saved, _ := state.Load(d.cfg.StateDir); saved.ExitNode != "" {
		t.Fatalf("a refused choice was saved: %q", saved.ExitNode)
	}
	// One in effect stays when another is refused.
	chooseExit(t, d, "exit1")
	if st, err := d.SetExit("exit2", true); err == nil || st.Exit != "exit1" || !st.ExitActive {
		t.Fatalf("a refused choice replaced the one in effect: %v, %+v", err, st)
	}
}

// Names are held to the tunnel only with the traffic: a choice that is not
// held leaves the system's resolvers as they are.
func TestExitDNSNotHeld(t *testing.T) {
	d, ts := runningSession(t)
	stub, err := meshdns.Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ts.dns = stub
	lan := localResolver(t)
	ts.hook.upstreams = []netip.AddrPort{lan}
	ts.mu.Lock()
	ts.sourceFor = func(netip.AddrPort) netip.Addr { return netip.MustParseAddr("192.168.1.20") }
	ts.mu.Unlock()
	ts.apply(testMap(1, exitNode(t, "exit1", "10.96.0.3")))
	if st, err := d.SetExit("exit1", false); err != nil || !st.ExitActive || st.ExitWarning != "" {
		t.Fatalf("%v, %+v", err, st)
	}
	if ts.hook.all {
		t.Fatal("a choice that is not held took all of the system's DNS")
	}
	if code, _ := resolve(t, stub.Addr(), "printer.lan"); code != dns.RcodeSuccess {
		t.Fatalf("the local network's resolver is not asked: rcode %d", code)
	}
}

// A node held to its exit stays held while its daemon is replaced: when the
// daemon ends, when it starts anew, and when the session fails, what holds
// the traffic to the tunnel is left in place. What ends the hold on purpose
// takes it away, and a choice that isn't held never leaves it.
func TestHeldExitStaysForRestart(t *testing.T) {
	pause := func(d *Daemon) {
		d.mu.Lock()
		d.pauseLocked()
		d.mu.Unlock()
	}
	for _, tc := range []struct {
		name string
		hold bool
		stop func(*Daemon)
		left bool
	}{
		{"the daemon ends or starts anew", true, pause, true},
		{"the session fails", true, func(d *Daemon) {
			d.mu.Lock()
			s := d.sess
			d.openSession = func() (*session, error) { return nil, errors.New("not yet") }
			d.mu.Unlock()
			d.sessionFailed(s, errors.New("the socket is gone"))
		}, true},
		{"down", true, func(d *Daemon) { d.Down() }, false},
		{"logout", true, func(d *Daemon) { d.Logout() }, false},
		{"exit off, then a restart", true, func(d *Daemon) { chooseExit(t, d, "off"); pause(d) }, false},
		{"a choice that is not held", false, pause, false},
	} {
		d, ts := runningSession(t)
		ts.apply(testMap(1, exitNode(t, "exit1", "10.96.0.3")))
		if _, err := d.SetExit("exit1", tc.hold); err != nil {
			t.Fatal(err)
		}
		if routed, _ := ts.dp.exit(); !routed {
			t.Fatalf("%s: the exit is not in use", tc.name)
		}
		drops := exitDrops.Load()
		tc.stop(d)
		if left := ts.dp.guardLeft(); left != tc.left {
			t.Errorf("%s: what holds the traffic stays: %v, want %v", tc.name, left, tc.left)
		}
		if routed, _ := ts.dp.exit(); routed || ts.pinned() != "" {
			t.Errorf("%s: routed %v, pinned to %q after the stop", tc.name, routed, ts.pinned())
		}
		// On purpose: what an earlier process left goes too.
		if dropped := exitDrops.Load() != drops; dropped != (tc.hold && !tc.left) {
			t.Errorf("%s: an earlier process's guard dropped: %v", tc.name, dropped)
		}
	}
}

// The end of Run is a stop that may be a restart: the service manager's
// signal doesn't say which.
func TestHeldExitStaysWhenRunEnds(t *testing.T) {
	d, ts := enrolledSession(t)
	d.cfg.Socket = filepath.Join(shortDir(t), "s")
	d.st.ExitNode, d.st.ExitHold = "exit1", true
	d.exitChoice.Store(&exitPick{name: "exit1", hold: true})
	ts.open(d)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	eventually(t, 5*time.Second, "the tunnel comes up", func() bool { return running(d) })
	ts.holdExit() // as newSession does
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !ts.dp.guardLeft() {
		t.Fatal("the daemon's end let the traffic out beside the exit")
	}
}

// With no session, exit off, down and logout still take away what an earlier
// process left.
func TestExitReleasedWithoutSession(t *testing.T) {
	for name, stop := range map[string]func(*Daemon){
		"exit off": func(d *Daemon) { d.SetExit("off", true) },
		"down":     func(d *Daemon) { d.Down() },
		"logout":   func(d *Daemon) { d.Logout() },
	} {
		d := testDaemon(t)
		drops := exitDrops.Load()
		if stop(d); exitDrops.Load() == drops {
			t.Errorf("%s with no tunnel up leaves an earlier process's guard", name)
		}
	}
}

// What the service manager's cleanup asks the saved state: is the node held
// to an exit, with its tunnel meant to be up?
func TestSavedExitHeld(t *testing.T) {
	d, _ := enrolledSession(t)
	dir := d.cfg.StateDir
	for _, tc := range []struct {
		name             string
		enrolled, up     bool
		exit             string
		hold, wantIsHeld bool
	}{
		{"held", true, true, "exit1", true, true},
		{"not held", true, true, "exit1", false, false},
		{"no exit", true, true, "", false, false},
		{"down", true, false, "exit1", true, false},
		{"logged out", false, true, "exit1", true, false},
	} {
		d.mu.Lock()
		d.st.Enrolled, d.st.Up, d.st.ExitNode, d.st.ExitHold = tc.enrolled, tc.up, tc.exit, tc.hold
		err := d.st.Save()
		d.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if got := SavedExitHeld(dir); got != tc.wantIsHeld {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	if SavedExitHeld(t.TempDir()) {
		t.Error("a host without a state is held")
	}
}
