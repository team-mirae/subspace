// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/bypass"
)

// markable makes the process able to mark its sockets, or not, for a test.
func markable(t *testing.T, err error) {
	t.Helper()
	was := canMark
	canMark = func() error { return err }
	t.Cleanup(func() { canMark = was })
}

// Round 11: an exit's client sends everything into the tunnel by routes,
// and a more specific route from the network it is on (DHCP option 121, an
// IPv6 router advertisement) took traffic out beside the exit, in clear.
// While an exit is used a table holds the node's traffic to the tunnel:
// only the daemon's marked sockets and addresses that are not the
// internet's leave by another interface. It is asked for again and again
// and installed once, renewed while the daemon lives, put back when
// another program flushes the ruleset, and gone when the exit is no longer
// used or the datapath closes.
func TestExitGuardTable(t *testing.T) {
	markable(t, nil)
	h := newExitHost(t, "0")
	applies := func() int { return h.nl.called("ApplyOutGuard") }
	if err := h.ln.setExitGuard("subspace0", exitMesh, true); err != nil {
		t.Fatal(err)
	}
	spec, ok := h.nl.outs[OutGuardTableName]
	if !ok || spec.Interface != "subspace0" || spec.Mark != bypass.Mark || !slices.Equal(spec.Mesh, exitMesh) {
		t.Fatalf("the guard as installed: %+v", spec)
	}
	for _, want := range []string{"10.0.0.0/8", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/3", "fe80::/10", "ff00::/8"} {
		if !slices.Contains(spec.Local, netip.MustParsePrefix(want)) {
			t.Errorf("%s may not leave outside the tunnel", want)
		}
	}
	for _, p := range spec.Local {
		if p.Contains(netip.MustParseAddr("203.0.113.9")) || p.Contains(netip.MustParseAddr("2001:db8::1")) {
			t.Errorf("%v lets a public address out beside the exit", p)
		}
	}
	if left := time.Until(spec.Expires); left < outGuardLease-time.Minute || left > outGuardLease+time.Minute {
		t.Fatalf("the guard's lease ends in %s", left)
	}
	// Asked again, as every map does: nothing is installed again.
	n := applies()
	if err := h.ln.setExitGuard("subspace0", exitMesh, true); err != nil || applies() != n {
		t.Fatalf("asked again: %v, %d more installs", err, applies()-n)
	}
	h.ln.checkGuard()
	h.ln.checkGuard()
	if applies() != n {
		t.Fatal("a look with nothing changed installed the guard again")
	}
	// The mesh's ranges changed: installed anew.
	wider := append(slices.Clone(exitMesh), netip.MustParsePrefix("10.200.0.0/16"))
	if err := h.ln.setExitGuard("subspace0", wider, true); err != nil || !slices.Equal(h.nl.outs[OutGuardTableName].Mesh, wider) {
		t.Fatalf("new mesh ranges: %v, %v", err, h.nl.outs[OutGuardTableName].Mesh)
	}

	// The lease is renewed while the daemon lives, one element at a time.
	h.ln.mu.Lock()
	old := h.ln.out.until.Add(-5 * time.Minute)
	h.ln.out.until = old
	h.ln.mu.Unlock()
	sp := h.nl.tables[OutGuardTableName]
	sp.Expires = old
	h.nl.tables[OutGuardTableName] = sp
	n, renews := applies(), h.nl.called("RenewLease")
	h.ln.checkGuard()
	if h.nl.called("RenewLease") != renews+1 || applies() != n {
		t.Fatalf("a lease half over: %d renewals, %d installs", h.nl.called("RenewLease")-renews, applies()-n)
	}
	if left := time.Until(h.nl.tables[OutGuardTableName].Expires); left < outGuardLease-time.Minute {
		t.Fatalf("after the renewal the lease ends in %s", left)
	}
	h.ln.checkGuard()
	if h.nl.called("RenewLease") != renews+1 || applies() != n {
		t.Fatal("renewed or installed again at once")
	}

	// Another program flushes the ruleset: the guard is put back.
	delete(h.nl.tables, OutGuardTableName)
	delete(h.nl.tables, TableName)
	delete(h.nl.outs, OutGuardTableName)
	h.nl.gen++
	h.ln.checkGuard()
	if _, ok := h.nl.outs[OutGuardTableName]; !ok {
		t.Fatal("the guard was not installed again after a flushed ruleset")
	}

	// No longer on an exit: the table goes.
	if err := h.ln.setExitGuard("subspace0", nil, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.nl.tables[OutGuardTableName]; ok {
		t.Fatal("the guard is still there with the exit off")
	}
	h.ln.checkGuard()
	if _, ok := h.nl.tables[OutGuardTableName]; ok {
		t.Fatal("a later look installed the guard again")
	}

	// And with the datapath.
	if err := h.ln.setExitGuard("subspace0", exitMesh, true); err != nil {
		t.Fatal(err)
	}
	h.ln.close("subspace0")
	if _, ok := h.nl.tables[OutGuardTableName]; ok {
		t.Fatal("the guard outlives the datapath")
	}
}

// The table drops what the daemon itself sends unless its sockets are
// marked: a daemon that can't mark them installs none, says so, and takes
// away one it had.
func TestExitGuardNeedsMarkedSockets(t *testing.T) {
	denied := errors.New("operation not permitted")
	markable(t, denied)
	h := newExitHost(t, "0")
	if err := h.ln.setExitGuard("subspace0", exitMesh, true); !errors.Is(err, denied) {
		t.Fatalf("a daemon that can't mark its sockets: %v", err)
	}
	if h.nl.called("ApplyOutGuard") != 0 {
		t.Fatal("the guard was installed over sockets it would cut off")
	}
	// A table that can't be installed is reported, and tried again.
	markable(t, nil)
	refused := errors.New("netlink: operation not supported")
	h.nl.fail["ApplyOutGuard"] = refused
	if err := h.ln.setExitGuard("subspace0", exitMesh, true); !errors.Is(err, refused) {
		t.Fatalf("a kernel that refuses the table: %v", err)
	}
	if err := h.ln.setExitGuard("subspace0", exitMesh, true); !errors.Is(err, refused) {
		t.Fatalf("asked again while it is refused: %v", err)
	}
	delete(h.nl.fail, "ApplyOutGuard")
	h.ln.checkGuard()
	if _, ok := h.nl.outs[OutGuardTableName]; !ok {
		t.Fatal("the guard was not tried again once it could be installed")
	}
	if err := h.ln.setExitGuard("subspace0", exitMesh, true); err != nil {
		t.Fatalf("in place now: %v", err)
	}
}

// Before a restart the guard of a node held to its exit is left behind: with
// a minute's lease at most, no longer renewed, and out of the reach of what
// ends this datapath. The next daemon's guard takes its place.
func TestExitGuardLeftForRestart(t *testing.T) {
	markable(t, nil)
	h := newExitHost(t, "0")
	if h.ln.leaveExitGuard() {
		t.Fatal("a guard was left that never was")
	}
	left := func(what string) {
		t.Helper()
		sp, ok := h.nl.tables[OutGuardTableName]
		if !ok {
			t.Fatalf("%s: the guard is gone", what)
		}
		if d := time.Until(sp.Expires); d > outGuardStay || d < outGuardStay-10*time.Second {
			t.Fatalf("%s: the guard ends in %s", what, d)
		}
	}
	install := func() {
		t.Helper()
		if err := h.ln.setExitGuard("subspace0", exitMesh, true); err != nil {
			t.Fatal(err)
		}
		if d := time.Until(h.nl.tables[OutGuardTableName].Expires); d < outGuardLease-time.Minute {
			t.Fatalf("a guard in use ends in %s", d)
		}
	}
	install()
	if !h.ln.leaveExitGuard() {
		t.Fatal("the guard can't be left")
	}
	left("left")
	h.ln.checkGuard()
	left("after another look")
	if err := h.ln.setExitGuard("subspace0", nil, false); err != nil {
		t.Fatal(err)
	}
	left("after the routes went")

	// The next daemon takes it over. Should something else have changed the
	// table meanwhile, it is installed whole to be left.
	install()
	delete(h.nl.tables, OutGuardTableName)
	if !h.ln.leaveExitGuard() {
		t.Fatal("the guard can't be left after a flushed ruleset")
	}
	left("installed again")

	// What can't be given its short lease doesn't stay for the long one.
	install()
	h.nl.fail["RenewLease"] = errors.New("netlink: no such file or directory")
	h.nl.fail["ApplyOutGuard"] = errors.New("netlink: operation not supported")
	if h.ln.leaveExitGuard() {
		t.Fatal("a guard with its whole lease was left")
	}
	if _, ok := h.nl.tables[OutGuardTableName]; ok {
		t.Fatal("a guard with its whole lease is still there")
	}
	clear(h.nl.fail)

	install()
	if !h.ln.leaveExitGuard() {
		t.Fatal("the guard can't be left")
	}
	h.ln.close("subspace0")
	left("after the datapath closed")
}
