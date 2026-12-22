// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/netlink"
)

// The kernel datapath's table names the peers' addresses (ICMP errors are
// accepted only from a connection's far end), limits each source's
// connections, and has a lease that ends what it passes unless this
// process renews it.
func TestKernelTablePeersLimitAndLease(t *testing.T) {
	k, nl := testKernel(t)
	if err := k.SetAddress(netip.MustParseAddr("10.97.0.1")); err != nil {
		t.Fatal(err)
	}
	if err := k.SetPeers([]Peer{peer(3, "192.0.2.3:41820"), peer(2, "192.0.2.2:41820")}); err != nil {
		t.Fatal(err)
	}
	spec := nl.tables[TableName]
	want := []netip.Addr{netip.MustParseAddr("10.96.0.2"), netip.MustParseAddr("10.96.0.3")}
	if !slices.Equal(spec.Peers, want) {
		t.Fatalf("table peers %v, want %v", spec.Peers, want)
	}
	if spec.PerSourceLimit != perSourceConns {
		t.Fatalf("per-source limit %d", spec.PerSourceLimit)
	}
	if left := time.Until(spec.Expires); left < DefaultLease-2*time.Second || left > DefaultLease {
		t.Fatalf("lease ends in %v, want about %v", left, DefaultLease)
	}
	// A peer that leaves leaves the table's set too.
	if err := k.SetPeers([]Peer{peer(2, "192.0.2.2:41820")}); err != nil {
		t.Fatal(err)
	}
	if got := nl.tables[TableName].Peers; !slices.Equal(got, want[:1]) {
		t.Fatalf("table peers after a peer left: %v", got)
	}
	// The same peers again: the table is left as it is.
	applies := nl.applies
	if err := k.SetPeers([]Peer{peer(2, "192.0.2.2:41820")}); err != nil {
		t.Fatal(err)
	}
	if nl.applies != applies {
		t.Fatal("an unchanged peer set installed the table again")
	}
}

// The lease is renewed in place, one element of the table, so the
// per-source connection counts stay; when that fails the table is
// installed again whole.
func TestKernelLeaseRenewal(t *testing.T) {
	k, nl := testKernel(t)
	if err := k.SetAddress(netip.MustParseAddr("10.97.0.1")); err != nil {
		t.Fatal(err)
	}
	applies := nl.applies
	k.checkTable()
	if nl.called("RenewLease") != 0 || nl.applies != applies {
		t.Fatal("a fresh lease was renewed")
	}

	// Most of the lease has gone.
	k.fmu.Lock()
	old := time.Now().Add(DefaultLease / 2).Truncate(time.Second)
	k.leaseUntil = old
	spec := nl.tables[TableName]
	spec.Expires = old
	nl.tables[TableName] = spec
	k.applied.Expires = old
	k.fmu.Unlock()
	k.checkTable()
	if nl.called("RenewLease") != 1 || nl.applies != applies {
		t.Fatalf("renewal: %d renewals, %d applies", nl.called("RenewLease"), nl.applies-applies)
	}
	if left := time.Until(nl.tables[TableName].Expires); left < DefaultLease-2*time.Second {
		t.Fatalf("after the renewal the lease ends in %v", left)
	}
	// The renewal's own commit is recognised: nothing more to do.
	k.checkTable()
	if nl.called("RenewLease") != 1 || nl.applies != applies {
		t.Fatal("the table was touched again after a renewal")
	}

	// The clock was set back a day: the lease would last a day.
	k.fmu.Lock()
	far := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	k.leaseUntil, k.applied.Expires = far, far
	spec = nl.tables[TableName]
	spec.Expires = far
	nl.tables[TableName] = spec
	k.fmu.Unlock()
	k.checkTable()
	if left := time.Until(nl.tables[TableName].Expires); left > DefaultLease {
		t.Fatalf("a lease a day long was kept: %v", left)
	}

	// Renewal refused: the table is installed again with a fresh lease.
	k.fmu.Lock()
	k.leaseUntil = time.Now().Add(time.Minute)
	k.applied.Expires = k.leaseUntil
	k.fmu.Unlock()
	nl.fail["RenewLease"] = errors.New("no such element")
	k.checkTable()
	if nl.applies != applies+1 {
		t.Fatalf("a failed renewal was not followed by installing the table (%d applies)", nl.applies-applies)
	}
	if left := time.Until(nl.tables[TableName].Expires); left < DefaultLease-2*time.Second {
		t.Fatalf("after installing the table again the lease ends in %v", left)
	}
}

// Options.Lease below zero: no lease. And a kernel that refuses the limit
// or the lease still gets the rest of the table.
func TestKernelNoLeaseAndOldKernel(t *testing.T) {
	nl := newFakeNL()
	k, err := newKernel(nl, Options{Interface: "subspace0", Port: 41820, Log: quiet(), Lease: -1})
	if err != nil {
		t.Fatal(err)
	}
	if exp := nl.tables[TableName].Expires; !exp.IsZero() {
		t.Fatalf("lease %v with leases off", exp)
	}
	k.Close()

	nl = newFakeNL()
	nl.oldKernel = true
	k, err = newKernel(nl, Options{Interface: "subspace0", Port: 41820, Log: quiet()})
	if err != nil {
		t.Fatalf("an old kernel got no table at all: %v", err)
	}
	if err := k.SetAddress(netip.MustParseAddr("10.97.0.1")); err != nil {
		t.Fatal(err)
	}
	spec, ok := nl.tables[TableName]
	if !ok || spec.PerSourceLimit != 0 || !spec.Expires.IsZero() || len(spec.Local) != 1 {
		t.Fatalf("table on an old kernel: %+v", spec)
	}
	if err := k.GuardErr(); err != nil {
		t.Fatal(err)
	}
	k.Close()
}

// Both Linux datapaths put an unreachable route beneath each mesh range,
// once, which outlives the interface: Close leaves it.
func TestBackstopRoutes(t *testing.T) {
	ranges := []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12"), netip.MustParsePrefix("fd00:96::/48")}
	check := func(name string, nl *fakeNL) {
		t.Helper()
		if len(nl.backstops) != 2 {
			t.Fatalf("%s: backstops %v", name, nl.backstops)
		}
		for i, r := range nl.backstops {
			if r.Dst != ranges[i] || r.Metric != backstopMetric {
				t.Errorf("%s: backstop %+v", name, r)
			}
		}
	}
	k, nl := testKernel(t)
	if err := k.SetMeshRanges(ranges); err != nil {
		t.Fatal(err)
	}
	if err := k.SetMeshRanges(ranges); err != nil {
		t.Fatal(err)
	}
	k.Close()
	check("kernel", nl)
	// Taken down on purpose: they go.
	k, nl = testKernel(t)
	if err := k.SetMeshRanges(ranges); err != nil {
		t.Fatal(err)
	}
	if err := RemoveBackstops(k); err != nil || len(nl.backstops) != 0 {
		t.Fatalf("after RemoveBackstops: %v (%v)", nl.backstops, err)
	}
	k.Close()

	// A backstop that can't be added is no route error, and is tried
	// again with the next list.
	nl = newFakeNL()
	ln := &linuxNet{nl: nl, guard: true, log: quiet()}
	var r routes
	nl.fail["AddUnreachableRoute"] = errors.New("refused")
	r.backstop(ln, ranges, quiet())
	if len(nl.backstops) != 0 || len(r.stops) != 0 {
		t.Fatal("a refused backstop was recorded")
	}
	delete(nl.fail, "AddUnreachableRoute")
	r.backstop(ln, ranges, quiet())
	r.backstop(ln, ranges, quiet())
	check("userspace", nl)
	if len(r.failures()) != 0 {
		t.Fatalf("route failures: %v", r.failures())
	}
}

// The Linux userspace datapath's guard (a table that keeps the mesh
// address off the other interfaces) is looked at again like the kernel
// datapath's table: after a flushed ruleset it is installed again, and
// while it can't be, GuardErr says so (round 8: it stayed gone, and
// status went on saying it was in place).
func TestUserspaceGuardRestored(t *testing.T) {
	nl := newFakeNL()
	ln := &linuxNet{nl: nl, guard: true, log: quiet()}
	if err := ln.setAddress("subspace0", netip.MustParseAddr("10.97.0.1")); err != nil {
		t.Fatal(err)
	}
	if _, ok := nl.tables[TableName]; !ok || ln.guardErr() != nil {
		t.Fatal("guard not installed")
	}
	applies := nl.applies
	ln.checkGuard()
	if nl.applies != applies {
		t.Fatal("an unchanged guard was installed again")
	}

	// An external flush.
	delete(nl.tables, TableName)
	nl.gen++
	if err := ln.guardErr(); err != nil {
		t.Fatalf("guard after a flush: %v", err)
	}
	if spec, ok := nl.tables[TableName]; !ok || !spec.GuardOnly || spec.Local[0] != netip.MustParseAddr("10.97.0.1") {
		t.Fatalf("the guard was not installed again: %+v", spec)
	}
	if ln.restored != 1 {
		t.Fatalf("restored %d", ln.restored)
	}

	// Flushed, and it can't be put back: status says so.
	delete(nl.tables, TableName)
	nl.gen++
	nl.fail["ApplyTable"] = errors.New("nf_tables gone")
	if err := ln.guardErr(); err == nil {
		t.Fatal("GuardErr reports the guard in place while it is gone")
	}
	delete(nl.fail, "ApplyTable")
	if err := ln.guardErr(); err != nil {
		t.Fatalf("GuardErr after the guard was installed again: %v", err)
	}
	ln.close("subspace0")
	if _, ok := nl.tables[TableName]; ok {
		t.Fatal("close left the guard")
	}
}

// The guard watch runs on its own, puts a flushed guard back, and ends
// with close.
func TestUserspaceGuardWatch(t *testing.T) {
	tableCheckEvery = 5 * time.Millisecond
	defer func() { tableCheckEvery = 0 }()
	nl := &lockedNL{fakeNL: newFakeNL()}
	ln := &linuxNet{nl: nl, guard: true, log: quiet()}
	if err := ln.setAddress("subspace0", netip.MustParseAddr("10.97.0.1")); err != nil {
		t.Fatal(err)
	}
	nl.do(func(f *fakeNL) { delete(f.tables, TableName); f.gen++ })
	deadline := time.Now().Add(5 * time.Second)
	for {
		back := false
		nl.do(func(f *fakeNL) { _, back = f.tables[TableName] })
		if back {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the watch did not install the guard again")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ln.close("subspace0")
	n := 0
	nl.do(func(f *fakeNL) { n = f.called("Generation") })
	time.Sleep(30 * time.Millisecond)
	nl.do(func(f *fakeNL) {
		if f.called("Generation") != n {
			t.Error("the watch went on after close")
		}
	})
}

// lockedNL is fakeNL made safe for the watch goroutine.
type lockedNL struct {
	mu sync.Mutex
	*fakeNL
}

func (l *lockedNL) do(f func(*fakeNL)) {
	l.lock()
	defer l.unlock()
	f(l.fakeNL)
}

func (l *lockedNL) lock()   { l.mu.Lock() }
func (l *lockedNL) unlock() { l.mu.Unlock() }

func (l *lockedNL) AddAddress(n string, p netip.Prefix) error {
	l.lock()
	defer l.unlock()
	return l.fakeNL.AddAddress(n, p)
}
func (l *lockedNL) ApplyTable(n string, s netlink.TableSpec) error {
	l.lock()
	defer l.unlock()
	return l.fakeNL.ApplyTable(n, s)
}
func (l *lockedNL) ApplyExitTable(n string, s netlink.ExitSpec) error {
	l.lock()
	defer l.unlock()
	return l.fakeNL.ApplyExitTable(n, s)
}
func (l *lockedNL) DeleteTable(n string) error {
	l.lock()
	defer l.unlock()
	return l.fakeNL.DeleteTable(n)
}
func (l *lockedNL) Generation() (uint32, error) {
	l.lock()
	defer l.unlock()
	return l.fakeNL.Generation()
}
func (l *lockedNL) Links() ([]netlink.Link, error) {
	l.lock()
	defer l.unlock()
	return l.fakeNL.Links()
}

func (l *lockedNL) Tables() ([]string, error) {
	l.lock()
	defer l.unlock()
	return l.fakeNL.Tables()
}
func (l *lockedNL) Close() error {
	l.lock()
	defer l.unlock()
	return l.fakeNL.Close()
}
