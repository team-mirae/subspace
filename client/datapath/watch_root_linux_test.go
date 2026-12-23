// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/netlink"
	"github.com/team-mirae/subspace/core/wireguard"
)

// The watch against the running kernel, in a privileged container
// (testdata/docker.sh sets DATAPATH_ROOT=1). The intervals it would look at
// by itself are an hour, so what is seen here was announced.
func TestRootTablesRestoredWhenTold(t *testing.T) {
	if os.Getenv("DATAPATH_ROOT") != "1" {
		t.Skip("set DATAPATH_ROOT=1 to run against the kernel (needs root)")
	}
	tableCheckEvery, exitCheckEvery = time.Hour, time.Hour
	defer func() { tableCheckEvery, exitCheckEvery = 0, 250*time.Millisecond }()
	nl, err := netlink.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer nl.Close()
	present := func(name string) bool {
		names, err := nl.Tables()
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(names, name)
	}
	// flush removes every table and returns how long name was gone.
	flush := func(name string) time.Duration {
		t.Helper()
		if out, err := exec.Command("nft", "flush", "ruleset").CombinedOutput(); err != nil {
			t.Fatalf("nft flush ruleset: %v: %s", err, out)
		}
		start := time.Now()
		for !present(name) {
			if time.Since(start) > 5*time.Second {
				t.Fatalf("table %s is not back", name)
			}
		}
		return time.Since(start)
	}
	open := func(userspace bool) Datapath {
		t.Helper()
		priv, err := wireguard.GeneratePrivateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		dp, err := Open(Options{Interface: "dpwatch0", Port: 41899, Private: priv, ForceUserspace: userspace, Log: quiet()})
		if err != nil {
			t.Fatal(err)
		}
		if err := dp.SetAddress(netip.MustParseAddr("10.97.0.1")); err != nil {
			dp.Close()
			t.Fatal(err)
		}
		return dp
	}
	t.Run("kernel", func(t *testing.T) {
		dp := open(false)
		defer dp.Close()
		if dp.Kind() != "kernel" {
			t.Fatalf("%s datapath", dp.Kind())
		}
		t.Logf("the policy table was back %v after the flush", flush(TableName))
		k := dp.(*kernel)
		waitFor(t, "the restore is counted", func() bool { return k.TableRestored() == 1 })
		// Flushed again right after, as by a firewall that is restarted.
		t.Logf("after a second flush it was back %v later", flush(TableName))
		waitFor(t, "the second restore is counted", func() bool { return k.TableRestored() == 2 })
		// A lease the clock ran past: the kernel says that the clock jumped.
		k.fmu.Lock()
		past := time.Now().Add(-time.Hour).Truncate(time.Second)
		if err := nl.RenewLease(TableName, k.leaseUntil, past); err != nil {
			t.Fatal(err)
		}
		k.leaseUntil = past
		k.appliedGen, err = nl.Generation()
		k.fmu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		jump(t)
		waitFor(t, "the lease is renewed", func() bool {
			k.fmu.Lock()
			defer k.fmu.Unlock()
			return time.Until(k.leaseUntil) > DefaultLease-time.Minute
		})
	})
	t.Run("userspace exit node", func(t *testing.T) {
		dp := open(true)
		defer dp.Close()
		u := dp.(*userspace)
		if err := u.SetExitClients([]netip.Addr{netip.MustParseAddr("10.97.0.2")}, []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}); err != nil {
			t.Fatal(err)
		}
		t.Logf("the exit table was back %v after the flush", flush(ExitTableName))
		t.Logf("after a second flush it was back %v later", flush(ExitTableName))
		if !present(TableName) {
			t.Fatal("the guard is not back")
		}
		waitFor(t, "forwarding again", func() bool { return u.ExitErr() == nil })
	})
}

// The guard's set of the host's own bridges against the running kernel: a
// bridge with a container's link on it is in the set as soon as there is
// one, and out of it as soon as a way out of the host is made a port of it.
// The intervals the watch would look at by itself are an hour.
func TestRootHostBridgesFollowedWhenTold(t *testing.T) {
	if os.Getenv("DATAPATH_ROOT") != "1" {
		t.Skip("set DATAPATH_ROOT=1 to run against the kernel (needs root)")
	}
	every, backstop := bridgeCheckEvery, tableBackstop
	tableCheckEvery, tableBackstop, bridgeCheckEvery = time.Hour, time.Hour, 200*time.Millisecond
	defer func() { tableCheckEvery, tableBackstop, bridgeCheckEvery = 0, backstop, every }()
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	drop := func() {
		exec.Command("ip", "link", "del", "dpbr0").Run()
		exec.Command("ip", "link", "del", "dpveth0").Run()
	}
	drop()
	defer drop()
	for _, userspace := range []bool{false, true} {
		priv, err := wireguard.GeneratePrivateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		dp, err := Open(Options{Interface: "dpwatch0", Port: 41899, Private: priv, ForceUserspace: userspace, Log: quiet()})
		if err != nil {
			t.Fatal(err)
		}
		defer dp.Close()
		if err := dp.SetAddress(netip.MustParseAddr("10.97.0.1")); err != nil {
			t.Fatal(err)
		}
		inSet := func() bool {
			out, err := exec.Command("nft", "list", "set", "inet", TableName, "hostbridges").CombinedOutput()
			if err != nil {
				t.Fatalf("nft list set: %v: %s", err, out)
			}
			return strings.Contains(string(out), "dpbr0")
		}
		// follows waits for the set to have the bridge or not, with nothing
		// asking the datapath.
		follows := func(what string, want bool) {
			t.Helper()
			start := time.Now()
			waitFor(t, what, func() bool { return inSet() == want })
			t.Logf("%s datapath, %s: %v", dp.Kind(), what, time.Since(start).Round(time.Millisecond))
		}
		ip("link", "add", "dpbr0", "type", "bridge")
		ip("link", "add", "dpveth0", "type", "veth", "peer", "name", "dpveth1")
		if inSet() {
			t.Fatal("a bridge without ports is in the set")
		}
		ip("link", "set", "dpveth0", "master", "dpbr0")
		follows("a container's link on the bridge", true)
		ip("link", "add", "link", "dpveth1", "name", "dpvlan0", "type", "vlan", "id", "7")
		ip("link", "set", "dpvlan0", "master", "dpbr0")
		follows("a VLAN on the bridge", false)
		ip("link", "del", "dpvlan0")
		follows("the VLAN gone", true)
		drop()
		follows("the bridge gone", false)
		dp.Close()
	}
}

// jump sets the wall clock forward by one nanosecond, which the kernel
// announces like any other jump.
func jump(t *testing.T) {
	t.Helper()
	const adjSetOffset, adjNano = 0x100, 0x2000
	if _, err := syscall.Adjtimex(&syscall.Timex{Modes: adjSetOffset | adjNano, Time: syscall.Timeval{Usec: 1}}); err != nil {
		t.Skipf("setting the clock: %v", err)
	}
}

// The kernel's word on the clock: a jump is told, each of them, nothing
// else is, and the channel closes with done.
func TestRootClockChanges(t *testing.T) {
	if os.Getenv("DATAPATH_ROOT") != "1" {
		t.Skip("set DATAPATH_ROOT=1 to run against the kernel (needs root)")
	}
	done := make(chan struct{})
	changes, err := systemClockChanges(done)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		select {
		case <-changes:
			t.Log("the clock jumped by itself")
		case <-time.After(100 * time.Millisecond):
		}
		jump(t)
		select {
		case _, ok := <-changes:
			if !ok {
				t.Fatal("the channel is closed")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a jump was not told")
		}
	}
	close(done)
	select {
	case _, ok := <-changes:
		for ok {
			_, ok = <-changes
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the channel is open after done")
	}
}

// What holds a node to its exit across a stop, in the kernel: the table that a
// clean stop leaves and the one that a killed daemon left both end within a
// minute, by the lease read back from the kernel, and what gives up the exit
// removes the table.
func TestRootExitGuardAcrossStops(t *testing.T) {
	if os.Getenv("DATAPATH_ROOT") != "1" {
		t.Skip("set DATAPATH_ROOT=1 to run against the kernel (needs root)")
	}
	nl, err := netlink.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer nl.Close()
	hold := func() Datapath {
		t.Helper()
		priv, err := wireguard.GeneratePrivateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		dp, err := Open(Options{Interface: "dpguard0", Port: 41899, Private: priv, ForceUserspace: true, Log: quiet()})
		if err != nil {
			t.Fatal(err)
		}
		if warn, err := dp.(*userspace).SetExitRoute(true); err != nil || warn != nil {
			dp.Close()
			t.Fatalf("the exit's routes and guard: %v, %v", warn, err)
		}
		return dp
	}
	ends := func(what string, least, most time.Duration) {
		t.Helper()
		end, err := nl.LeaseEnd(OutGuardTableName)
		if left := time.Until(end); err != nil || left < least || left > most {
			t.Fatalf("%s: the table ends in %s (%v), want %s to %s", what, left, err, least, most)
		}
	}

	dp := hold()
	ends("in use", outGuardLease-time.Minute, outGuardLease)
	if !dp.(*userspace).LeaveExitGuard() {
		t.Fatal("nothing was left")
	}
	dp.Close()
	ends("stopped", outGuardStay-15*time.Second, outGuardStay)
	if done, err := RemoveLeftovers(nil, true); err != nil || len(done) != 0 {
		t.Fatalf("cleaning up after a clean stop: %v, %v", done, err)
	}
	ends("cleaned up after", outGuardStay-15*time.Second, outGuardStay)

	// The next daemon takes the table over, and is killed: as good as gone is
	// this one, which has no mesh address and so doesn't look after its
	// tables.
	dp = hold()
	ends("taken over", outGuardLease-time.Minute, outGuardLease)
	if _, err := RemoveLeftovers(nil, true); err != nil {
		t.Fatal(err)
	}
	ends("killed", outGuardStay-15*time.Second, outGuardStay)
	if err := DropExitGuard(); err != nil {
		t.Fatal(err)
	}
	if end, err := nl.LeaseEnd(OutGuardTableName); err == nil {
		t.Fatalf("the exit is off and its table is there until %v", end)
	}
	dp.Close()
}
