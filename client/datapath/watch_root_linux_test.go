// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"net/netip"
	"os"
	"os/exec"
	"slices"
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
		if !present(TableName) {
			t.Fatal("the guard is not back")
		}
		waitFor(t, "forwarding again", func() bool { return u.ExitErr() == nil })
	})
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
	changes := systemClockChanges(done)
	if changes == nil {
		t.Fatal("no word on the clock")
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
