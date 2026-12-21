// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// The ssh loop reconciles when something happened: at the start, when the
// map or the setting changed, when sshd exited, and at the time the manager
// names. Between those it does nothing: no ticker.
func TestSSHLoopActsOnEvents(t *testing.T) {
	_, ts := enrolledSession(t)
	ts.apply(testMap(1))
	<-ts.sshPoke // (the apply's: the loop's first pass does that work)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ts.sshLoop(ctx)
	runs := func() uint64 { return ts.sshRuns.Load() }
	eventually(t, 5*time.Second, "the first reconcile", func() bool {
		n, w := ts.ssh.reconciles()
		return n == 1 && w.On && w.Addr == testAddr
	})
	// The manager names no time (the fake's zero): nothing more happens.
	never(t, 300*time.Millisecond, "the ssh loop reconciled with nothing new", func() bool { return runs() > 1 })

	// sshd exited by itself: now.
	ts.ssh.exited <- struct{}{}
	eventually(t, 5*time.Second, "a reconcile when sshd exited", func() bool { return runs() == 2 })
	// A change of the map or the setting: now.
	poke(ts.sshPoke)
	eventually(t, 5*time.Second, "a reconcile when poked", func() bool { return runs() == 3 })
	never(t, 200*time.Millisecond, "the ssh loop reconciled again with nothing new", func() bool { return runs() > 3 })

	// The manager names a time (a retry, the certificate's renewal): then,
	// not before.
	ts.ssh.mu.Lock()
	ts.ssh.next = time.Now().Add(1500 * time.Millisecond)
	ts.ssh.mu.Unlock()
	poke(ts.sshPoke) // (the loop reads the time after a pass)
	eventually(t, 5*time.Second, "the pass that reads the time", func() bool { return runs() == 4 })
	named := time.Now()
	ts.ssh.mu.Lock()
	ts.ssh.next = time.Time{}
	ts.ssh.mu.Unlock()
	never(t, time.Second, "the ssh loop reconciled before the time the manager named", func() bool { return runs() > 4 })
	eventually(t, 5*time.Second, "a reconcile at the time the manager named", func() bool { return runs() == 5 })
	if d := time.Since(named); d < 1300*time.Millisecond {
		t.Fatalf("reconciled %v after a time 1.5 s ahead was named", d)
	}
	never(t, 300*time.Millisecond, "the ssh loop went on reconciling after that time", func() bool { return runs() > 5 })
}

// The managed sshd is not started while the mesh address can be reached
// from the machine's other networks, and status says why: on Linux when the
// nftables guard is missing, on macOS when IP forwarding is on (finding
// #62; macOS used to only say so and run sshd). The operator can accept
// that (ssh server unguarded): then sshd runs, and status still shows the
// guard.
func TestSSHNeedsGuardedAddress(t *testing.T) {
	forwarding := errors.New("the mesh address is reachable from other interfaces: IPv4 forwarding is on (net.inet.ip.forwarding=1: Internet Sharing, or a virtual machine's shared network)")
	for _, c := range []struct {
		name      string
		guard     error
		unguarded bool // the operator ran ssh server unguarded
	}{
		{"linux", errors.New("the mesh address is reachable from other interfaces: no nftables guard: operation not supported"), false},
		{"darwin", forwarding, false},
		{"accepted", forwarding, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			guard := c.guard
			d, ts := enrolledSession(t)
			if !ts.sshNeedsGuard {
				t.Fatal("a session doesn't need the guard for its sshd")
			}
			ts.open(d)
			d.mu.Lock()
			d.startLocked()
			d.mu.Unlock()
			if c.unguarded {
				if _, err := d.SetSSHServer(true, true); err != nil {
					t.Fatal(err)
				}
			}
			ts.dp.mu.Lock()
			ts.dp.guard = guard
			ts.dp.mu.Unlock()
			ts.apply(testMap(1))
			ctx := context.Background()
			ts.reconcileSSH(ctx)
			n, w := ts.ssh.reconciles()
			st := d.Status()
			if st.GuardError != guard.Error() {
				t.Fatalf("status guard error %q, want %q", st.GuardError, guard)
			}
			if !c.unguarded {
				if n == 0 || w.On {
					t.Fatalf("sshd wanted on (%+v) with the address unguarded", w)
				}
				if st.SSHServer.State != "error" || !strings.Contains(st.SSHServer.Error, "not started: "+guard.Error()) || !strings.Contains(st.SSHServer.Error, "ssh server unguarded") {
					t.Fatalf("status of the ssh server: %+v, want an error that says why it is not started and how to run it anyway", st.SSHServer)
				}
			} else {
				if n == 0 || !w.On {
					t.Fatalf("sshd not wanted on (%+v): the operator accepted the unguarded address", w)
				}
				if st.SSHServer.State != "running" || st.SSHServer.Error != "" {
					t.Fatalf("status of the ssh server: %+v, want it running", st.SSHServer)
				}
			}

			// The guard in place: sshd runs, and nothing is said.
			ts.dp.mu.Lock()
			ts.dp.guard = nil
			ts.dp.mu.Unlock()
			ts.reconcileSSH(ctx)
			if _, w := ts.ssh.reconciles(); !w.On {
				t.Fatalf("sshd not wanted on (%+v) with the address guarded", w)
			}
			if st := d.Status(); st.GuardError != "" || st.SSHServer.State != "running" || st.SSHServer.Error != "" {
				t.Fatalf("status with the guard in place: guard %q, ssh server %+v", st.GuardError, st.SSHServer)
			}

			// Gone again while sshd runs: stopped, unless accepted.
			ts.dp.mu.Lock()
			ts.dp.guard = guard
			ts.dp.mu.Unlock()
			ts.reconcileSSH(ctx)
			if _, w := ts.ssh.reconciles(); w.On != c.unguarded {
				t.Fatalf("with the guard gone, sshd wanted on = %v", w.On)
			}

			// ssh server on takes the acceptance back.
			if _, err := d.SetSSHServer(true, false); err != nil {
				t.Fatal(err)
			}
			ts.reconcileSSH(ctx)
			if _, w := ts.ssh.reconciles(); w.On {
				t.Fatalf("sshd wanted on (%+v) unguarded after ssh server on", w)
			}

			// Turned off by the operator, it is not being refused: status
			// says off, and still shows the guard.
			if _, err := d.SetSSHServer(false, false); err != nil {
				t.Fatal(err)
			}
			ts.reconcileSSH(ctx)
			if st := d.Status(); st.SSHServer.State != "off" || st.SSHServer.Error != "" || st.GuardError == "" {
				t.Fatalf("status with the ssh server turned off: guard %q, ssh server %+v", st.GuardError, st.SSHServer)
			}
		})
	}
}

// Forwarding turned on or off (macOS), a policy table removed and put
// back (Linux): nothing pokes the ssh loop for that, so it watches the
// guard itself, and reconciles when it changes.
func TestSSHLoopWatchesTheGuard(t *testing.T) {
	old := guardPoll
	guardPoll = 20 * time.Millisecond
	t.Cleanup(func() { guardPoll = old })
	d, ts := enrolledSession(t)
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	ts.apply(testMap(1))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ts.sshLoop(ctx)
	wantOn := func(on bool, what string) {
		eventually(t, 5*time.Second, what, func() bool {
			_, w := ts.ssh.reconciles()
			return w.On == on
		})
	}
	wantOn(true, "sshd on with the address guarded")
	ts.dp.mu.Lock()
	ts.dp.guard = errors.New("the mesh address is reachable from other interfaces: IPv4 forwarding is on")
	ts.dp.mu.Unlock()
	wantOn(false, "sshd stopped once forwarding was turned on")
	ts.dp.mu.Lock()
	ts.dp.guard = nil
	ts.dp.mu.Unlock()
	wantOn(true, "sshd started again once forwarding was turned off")
}

// tellingDP is a datapath that says when its guard changed.
type tellingDP struct {
	*fakeDP
	changes chan struct{}
}

func (d *tellingDP) GuardChanges() <-chan struct{} { return d.changes }

// setGuard changes the guard and tells, as a datapath does.
func (d *tellingDP) setGuard(err error) {
	d.mu.Lock()
	d.guard = err
	d.mu.Unlock()
	poke(d.changes)
}

// A datapath that says when its guard changed is not asked in between: sshd
// stops when it says that the guard is lost and starts when it is back. A
// change before anyone listened is seen as well.
func TestSSHLoopToldOfTheGuard(t *testing.T) {
	old := guardPoll
	guardPoll = time.Millisecond // (what it would be asked at if it couldn't tell)
	t.Cleanup(func() { guardPoll = old })
	d, ts := enrolledSession(t)
	dp := &tellingDP{fakeDP: ts.dp, changes: make(chan struct{}, 1)}
	ts.session.dp = dp
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	ts.apply(testMap(1))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ts.sshLoop(ctx)
	wantOn := func(on bool, what string) {
		t.Helper()
		eventually(t, 5*time.Second, what, func() bool {
			_, w := ts.ssh.reconciles()
			return w.On == on
		})
	}
	wantOn(true, "sshd on with the address guarded")
	runs := ts.sshRuns.Load()
	dp.mu.Lock()
	dp.guard = errors.New("lost, and not told yet")
	dp.mu.Unlock()
	never(t, 100*time.Millisecond, "the ssh loop reconciled although the datapath said nothing", func() bool { return ts.sshRuns.Load() > runs })
	poke(dp.changes)
	wantOn(false, "sshd stopped once the guard was lost")
	dp.setGuard(nil)
	wantOn(true, "sshd started again once the guard was back")

	// Lost between the caller's look and the watch's first.
	dp.setGuard(errors.New("lost"))
	wantOn(false, "sshd stopped")
	for len(ts.sshPoke) > 0 {
		<-ts.sshPoke
	}
	ts2 := &session{dp: &tellingDP{fakeDP: ts.dp, changes: make(chan struct{}, 1)}, sshNeedsGuard: true, sshPoke: make(chan struct{}, 1)}
	go ts2.watchGuard(ctx, true)
	select {
	case <-ts2.sshPoke:
	case <-time.After(5 * time.Second):
		t.Fatal("a guard lost before the watch began was not seen")
	}
}
