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

// On Linux the managed sshd is not started while the mesh address can be
// reached from the machine's other networks, and status says why; on macOS
// status says so and sshd runs (finding #62).
func TestSSHNeedsGuardedAddress(t *testing.T) {
	guard := errors.New("the mesh address is reachable from other interfaces: no nftables guard: operation not supported")
	for _, c := range []struct {
		os        string
		needGuard bool
	}{{"linux", true}, {"darwin", false}} {
		t.Run(c.os, func(t *testing.T) {
			d, ts := enrolledSession(t)
			ts.sshNeedsGuard = c.needGuard
			ts.open(d)
			d.mu.Lock()
			d.startLocked()
			d.mu.Unlock()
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
			if c.needGuard {
				if n != 1 || w.On {
					t.Fatalf("sshd wanted on (%+v) with the address unguarded", w)
				}
				if st.SSHServer.State != "error" || !strings.Contains(st.SSHServer.Error, "not started: "+guard.Error()) {
					t.Fatalf("status of the ssh server: %+v, want an error that says why it is not started", st.SSHServer)
				}
			} else {
				if n != 1 || !w.On {
					t.Fatalf("sshd not wanted on (%+v): the guard is only shown on this system", w)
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

			// Gone again while sshd runs: stopped where it is needed.
			ts.dp.mu.Lock()
			ts.dp.guard = guard
			ts.dp.mu.Unlock()
			ts.reconcileSSH(ctx)
			if _, w := ts.ssh.reconciles(); w.On == c.needGuard {
				t.Fatalf("with the guard gone, sshd wanted on = %v", w.On)
			}

			// Turned off by the operator, it is not being refused: status
			// says off, and still shows the guard.
			if _, err := d.SetSSHServer(false); err != nil {
				t.Fatal(err)
			}
			ts.reconcileSSH(ctx)
			if st := d.Status(); st.SSHServer.State != "off" || st.SSHServer.Error != "" || st.GuardError == "" {
				t.Fatalf("status with the ssh server turned off: guard %q, ssh server %+v", st.GuardError, st.SSHServer)
			}
		})
	}
}
