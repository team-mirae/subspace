// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"strings"
	"testing"
	"time"
	"unsafe"
)

// wallMoved returns t as the two clocks would read had the wall clock been
// moved by d (whole seconds, either way) just before: the wall reading d
// off, the monotonic reading where it was. That is a clock set by hand or
// by a time source (d below zero: set back), or a sleep (d above zero: the
// monotonic clock stops during one). Only the OS sets the two apart;
// time.Time has no call for it, so the wall reading is changed in place. A
// time.Time from time.Now keeps it in its first word, seconds above bit 30.
// needWallMoved checks that this still holds.
func wallMoved(t time.Time, d time.Duration) time.Time {
	(*struct {
		wall uint64
		ext  int64
		loc  *time.Location
	})(unsafe.Pointer(&t)).wall += uint64(int64(d/time.Second)) << 30
	return t
}

// needWallMoved skips a test that moves the wall clock if wallMoved doesn't
// do what it says with this Go's time.Time.
func needWallMoved(t *testing.T) {
	t.Helper()
	now := time.Now()
	for _, d := range []time.Duration{time.Second, -time.Hour, 26 * time.Hour} {
		m := wallMoved(now, d)
		if m.Sub(now) != 0 || m.Round(0).Sub(now.Round(0)) != d || m.UnixNano()-now.UnixNano() != int64(d) {
			t.Skip("time.Time is not laid out as wallMoved assumes: no way to move the wall clock alone")
		}
	}
}

func shortApplyRetry(ts *testSession, first, most, closed time.Duration) {
	ts.applyTimes = applyTimes{first, most, closed}
}

// A step of an apply that fails is shown and tried again from the
// maintenance loop until it works; it used to wait for the next map
// (finding #112).
func TestFailedApplyIsRetried(t *testing.T) {
	d, ts := enrolledSession(t)
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	shortApplyRetry(ts, 10*time.Millisecond, 40*time.Millisecond, 20*time.Millisecond)
	go ts.maintain(ts.ctx)

	peer := testPeer(t, "db", "10.96.0.9")
	ts.dp.setFail("peers", errTest)
	ts.dp.setFail("inbound", errTest)
	ts.apply(testMap(1, peer))
	st := d.Status()
	if !strings.Contains(st.Error, "configuring the peers") || !strings.Contains(st.Error, "configuring the filter") || !strings.Contains(st.Error, errTest.Error()) {
		t.Fatalf("status error %q doesn't say which steps failed and why", st.Error)
	}
	eventually(t, 5*time.Second, "the failed steps were tried again, more than once", func() bool { return ts.dp.called("peers") >= 4 && ts.dp.called("inbound") >= 4 })
	if n := len(ts.dp.peerKeys()); n != 0 {
		t.Fatalf("%d peers configured while configuring them fails", n)
	}

	ts.dp.setFail("peers", nil)
	ts.dp.setFail("inbound", nil)
	eventually(t, 5*time.Second, "the map was applied once the steps worked", func() bool { return len(ts.dp.peerKeys()) == 1 && d.Status().Error == "" })
	// And then it is left alone.
	n := ts.dp.called("peers")
	never(t, 200*time.Millisecond, "the map was applied again after it had been applied in full", func() bool { return ts.dp.called("peers") != n })
}

// The apply that fails closed is retried until the peers are gone.
func TestFailedClosedApplyIsRetried(t *testing.T) {
	d, ts := enrolledSession(t)
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	shortApplyRetry(ts, 10*time.Millisecond, time.Hour, 30*time.Millisecond)
	go ts.maintain(ts.ctx)

	m := testMap(1, testPeer(t, "db", "10.96.0.9"), testPeer(t, "web", "10.96.0.10"))
	m.LeaseExpires = time.Now().Add(150 * time.Millisecond).Round(0)
	ts.apply(m)
	if n := len(ts.dp.peerKeys()); n != 2 {
		t.Fatalf("%d peers configured from a live map, want 2", n)
	}
	// The lease runs out while the datapath refuses every change.
	ts.dp.setFail("peers", errTest)
	before := ts.dp.called("peers")
	eventually(t, 5*time.Second, "removing the peers was tried again and again after the lease ran out", func() bool { return ts.dp.called("peers") >= before+5 })
	if st := d.Status(); !strings.Contains(st.Error, "configuring the peers") {
		t.Fatalf("status error %q while the peers of a lapsed map can't be removed", st.Error)
	}
	ts.dp.setFail("peers", nil)
	eventually(t, 5*time.Second, "the peers were removed once the datapath took the change", func() bool { return len(ts.dp.peerKeys()) == 0 })
	eventually(t, 5*time.Second, "the status error cleared", func() bool { return d.Status().Error == "" })
}

// The lease is over when either clock says so (finding #126): a wall clock
// set back must not keep the peers of a lapsed map, and a sleep, during
// which the monotonic clock stands still, must not either.
func TestLeaseEndsByEitherClock(t *testing.T) {
	needWallMoved(t)
	_, ts := enrolledSession(t)
	m := testMap(1, testPeer(t, "db", "10.96.0.9"))
	m.LeaseExpires = time.Now().Add(time.Second).Round(0)
	ts.apply(m)
	valid := func(now time.Time) bool {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		return ts.leaseValidLocked(now)
	}
	now := time.Now()
	if !valid(now) {
		t.Fatal("the lease of a map that just arrived is over")
	}
	// A sleep: the wall clock is past the lease's end, the monotonic one
	// hasn't moved.
	if valid(wallMoved(now, 2*time.Second)) {
		t.Error("the lease is still valid after a sleep past its end")
	}
	// The wall clock set back an hour while the lease runs out.
	time.Sleep(1100 * time.Millisecond)
	back := wallMoved(time.Now(), -time.Hour)
	if back.After(m.LeaseExpires) {
		t.Fatal("the test's clock was not set back")
	}
	if valid(back) {
		t.Error("the lease is still valid by a wall clock that was set back, a second after it ran out")
	}
	// The maintenance pass at that moment removes the peers.
	if next := ts.maintainOnce(ts.ctx, back); len(ts.dp.peerKeys()) != 0 {
		t.Errorf("a maintenance pass with the wall clock set back left %d peers of a lapsed map (next pass %v)", len(ts.dp.peerKeys()), next)
	}
	// And only once: the closed map is in place.
	n := ts.dp.called("peers")
	ts.maintainOnce(ts.ctx, back)
	if ts.dp.called("peers") != n {
		t.Error("the lapsed map was closed twice")
	}
}

// A map that arrives while the lease check is under way is not replaced by
// the closed form of the one before it.
func TestExpireLeaseKeepsNewerMap(t *testing.T) {
	_, ts := enrolledSession(t)
	old := testMap(1, testPeer(t, "db", "10.96.0.9"))
	old.LeaseExpires = time.Now().Add(-time.Second).Round(0)
	ts.apply(old) // applied closed: its lease is over
	if n := len(ts.dp.peerKeys()); n != 0 {
		t.Fatalf("%d peers from a map whose lease is over", n)
	}
	ts.apply(testMap(2, testPeer(t, "db", "10.96.0.9")))
	if ts.expireLease(time.Now()) || len(ts.dp.peerKeys()) != 1 {
		t.Fatalf("a live map was closed by the lease check (%d peers left)", len(ts.dp.peerKeys()))
	}
}

// The maintenance loop sleeps until something is due: the lease's end, a
// retry, the certificate's renewal.
func TestMaintainWakesWhenDue(t *testing.T) {
	d, ts := enrolledSession(t)
	now := time.Now()
	// Nothing held but the certificate (7 days): its renewal, three days
	// before its end.
	d.mu.Lock()
	leaf, _ := d.st.Leaf()
	d.mu.Unlock()
	if next := ts.maintainOnce(ts.ctx, now); !next.Equal(leaf.NotAfter.Add(-renewBefore)) {
		t.Fatalf("with only a certificate, the next pass is at %v, want its renewal at %v", next, leaf.NotAfter.Add(-renewBefore))
	}
	// A live map: the lease's end comes first.
	m := testMap(1)
	ts.apply(m)
	if next := ts.maintainOnce(ts.ctx, time.Now()); next.Sub(m.LeaseExpires).Abs() > 50*time.Millisecond {
		t.Fatalf("with a live map, the next pass is at %v, want the lease's end %v", next, m.LeaseExpires)
	}
	// A failed apply: its retry comes first.
	ts.dp.setFail("ranges", errTest)
	ts.reapply()
	ts.mu.Lock()
	retry := ts.applyRetryAt
	ts.mu.Unlock()
	if next := ts.maintainOnce(ts.ctx, time.Now()); retry.IsZero() || !next.Equal(retry) {
		t.Fatalf("with a failed apply, the next pass is at %v, want the retry at %v", next, retry)
	}
	ts.dp.setFail("ranges", nil)
	ts.reapply()

	// The loop itself: a pass when it starts, one for the map, and then
	// none for as long as nothing is due.
	go ts.maintain(ts.ctx)
	eventually(t, 5*time.Second, "the maintenance loop ran", func() bool { return ts.maintRuns.Load() >= 1 })
	ts.apply(testMap(2))
	time.Sleep(300 * time.Millisecond)
	if n := ts.maintRuns.Load(); n > 3 {
		t.Fatalf("the maintenance loop made %d passes in 300 ms with nothing due for an hour", n)
	}
}

// A renewal that fails is tried again after a wait that doubles, not every
// 30 seconds for ever (findings G9).
func TestRenewalRetriesBackOff(t *testing.T) {
	d := testDaemon(t)
	pki := newMeshPKI(t)
	// A certificate at the end of its life, and a coordinator that isn't
	// there.
	pki.enroll(d, "https://127.0.0.1:1", "laptop", time.Now().Add(time.Minute))
	ts := newTestSession(t, d)
	if err := ts.newClient(); err != nil {
		t.Fatal(err)
	}
	ts.renewTimes = renewTimes{first: 40 * time.Millisecond, most: 100 * time.Millisecond}
	tries := func() (int, time.Time) {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		return ts.renewTries, ts.renewRetryAt
	}
	var waits []time.Duration
	for i := range 4 {
		before := time.Now()
		next := ts.maintainOnce(ts.ctx, before)
		n, at := tries()
		if n != i+1 {
			t.Fatalf("after %d passes with the renewal due: %d tries", i+1, n)
		}
		if !next.Equal(at) {
			t.Fatalf("the next pass is at %v, want the renewal's next try at %v", next, at)
		}
		waits = append(waits, at.Sub(before).Round(10*time.Millisecond))
		// A pass before the retry is due asks for nothing.
		ts.maintainOnce(ts.ctx, time.Now())
		if n2, _ := tries(); n2 != n {
			t.Fatalf("the renewal was tried again %v before its retry was due", time.Until(at))
		}
		time.Sleep(time.Until(at) + 5*time.Millisecond)
	}
	for i, want := range []time.Duration{40 * time.Millisecond, 80 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond} {
		if waits[i] < want || waits[i] > want+60*time.Millisecond {
			t.Errorf("wait %d before the next try: %v, want about %v (all: %v)", i+1, waits[i], want, waits)
		}
	}
	ts.mu.Lock()
	msg := ts.errLocked()
	ts.mu.Unlock()
	if !strings.Contains(msg, "certificate renewal") {
		t.Errorf("session error %q doesn't say the renewal fails", msg)
	}
}
