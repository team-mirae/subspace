// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/control"
	"github.com/team-mirae/subspace/client/state"
)

// week is a node certificate's life.
const week = 7 * 24 * time.Hour

// The sync loop follows the coordinator's map: the one it has when the
// node asks, and each one after it.
func TestSyncFollowsMaps(t *testing.T) {
	tc := newTestCoord(t)
	d, ts, serial := coordSession(t, tc, time.Now().Add(week))
	db := testPeer(t, "db", "10.96.0.9")
	tc.setMap(testMap(1, db))
	go ts.syncLoop(ts.ctx)
	eventually(t, 5*time.Second, "the first map was applied", func() bool { return len(ts.dp.peerKeys()) == 1 })
	tc.setMap(testMap(2, db, testPeer(t, "web", "10.96.0.10")))
	eventually(t, 5*time.Second, "the next map was applied", func() bool { return len(ts.dp.peerKeys()) == 2 })
	if st := d.Status(); st.MapVersion != 2 || st.Error != "" {
		t.Fatalf("status: map v%d, error %q", st.MapVersion, st.Error)
	}
	// The map is on disk, for the next start.
	saved, err := state.Load(d.cfg.StateDir)
	if err != nil || saved.NetMap == nil {
		t.Fatalf("no map in the saved state: %v", err)
	}
	if m, err := saved.NetMap.Verify(tc.pki.pub); err != nil || m.Version != 2 {
		t.Fatalf("saved map: %v, %v", m, err)
	}
	syncs, _ := tc.calls()
	if len(syncs) != 3 {
		t.Fatalf("%d syncs for two maps and the wait for a third, want 3", len(syncs))
	}
	for i, want := range []uint64{0, 1, 2} {
		if c := syncs[i]; c.req.KnownVersion != want || c.serial != serial || c.req.WGPort != 41820 || c.req.PQPort != 41821 || c.req.Datapath != "userspace" {
			t.Errorf("sync %d: known version %d (want %d), serial %s, request %+v", i+1, c.req.KnownVersion, want, c.serial, c.req)
		}
	}
}

// A coordinator that refuses the node's certificate doesn't end the sync
// loop (finding #93): the node fails closed, says what to do, asks again
// less and less often, and is back as soon as the certificate is taken.
func TestSyncSurvivesRefusal(t *testing.T) {
	tc := newTestCoord(t)
	d, ts, serial := coordSession(t, tc, time.Now().Add(week))
	tc.setMap(testMap(1, testPeer(t, "db", "10.96.0.9")))
	go ts.syncLoop(ts.ctx)
	eventually(t, 5*time.Second, "the map was applied", func() bool { return len(ts.dp.peerKeys()) == 1 })

	// The certificate is no longer on record: a restore from a backup, a
	// renewal whose answer was lost.
	tc.setCert(serial, certRefused)
	tc.setMap(testMap(2, testPeer(t, "db", "10.96.0.9"), testPeer(t, "web", "10.96.0.10"))) // ends the long-poll under way
	eventually(t, 5*time.Second, "the node failed closed", func() bool { return len(ts.dp.peerKeys()) == 0 && d.Status().Error != "" })
	if st := d.Status(); st.MeshIP != testAddr.String() {
		t.Errorf("failed closed, the node's address is %q, want it kept (%v)", st.MeshIP, testAddr)
	}
	st := d.Status()
	for _, want := range []string{"refuses this node's certificate", "hyperspace node delete", "subspace logout"} {
		if !strings.Contains(st.Error, want) {
			t.Errorf("status error %q doesn't say %q", st.Error, want)
		}
	}
	if strings.Contains(st.Error, "run subspace up again") {
		t.Errorf("status error %q still says to run subspace up again, which does nothing on an enrolled node", st.Error)
	}
	// It keeps asking, with waits that grow: 50, 100, 200, 200 ms here.
	n := tc.syncCount()
	eventually(t, 5*time.Second, "the node asked again after being refused", func() bool { return tc.syncCount() >= n+4 })
	syncs, _ := tc.calls()
	var gaps []time.Duration
	for i := n; i < len(syncs); i++ {
		gaps = append(gaps, syncs[i].at.Sub(syncs[i-1].at))
	}
	for i := 1; i < len(gaps) && i < 3; i++ {
		if gaps[i] < gaps[i-1] {
			t.Errorf("waits between refused syncs %v: not growing", gaps)
		}
	}
	if gaps[0] < 40*time.Millisecond {
		t.Errorf("the first sync after a refusal came after %v, want the long wait", gaps[0])
	}

	// Put right on the coordinator: the node is back without a restart.
	tc.setCert(serial, certGood)
	tc.setMap(testMap(3, testPeer(t, "db", "10.96.0.9")))
	eventually(t, 5*time.Second, "the node came back once its certificate was taken again", func() bool {
		return len(ts.dp.peerKeys()) == 1 && d.Status().Error == ""
	})
}

// 409 means renew, then ask again: the sync loop gets the new certificate,
// saves it, and syncs with it.
func TestSyncRenewsWhenTold(t *testing.T) {
	tc := newTestCoord(t)
	d, ts, serial := coordSession(t, tc, time.Now().Add(week))
	tc.setCert(serial, certRenewOnly) // the node was renamed, or its certificate superseded
	tc.setMap(testMap(1, testPeer(t, "db", "10.96.0.9")))
	go ts.syncLoop(ts.ctx)
	eventually(t, 5*time.Second, "the map was applied after a renewal", func() bool { return len(ts.dp.peerKeys()) == 1 })
	syncs, renews := tc.calls()
	if len(renews) != 1 || renews[0] != serial {
		t.Fatalf("renewals asked with %v, want one with the first certificate %s", renews, serial)
	}
	now := stateSerial(t, d)
	if now == serial {
		t.Fatal("the state still holds the certificate that was good for renewing only")
	}
	if last := syncs[len(syncs)-1]; last.serial != now {
		t.Fatalf("the sync after the renewal came with certificate %s, want the renewed one %s", last.serial, now)
	}
	saved, err := state.Load(d.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := saved.Leaf(); err != nil || c.SerialNumber.Text(16) != now {
		t.Fatalf("the renewed certificate is not in the saved state: %v", err)
	}
	if st := d.Status(); st.Error != "" {
		t.Fatalf("status error after a renewal that worked: %q", st.Error)
	}
}

// A renewal that is due by the clock, with a coordinator from before
// v0.5.8, which retires the old certificate the moment it issues the new
// one: the long-poll under way is ended first, no sync goes out with the
// old certificate afterwards, and the new one is on disk before it is used.
func TestRenewalEndsLongPollAndSavesFirst(t *testing.T) {
	tc := newTestCoord(t)
	tc.strict = true
	// A certificate in the last days of its life.
	d, ts, serial := coordSession(t, tc, time.Now().Add(24*time.Hour))
	var mu sync.Mutex
	var unsaved []string
	tc.onSync = func(_ int, call syncCall) *answer {
		// A certificate is in use: is it the one on disk?
		saved, err := state.Load(d.cfg.StateDir)
		if err == nil {
			if c, err := saved.Leaf(); err == nil && c.SerialNumber.Text(16) != call.serial && call.serial != serial {
				mu.Lock()
				unsaved = append(unsaved, call.serial)
				mu.Unlock()
			}
		}
		return nil
	}
	tc.setMap(testMap(1, testPeer(t, "db", "10.96.0.9")))
	go ts.syncLoop(ts.ctx)
	eventually(t, 5*time.Second, "the map was applied", func() bool { return len(ts.dp.peerKeys()) == 1 })
	eventually(t, 5*time.Second, "the long-poll for the next map is under way", func() bool { return tc.syncCount() == 2 })

	go ts.maintain(ts.ctx) // finds the renewal due
	eventually(t, 5*time.Second, "the certificate was renewed", func() bool { return stateSerial(t, d) != serial })
	renewed := stateSerial(t, d)
	eventually(t, 5*time.Second, "a sync came with the renewed certificate", func() bool {
		syncs, _ := tc.calls()
		return syncs[len(syncs)-1].serial == renewed
	})
	time.Sleep(100 * time.Millisecond)
	syncs, renews := tc.calls()
	if len(renews) != 1 {
		t.Fatalf("%d renewals, want 1", len(renews))
	}
	// Every sync after the long-poll that was under way has the new
	// certificate; none was refused.
	for i, c := range syncs[2:] {
		if c.serial != renewed {
			t.Errorf("sync %d after the renewal came with certificate %s, want %s", i+1, c.serial, renewed)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(unsaved) != 0 {
		t.Errorf("certificates %v were used before they were on disk", unsaved)
	}
	if st := d.Status(); st.Error != "" || len(ts.dp.peerKeys()) != 1 {
		t.Fatalf("after the renewal: status error %q, %d peers", st.Error, len(ts.dp.peerKeys()))
	}
}

// Two loops ask for a renewal; one renewal is made.
func TestOneRenewalAtATime(t *testing.T) {
	tc := newTestCoord(t)
	tc.strict = true
	d, ts, serial := coordSession(t, tc, time.Now().Add(24*time.Hour))
	hold := make(chan struct{})
	tc.onRenew = func(int, string) *answer {
		<-hold // every caller is waiting by the time the first is answered
		return nil
	}
	first := ts.currentClient()
	errs := make(chan error, 8)
	for range 4 {
		go func() { errs <- ts.renew(ts.ctx, first) }() // calls that were answered 409
		go func() { errs <- ts.renew(ts.ctx, nil) }()   // the maintenance loop
	}
	time.Sleep(100 * time.Millisecond)
	close(hold)
	for range 8 {
		if err := <-errs; err != nil {
			t.Errorf("renew: %v", err)
		}
	}
	_, renews := tc.calls()
	if len(renews) != 1 || renews[0] != serial {
		t.Fatalf("renewals asked with %v, want one, with %s", renews, serial)
	}
	// The certificate in the state is the one the coordinator takes.
	tc.mu.Lock()
	good := tc.certs[stateSerial(t, d)] == certGood
	tc.mu.Unlock()
	if !good {
		t.Fatal("the state holds a certificate the coordinator has retired")
	}
}

// A call that is answered 409 is made again after a renewal; one that is
// answered 401 is not.
func TestCallRenewsOn409(t *testing.T) {
	tc := newTestCoord(t)
	_, ts, serial := coordSession(t, tc, time.Now().Add(week))
	tc.setCert(serial, certRenewOnly)
	err := ts.call(context.Background(), func(c *control.Client) error {
		_, err := c.GateConfig(context.Background())
		return err
	})
	// (The test coordinator has no gate configuration: 403 is its answer to
	// a certificate it takes.)
	var he *control.HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusForbidden {
		t.Fatalf("call after a 409: %v, want the answer to the renewed certificate (403)", err)
	}
	_, renews := tc.calls()
	if len(renews) != 1 {
		t.Fatalf("%d renewals for a call that was told to renew, want 1", len(renews))
	}

	tc.setCert(stateSerial(t, ts.d), certRefused)
	err = ts.call(context.Background(), func(c *control.Client) error {
		_, err := c.GateConfig(context.Background())
		return err
	})
	if !errors.As(err, &he) || he.Status != http.StatusUnauthorized {
		t.Fatalf("call with a refused certificate: %v, want 401", err)
	}
	if _, renews := tc.calls(); len(renews) != 1 {
		t.Fatalf("a refused call was followed by a renewal (%d in all)", len(renews))
	}
}

// A coordinator that answers "no change" at once is not asked in a loop
// (finding #126).
func TestSyncDoesNotSpin(t *testing.T) {
	tc := newTestCoord(t)
	tc.hold = 0 // 204 at once, every time
	_, ts, _ := coordSession(t, tc, time.Now().Add(week))
	tc.setMap(testMap(1))
	go ts.syncLoop(ts.ctx)
	time.Sleep(700 * time.Millisecond)
	// One for the map, then 204s after waits of 20, 40, 80, 80, ... ms.
	if n := tc.syncCount(); n > 14 || n < 4 {
		t.Fatalf("%d syncs in 700 ms against a coordinator that answers at once, want about ten", n)
	}
	syncs, _ := tc.calls()
	for i := 2; i < len(syncs); i++ {
		if gap := syncs[i].at.Sub(syncs[i-1].at); gap < 15*time.Millisecond {
			t.Fatalf("sync %d came %v after the one before it", i+1, gap)
		}
	}

	// A coordinator that holds the request is asked again as soon as it
	// answers.
	tc2 := newTestCoord(t)
	tc2.hold = 150 * time.Millisecond
	_, ts2, _ := coordSession(t, tc2, time.Now().Add(week))
	tc2.setMap(testMap(1))
	go ts2.syncLoop(ts2.ctx)
	eventually(t, 5*time.Second, "four long-polls went by", func() bool { return tc2.syncCount() >= 5 })
	syncs, _ = tc2.calls()
	for i := 2; i < 5; i++ {
		if gap := syncs[i].at.Sub(syncs[i-1].at); gap > 400*time.Millisecond {
			t.Fatalf("long-poll %d started %v after the one before it, want right after its answer (150 ms)", i+1, gap)
		}
	}
}

// A sync that fails is tried again; a resync asked for meanwhile is not
// held up by the wait.
func TestSyncRetriesAndResyncs(t *testing.T) {
	tc := newTestCoord(t)
	_, ts, _ := coordSession(t, tc, time.Now().Add(week))
	ts.syncTimes.retryMin, ts.syncTimes.retryMax = time.Hour, time.Hour
	fail := true
	var mu sync.Mutex
	tc.onSync = func(int, syncCall) *answer {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			return apiError(http.StatusInternalServerError, "store unavailable")
		}
		return nil
	}
	tc.setMap(testMap(1, testPeer(t, "db", "10.96.0.9")))
	go ts.syncLoop(ts.ctx)
	eventually(t, 5*time.Second, "the failed sync shows in the session's error", func() bool {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		return strings.Contains(ts.err, "store unavailable")
	})
	never(t, 100*time.Millisecond, "a failed sync was repeated before its wait was over", func() bool { return tc.syncCount() > 1 })
	mu.Lock()
	fail = false
	mu.Unlock()
	poke(ts.resync) // the network changed, the ssh port did: now
	eventually(t, 5*time.Second, "the resync brought the map", func() bool { return len(ts.dp.peerKeys()) == 1 })

	// And a resync during a long-poll ends it and starts another.
	n := tc.syncCount()
	eventually(t, 5*time.Second, "the long-poll is under way", func() bool { return tc.syncCount() == n+1 })
	poke(ts.resync)
	eventually(t, 5*time.Second, "a resync replaced the long-poll", func() bool { return tc.syncCount() == n+2 })
}
