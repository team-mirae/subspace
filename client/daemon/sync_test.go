// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/control"
	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core/api"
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
	eventually(t, 5*time.Second, "the map was stored", func() bool {
		saved, err := state.Load(d.cfg.StateDir)
		if err != nil || saved.NetMap == nil {
			return false
		}
		m, err := saved.NetMap.Verify(tc.pki.pub)
		return err == nil && m.Version == 2
	})
	eventually(t, 5*time.Second, "the long-poll for the next map is under way", func() bool { return tc.syncCount() == 3 })
	syncs, _ := tc.calls()
	if len(syncs) != 3 {
		t.Fatalf("%d syncs for two maps and the wait for a third, want 3", len(syncs))
	}
	for i, want := range []uint64{0, 1, 2} {
		if c := syncs[i]; c.req.KnownVersion != want || c.serial != serial || c.report.WGPort != 41820 || c.report.PQPort != 41821 || c.report.Datapath != "userspace" {
			t.Errorf("sync %d: known version %d (want %d), serial %s, report %+v", i+1, c.req.KnownVersion, want, c.serial, c.report)
		}
	}
}

// The report goes in full once and by its hash while it is unchanged
// (finding G5), to a coordinator that says it reads hashes; a change of
// the report goes in full again.
func TestSyncReportsByHash(t *testing.T) {
	tc := newTestCoord(t)
	tc.hold = 100 * time.Millisecond
	_, ts, _ := coordSession(t, tc, time.Now().Add(week))
	tc.setMap(testMap(1))
	go ts.syncLoop(ts.ctx)
	eventually(t, 5*time.Second, "five syncs went by", func() bool { return tc.syncCount() >= 5 })
	syncs, _ := tc.calls()
	if syncs[0].byHash || len(syncs[0].req.ReportHash) != 0 || syncs[0].req.WGPort != 41820 {
		t.Fatalf("the first sync didn't carry the report in full: %+v", syncs[0].req)
	}
	for i, c := range syncs[1:5] {
		if !c.byHash || c.req.WGPort != 0 || len(c.req.Endpoints) != 0 || c.report.WGPort != 41820 {
			t.Errorf("sync %d with an unchanged report: by hash %v, request %+v", i+2, c.byHash, c.req)
		}
		if !api.HasCap(c.req.Caps, api.SyncCapKEMHash) || !api.HasCap(c.req.Caps, api.SyncCapReportHash) {
			t.Errorf("sync %d lists capabilities %v, want the key hash and the report hash", i+2, c.req.Caps)
		}
	}
	// The managed sshd comes up: the report is another, and goes in full.
	ts.ssh.mu.Lock()
	ts.ssh.port = 41822
	ts.ssh.mu.Unlock()
	poke(ts.resync)
	eventually(t, 5*time.Second, "the changed report arrived in full", func() bool {
		syncs, _ := tc.calls()
		last := syncs[len(syncs)-1]
		return last.req.SSHPort == 41822 && !last.byHash
	})
	n := tc.syncCount()
	eventually(t, 5*time.Second, "and by its hash after that", func() bool {
		syncs, _ := tc.calls()
		return len(syncs) > n && syncs[len(syncs)-1].byHash && syncs[len(syncs)-1].report.SSHPort == 41822
	})

	// A coordinator from before v0.5.8 lists no capabilities, and would
	// take a bare hash for an empty report: it gets the report every time.
	old := newTestCoord(t)
	old.caps, old.hold = false, 50*time.Millisecond
	_, ts2, _ := coordSession(t, old, time.Now().Add(week))
	old.setMap(testMap(1))
	go ts2.syncLoop(ts2.ctx)
	eventually(t, 5*time.Second, "four syncs went by", func() bool { return old.syncCount() >= 4 })
	syncs, _ = old.calls()
	for i, c := range syncs {
		if len(c.req.ReportHash) != 0 || c.req.WGPort != 41820 {
			t.Fatalf("sync %d to a coordinator that lists no capabilities: %+v, want the report in full", i+1, c.req)
		}
	}
}

// Peers' ML-KEM keys arrive once and are named by their hash afterwards.
// The node completes each map from the keys it keeps, stores them beside
// the map, and asks for the keys when a map names one it doesn't hold,
// without applying or storing that map.
func TestSyncKEMKeysByHash(t *testing.T) {
	tc := newTestCoord(t)
	d, ts, _ := coordSession(t, tc, time.Now().Add(week))
	db, web, extra := testPeer(t, "db", "10.96.0.9"), testPeer(t, "web", "10.96.0.10"), testPeer(t, "new", "10.96.0.11")
	// A coordinator that names extra's key by hash although it never sent
	// it (it lost track, or the node lost its keys).
	tc.sent = func(call syncCall, m *api.NetMap) *api.NetMap {
		if call.req.NeedKEM {
			return m
		}
		for i := range m.Peers {
			if p := &m.Peers[i]; p.NodeID == "new" && len(p.MLKEMStatic) != 0 {
				p.MLKEMHash, p.MLKEMStatic = api.KEMHash(p.MLKEMStatic), nil
			}
		}
		return m
	}
	keysOf := func() map[string][]byte {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		out := map[string][]byte{}
		for _, p := range ts.netmap.Peers {
			out[p.NodeID] = p.MLKEMStatic
		}
		return out
	}
	tc.setMap(testMap(1, db, web))
	go ts.syncLoop(ts.ctx)
	eventually(t, 5*time.Second, "the first map was applied", func() bool { return len(ts.dp.peerKeys()) == 2 })

	// The next map names both keys by hash: completed from the keys kept.
	web2 := web
	web2.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("203.0.113.7:41820")}
	tc.setMap(testMap(2, db, web2))
	// storedMap is the map in the state file (nil: none, or not signed by
	// the coordinator).
	storedMap := func() (*api.NetMap, *state.State) {
		saved, err := state.Load(d.cfg.StateDir)
		if err != nil || saved.NetMap == nil {
			return nil, saved
		}
		m, _ := saved.NetMap.Verify(tc.pki.pub)
		return m, saved
	}
	eventually(t, 5*time.Second, "the second map was applied and stored", func() bool {
		m, _ := storedMap()
		return d.Status().MapVersion == 2 && m != nil && m.Version == 2
	})
	if k := keysOf(); !bytes.Equal(k["db"], db.MLKEMStatic) || !bytes.Equal(k["web"], web.MLKEMStatic) {
		t.Fatal("a map that names keys by hash was applied without the keys this node keeps for them")
	}
	m, saved := storedMap()
	if len(m.Peers[0].MLKEMStatic) != 0 || len(m.Peers[0].MLKEMHash) == 0 {
		t.Fatalf("the stored map is not the signed one, which names keys by hash (peer 1: key of %d bytes, hash of %d)", len(m.Peers[0].MLKEMStatic), len(m.Peers[0].MLKEMHash))
	}
	if !bytes.Equal(saved.KEMKeys["db"], db.MLKEMStatic) || !bytes.Equal(saved.KEMKeys["web"], web.MLKEMStatic) || len(saved.KEMKeys) != 2 {
		t.Fatalf("the keys stored beside the map: %d of them, want db's and web's", len(saved.KEMKeys))
	}

	// A map that names a key this node was never sent.
	tc.setMap(testMap(3, db, extra))
	eventually(t, 5*time.Second, "the map was applied and stored after the keys were asked for", func() bool {
		m, _ := storedMap()
		return d.Status().MapVersion == 3 && m != nil && m.Version == 3
	})
	syncs, _ := tc.calls()
	var asked []api.SyncRequest
	for _, c := range syncs {
		if c.req.NeedKEM {
			asked = append(asked, c.req)
		}
	}
	if len(asked) != 1 || asked[0].KnownVersion != 2 {
		t.Fatalf("after a map with a key it doesn't hold, the node asked for the keys %d times (%+v); want once, naming version 2 as held", len(asked), asked)
	}
	if k := keysOf(); !bytes.Equal(k["new"], extra.MLKEMStatic) || !bytes.Equal(k["db"], db.MLKEMStatic) {
		t.Fatal("the map applied after asking for the keys lacks them")
	}
	_, saved = storedMap()
	if _, gone := saved.KEMKeys["web"]; gone || !bytes.Equal(saved.KEMKeys["new"], extra.MLKEMStatic) {
		t.Fatalf("the keys stored after the peers changed: %d of them, want db's and new's", len(saved.KEMKeys))
	}
	if st := d.Status(); st.Error != "" {
		t.Fatalf("status error %q", st.Error)
	}

	// The next start, from a stored map that names its keys by hash: it is
	// completed from the keys stored beside it.
	stored := testMap(4, db, extra)
	for i := range stored.Peers {
		p := &stored.Peers[i]
		p.MLKEMHash, p.MLKEMStatic = api.KEMHash(p.MLKEMStatic), nil
	}
	d2, err := New(Config{StateDir: d.cfg.StateDir, Log: d.log})
	if err != nil {
		t.Fatal(err)
	}
	ts2 := newTestSession(t, d2) // with the keys of the saved state: db's and new's
	ts2.applyStored(tc.pki.sign(stored))
	if n := len(ts2.dp.peerKeys()); n != 2 {
		t.Fatalf("%d peers from the stored map and keys, want 2", n)
	}
	ts2.mu.Lock()
	for _, p := range ts2.netmap.Peers {
		if len(p.MLKEMStatic) == 0 {
			t.Errorf("peer %s of the stored map has no ML-KEM key", p.NodeID)
		}
	}
	ts2.mu.Unlock()
	if req := ts2.syncRequest(false); req.KnownVersion != 4 {
		t.Fatalf("after a start from the stored map, the sync names version %d, want 4", req.KnownVersion)
	}

	// Without one of the keys (a state file from elsewhere): no peers from
	// it, the node's address kept, and the sync starts from version 0.
	d3, err := New(Config{StateDir: d.cfg.StateDir, Log: d.log})
	if err != nil {
		t.Fatal(err)
	}
	d3.st.KEMKeys = map[string][]byte{"db": db.MLKEMStatic}
	ts3 := newTestSession(t, d3)
	ts3.applyStored(tc.pki.sign(stored))
	if n := len(ts3.dp.peerKeys()); n != 0 {
		t.Fatalf("%d peers from a stored map whose keys are not all stored", n)
	}
	ts3.dp.mu.Lock()
	addr := ts3.dp.addr
	ts3.dp.mu.Unlock()
	if req := ts3.syncRequest(false); req.KnownVersion != 0 || addr != testAddr {
		t.Fatalf("with keys missing at the start: the sync names version %d (want 0), address %v (want %v)", req.KnownVersion, addr, testAddr)
	}
}

// A coordinator that keeps sending maps without the keys, also when asked
// for them, is not asked in a loop, and its map is never applied.
func TestSyncKEMKeysNeverSent(t *testing.T) {
	tc := newTestCoord(t)
	d, ts, _ := coordSession(t, tc, time.Now().Add(week))
	tc.sent = func(_ syncCall, m *api.NetMap) *api.NetMap {
		for i := range m.Peers {
			p := &m.Peers[i]
			if len(p.MLKEMStatic) != 0 {
				p.MLKEMHash, p.MLKEMStatic = api.KEMHash(p.MLKEMStatic), nil
			}
		}
		return m
	}
	tc.setMap(testMap(1, testPeer(t, "db", "10.96.0.9")))
	go ts.syncLoop(ts.ctx)
	eventually(t, 5*time.Second, "the status says the keys are missing", func() bool { return strings.Contains(d.Status().Error, "ML-KEM") })
	time.Sleep(300 * time.Millisecond)
	if n := tc.syncCount(); n > 10 {
		t.Fatalf("%d syncs in a third of a second against a coordinator that never sends the keys", n)
	}
	if n := len(ts.dp.peerKeys()); n != 0 {
		t.Fatalf("%d peers configured from a map without their ML-KEM keys", n)
	}
	if saved, _ := state.Load(d.cfg.StateDir); saved != nil && saved.NetMap != nil {
		t.Fatal("a map without its keys was stored")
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
	for _, want := range []string{"refuses this node's certificate", "master node delete", "subspace logout"} {
		if !strings.Contains(st.Error, want) {
			t.Errorf("status error %q doesn't say %q", st.Error, want)
		}
	}
	if strings.Contains(st.Error, "run subspace up again") {
		t.Errorf("status error %q still says to run subspace up again, which does nothing on an enrolled node", st.Error)
	}
	// It keeps asking, with waits (jittered) from 50 to 200 ms here, that
	// a resync doesn't cut short.
	n := tc.syncCount()
	for range 4 {
		poke(ts.resync)
		time.Sleep(10 * time.Millisecond)
	}
	eventually(t, 5*time.Second, "the node asked again after being refused", func() bool { return tc.syncCount() >= n+4 })
	syncs, _ := tc.calls()
	var gaps []time.Duration
	for i := n; i < len(syncs); i++ {
		gaps = append(gaps, syncs[i].at.Sub(syncs[i-1].at))
	}
	for _, g := range gaps {
		if g < 40*time.Millisecond || g > time.Second {
			t.Errorf("waits between refused syncs %v: want each from 50 to 200 ms", gaps)
			break
		}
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
	// One for the map, then 204s after waits from 20 to 80 ms (jittered).
	if n := tc.syncCount(); n > 30 || n < 4 {
		t.Fatalf("%d syncs in 700 ms against a coordinator that answers at once, want about fifteen", n)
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

// A sync that fails is tried again after its wait, whatever asks for a
// sync meanwhile (round-7 #203); only a change of network ends the wait
// after a sync that got no answer at all.
func TestSyncRetriesAndResyncs(t *testing.T) {
	// The coordinator answered, with an error: waited out.
	tc0 := newTestCoord(t)
	_, ts0, _ := coordSession(t, tc0, time.Now().Add(week))
	ts0.syncTimes.retryMin, ts0.syncTimes.retryMax = time.Hour, time.Hour
	tc0.onSync = func(int, syncCall) *answer { return apiError(http.StatusInternalServerError, "store unavailable") }
	go ts0.syncLoop(ts0.ctx)
	eventually(t, 5*time.Second, "the failed sync shows in the session's error", func() bool {
		ts0.mu.Lock()
		defer ts0.mu.Unlock()
		return strings.Contains(ts0.err, "store unavailable")
	})
	poke(ts0.resync)
	time.Sleep(20 * time.Millisecond)
	ts0.kicks.Add(1) // also a change of network
	poke(ts0.resync)
	never(t, 200*time.Millisecond, "a sync answered 500 was repeated before its wait was over", func() bool { return tc0.syncCount() > 1 })

	// No answer: a resync is no reason to ask again, a change of network
	// is.
	tc := newTestCoord(t)
	_, ts, _ := coordSession(t, tc, time.Now().Add(week))
	ts.syncTimes.retryMin, ts.syncTimes.retryMax = time.Hour, time.Hour
	fail := true
	var mu sync.Mutex
	tc.onSync = func(int, syncCall) *answer {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			return dropAnswer
		}
		return nil
	}
	tc.setMap(testMap(1, testPeer(t, "db", "10.96.0.9")))
	go ts.syncLoop(ts.ctx)
	eventually(t, 5*time.Second, "the failed sync shows in the session's error", func() bool {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		return strings.HasPrefix(ts.err, "sync: ")
	})
	poke(ts.resync) // the ssh port changed, say
	never(t, 200*time.Millisecond, "a failed sync was repeated before its wait was over", func() bool { return tc.syncCount() > 1 })
	mu.Lock()
	fail = false
	mu.Unlock()
	n := tc.syncCount() // before the kick: the long-poll may start before the map is seen below
	ts.kicks.Add(1)     // the network changed (kick): now
	poke(ts.resync)
	eventually(t, 5*time.Second, "the resync after a change of network brought the map", func() bool { return len(ts.dp.peerKeys()) == 1 })

	// And a resync during a long-poll ends it and starts another.
	eventually(t, 5*time.Second, "the long-poll is under way", func() bool { return tc.syncCount() == n+2 })
	poke(ts.resync)
	eventually(t, 5*time.Second, "a resync replaced the long-poll", func() bool { return tc.syncCount() == n+3 })
}
