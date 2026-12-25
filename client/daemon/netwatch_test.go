// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeNet stands in for the kernel and the clock under a session's network
// watch: a test announces changes, says where the machine is, and puts it
// to sleep.
type fakeNet struct {
	events chan struct{}
	mu     sync.Mutex
	where  string
	slept  time.Duration        // how far the wall clock is ahead of the monotonic one
	looks  map[uint64]time.Time // the last look, by the number of kicks before it
}

// watched gives ts a network watch on fake pieces with short waits, and
// starts it. It returns once the watch has taken its first look.
func watched(t *testing.T, ts *testSession, times netTimes) *fakeNet {
	t.Helper()
	n := &fakeNet{events: make(chan struct{}, 16), where: "home", looks: map[uint64]time.Time{}}
	first := make(chan struct{})
	var once sync.Once
	ts.netTimes = times
	ts.netEvents = func(<-chan struct{}) <-chan struct{} { return n.events }
	ts.netSig = func() string {
		n.mu.Lock()
		defer n.mu.Unlock()
		once.Do(func() { close(first) })
		return n.where
	}
	ts.netNow = func() time.Time {
		n.mu.Lock()
		defer n.mu.Unlock()
		now := wallMoved(time.Now(), n.slept)
		n.looks[ts.kicks.Load()] = now
		return now
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go ts.watchNetwork(ctx)
	<-first
	return n
}

// kickedAt is when kick number k was made: at the last look before it. (A test
// sees a kick later than that, by 100 ms on a slow machine.)
func (n *fakeNet) kickedAt(k uint64) time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.looks[k-1]
}

func (n *fakeNet) moveTo(where string) {
	n.mu.Lock()
	n.where = where
	n.mu.Unlock()
}

func (n *fakeNet) sleep(d time.Duration) {
	n.mu.Lock()
	n.slept += d
	n.mu.Unlock()
}

// A change of the machine's addresses kicks the session, once per change:
// not what the kernel announces while the addresses stay as they are, not
// each announcement of a burst, and not more often than every kickGap.
func TestNetworkChangeKicks(t *testing.T) {
	_, ts := enrolledSession(t)
	const settle, most, gap = 30 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond
	n := watched(t, ts, netTimes{check: time.Hour, settle: settle, settleMost: most, wake: 10 * time.Second, gap: gap})
	kicks := func() uint64 { return ts.kicks.Load() }

	// Announcements with the addresses as they were (a neighbour, a route
	// of the tunnel's own): looked at, nothing more.
	for range 5 {
		n.events <- struct{}{}
		time.Sleep(5 * time.Millisecond)
	}
	never(t, 10*settle, "the session was kicked with its addresses unchanged", func() bool { return kicks() > 0 })

	// Another network, announced as a burst: one kick, once it is quiet.
	n.moveTo("office")
	for range 8 {
		n.events <- struct{}{}
		time.Sleep(5 * time.Millisecond)
	}
	eventually(t, 5*time.Second, "a kick after the change", func() bool { return kicks() == 1 })
	never(t, 5*settle, "a second kick for the same change", func() bool { return kicks() > 1 })

	// Back again at once: kicked for it, but not before kickGap is over.
	n.moveTo("home")
	n.events <- struct{}{}
	eventually(t, 5*time.Second, "a kick after the second change", func() bool { return kicks() == 2 })
	if d := n.kickedAt(2).Sub(n.kickedAt(1)); d < gap {
		t.Fatalf("two kicks %v apart, want at least %v", d, gap)
	}

	// Announcements that never stop are looked at all the same.
	time.Sleep(gap)
	n.moveTo("train")
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case n.events <- struct{}{}:
				time.Sleep(settle / 3)
			}
		}
	}()
	eventually(t, 5*time.Second, "a kick while the kernel keeps announcing", func() bool { return kicks() == 3 })
	close(stop)
}

// Where the kernel can't be asked, or stops announcing, the addresses are
// compared on a timer.
func TestNetworkChangeFoundByTimer(t *testing.T) {
	for _, how := range []string{"no announcements", "announcements end"} {
		t.Run(how, func(t *testing.T) {
			_, ts := enrolledSession(t)
			n := watched(t, ts, netTimes{check: 50 * time.Millisecond, settle: 10 * time.Millisecond, settleMost: 50 * time.Millisecond, wake: 10 * time.Second, gap: time.Millisecond})
			if how == "announcements end" {
				close(n.events)
			}
			never(t, 200*time.Millisecond, "kicked with nothing changed", func() bool { return ts.kicks.Load() > 0 })
			n.moveTo("office")
			eventually(t, 5*time.Second, "a kick after the change", func() bool { return ts.kicks.Load() == 1 })
			never(t, 200*time.Millisecond, "kicked again with nothing changed", func() bool { return ts.kicks.Load() > 1 })
		})
	}
}

// A sleep shows as a wall clock that ran ahead of the monotonic one, and
// kicks the session; a short one doesn't, and neither does a wall clock
// that was set back.
func TestWakeFromSleepKicks(t *testing.T) {
	needWallMoved(t)
	now := time.Now()
	for d, want := range map[time.Duration]time.Duration{0: 0, 30 * time.Second: 30 * time.Second, 8 * time.Hour: 8 * time.Hour, -time.Hour: -time.Hour} {
		later := wallMoved(now.Add(2*time.Second), d)
		if got := sleptBetween(now, later); got != want {
			t.Errorf("two readings 2 s apart with the wall clock moved by %v: slept %v, want %v", d, got, want)
		}
	}

	_, ts := enrolledSession(t)
	n := watched(t, ts, netTimes{check: 40 * time.Millisecond, settle: 10 * time.Millisecond, settleMost: 50 * time.Millisecond, wake: 10 * time.Second, gap: time.Millisecond})
	never(t, 200*time.Millisecond, "kicked with no sleep", func() bool { return ts.kicks.Load() > 0 })
	n.sleep(3 * time.Second) // a nap: nothing was lost
	never(t, 200*time.Millisecond, "kicked for a sleep of 3 s", func() bool { return ts.kicks.Load() > 0 })
	n.sleep(-time.Hour) // the clock was set back
	never(t, 200*time.Millisecond, "kicked for a clock set back", func() bool { return ts.kicks.Load() > 0 })
	n.sleep(8 * time.Hour)
	eventually(t, 5*time.Second, "a kick after the sleep", func() bool { return ts.kicks.Load() == 1 })
	never(t, 200*time.Millisecond, "kicked twice for one sleep", func() bool { return ts.kicks.Load() > 1 })
	// The kernel's announcement at wake finds it at once, without the timer.
	_, ts = enrolledSession(t)
	n = watched(t, ts, netTimes{check: time.Hour, settle: 10 * time.Millisecond, settleMost: 50 * time.Millisecond, wake: 10 * time.Second, gap: time.Millisecond})
	n.sleep(20 * time.Minute)
	never(t, 100*time.Millisecond, "kicked with no look due", func() bool { return ts.kicks.Load() > 0 })
	n.events <- struct{}{}
	eventually(t, 5*time.Second, "a kick at the first announcement after the sleep", func() bool { return ts.kicks.Load() == 1 })
}

// What a kick does: a control client with connections of its own and a sync
// now, the map applied again, the PQ exchanges and the path search started
// over, WireGuard sessions that outlived their time ended, and the loops
// that wait for a time of the wall clock woken.
func TestKick(t *testing.T) {
	_, ts := enrolledSession(t)
	if err := ts.newClient(); err != nil {
		t.Fatal(err)
	}
	peer := testPeer(t, "a", "10.96.0.1")
	peer.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:41820")}
	ts.apply(testMap(1, peer))
	for _, ch := range []chan struct{}{ts.resync, ts.maintPoke, ts.sshPoke, ts.pathPoke} {
		select {
		case <-ch:
		default:
		}
	}
	// A renewal that had failed and backed off.
	ts.mu.Lock()
	ts.renewTries, ts.renewRetryAt = 5, time.Now().Add(time.Hour)
	ts.mu.Unlock()
	before, applied := ts.currentClient(), ts.dp.called("peers")
	// Behind NAT now, where it had a public address: the peer, which may
	// open connections here, gets a keepalive.
	var natted atomic.Bool
	ts.behindNAT = natted.Load
	m := testMap(2, peer)
	m.Inbound = append(m.Inbound, mayOpen(peer))
	ts.apply(m)
	if p, _ := ts.dp.peer(wgKey(peer)); p.Keepalive != 0 {
		t.Fatalf("keepalive %v with a public address", p.Keepalive)
	}
	applied = ts.dp.called("peers")
	natted.Store(true)

	ts.kick("test")
	if ts.kicks.Load() != 1 {
		t.Fatal("the kick wasn't counted")
	}
	if ts.currentClient() == before {
		t.Error("the control client is the one from before the kick: its connections may lead nowhere")
	}
	for name, ch := range map[string]chan struct{}{"the sync loop": ts.resync, "the maintenance loop": ts.maintPoke, "the ssh loop": ts.sshPoke, "the path loop": ts.pathPoke} {
		select {
		case <-ch:
		default:
			t.Errorf("%s wasn't woken", name)
		}
	}
	if ts.dp.called("peers") != applied+1 {
		t.Error("the map wasn't applied again")
	}
	// (The path loop looks closely for a while, as after traffic: the
	// relays come back in the next moments.)
	if !ts.links.traffic.Load() {
		t.Error("the path loop wasn't told to look closely after the kick")
	}
	if p, _ := ts.dp.peer(wgKey(peer)); p.Keepalive != natKeepalive {
		t.Errorf("keepalive %v after the kick behind NAT, want %v", p.Keepalive, natKeepalive)
	}
	ts.pq.mu.Lock()
	pqKicks := ts.pq.kicks
	ts.pq.mu.Unlock()
	if pqKicks != 1 || ts.dp.called("stale") != 1 {
		t.Errorf("PQ exchanges kicked %d times, stale sessions dropped %d times; want once each", pqKicks, ts.dp.called("stale"))
	}
	ts.mu.Lock()
	tries, retry := ts.renewTries, ts.renewRetryAt
	ts.mu.Unlock()
	if tries != 0 || !retry.IsZero() {
		t.Errorf("the renewal's backoff is still in place after the kick (%d tries, next at %v)", tries, retry)
	}

	// A session that is over is left alone.
	ts.cancel()
	ts.kick("test")
	if ts.kicks.Load() != 1 || ts.dp.called("stale") != 1 {
		t.Error("a session that is over was kicked")
	}
}

// A lease that ran out while the machine slept ends at the kick: the node
// fails closed when it wakes, not when the maintenance loop's timer, which
// slept too, has run down.
func TestKickEndsALeaseTheSleepOutlasted(t *testing.T) {
	_, ts := enrolledSession(t)
	if err := ts.newClient(); err != nil {
		t.Fatal(err)
	}
	peer := testPeer(t, "a", "10.96.0.1")
	m := testMap(1, peer)
	ts.apply(m)
	if n := len(ts.dp.peerKeys()); n != 1 {
		t.Fatalf("%d peers configured", n)
	}
	// The lease ended an hour ago by the wall clock (as after a sleep: the
	// map is the same, the time is another).
	m.LeaseExpires = time.Now().Add(-time.Hour)
	ts.kick("test")
	if n := len(ts.dp.peerKeys()); n != 0 {
		t.Fatalf("%d peers still configured after a kick with the lease over", n)
	}
	ts.mu.Lock()
	lapsed := ts.lapsed
	ts.mu.Unlock()
	if !lapsed {
		t.Fatal("the session doesn't know its lease is over")
	}
}

// Nothing is applied once a session is over: what close takes away (the DNS
// hook above all) is not put back by a map or a retry that comes late.
func TestNothingAppliedAfterClose(t *testing.T) {
	_, ts := enrolledSession(t)
	withStub(t, ts)
	ts.apply(testMap(1))
	installs, _ := ts.hook.installed()
	peers := ts.dp.called("peers")
	ts.cancel() // as close does first
	m := testMap(2, testPeer(t, "a", "10.96.0.1"))
	m.MeshDomain = "other.example"
	ts.apply(m)
	ts.reapply()
	ts.hook.mu.Lock()
	ts.hook.broken = true
	ts.hook.mu.Unlock()
	ts.checkDNS(false)
	if n, _ := ts.hook.installed(); n != installs {
		t.Fatalf("the DNS hook was installed %d times after the session ended", n-installs)
	}
	if ts.dp.called("peers") != peers {
		t.Fatal("peers were configured after the session ended")
	}
}

// The kernel's announcements can be asked for and let go of again, without
// leaving anything behind. (Nothing is changed on this machine: the socket
// is only read.)
func TestNetEventsOpenAndClose(t *testing.T) {
	done := make(chan struct{})
	ch := netEvents(done)
	if ch == nil {
		t.Skip("no announcements of network changes to be had here")
	}
	close(done)
	deadline := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("the announcements didn't end when asked to")
		}
	}
}
