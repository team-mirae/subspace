// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
)

// silentSetup is a manager registered with relays a (priority 0) and b (10),
// both of which answer over UDP, and quick to ask them whether they are there.
func silentSetup(t *testing.T) (m *Manager, a, b *testRelay, dst Key) {
	ca := newTestCA(t)
	a, b = startTestRelay(t, ca, true), startTestRelay(t, ca, true)
	m = newTestManager(t, ca)
	m.pace.askAfter, m.pace.askEvery = 200*time.Millisecond, 100*time.Millisecond
	dst = Key{1}
	ia, ib := a.info("a"), b.info("b")
	ib.Priority = 10
	m.Update([]api.Relay{ia, ib}, tickets("", time.Now(), time.Now().Add(time.Hour), dst))
	waitFor(t, "both relays", func() bool {
		st := m.States()
		return st[0].Registered && st[0].UDP && st[1].Registered && st[1].UDP
	})
	if us := m.Usable(dst); !slices.Equal(us, []string{"a", "b"}) {
		t.Fatalf("usable: %v, want a, b", us)
	}
	return m, a, b, dst
}

// sending sends a frame through the first choice every 5 ms for d, or until
// stop says so, and returns how long that took.
func sending(m *Manager, dst Key, d time.Duration, stop func(name string) bool) time.Duration {
	start := time.Now()
	for time.Since(start) < d {
		name, _ := m.choose(dst, nil, time.Now())
		if stop(name) {
			break
		}
		m.Send(name, dst, relayproto.ChannelWG, []byte("x"))
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start)
}

func never(string) bool { return false }

// A relay that doesn't answer any more is the last choice, though its stream
// still stands and its registration with it, and the first again once it
// answers.
func TestSilentRelayComesLast(t *testing.T) {
	m, a, _, dst := silentSetup(t)

	// As long as it is there it stays, whoever else says nothing: this peer
	// never answers. What that costs is one question per askAfter.
	before := a.seen(relayproto.TypeBindCheck)
	sending(m, dst, 1100*time.Millisecond, func(name string) bool {
		if name != "a" {
			t.Fatalf("frames go through %q while a answers", name)
		}
		return false
	})
	if n := a.seen(relayproto.TypeBindCheck) - before; n < 2 || n > 6 {
		t.Fatalf("%d BindChecks in 1.1 s of frames without an answer, want about 5", n)
	}

	a.mute.Store(true)
	took := sending(m, dst, 5*time.Second, func(name string) bool { return name == "b" })
	if took > 2*time.Second { // 0.2 s until it is asked, three times 0.1 s
		t.Fatalf("a relay that is gone was the first choice for %v more", took)
	}
	if us := m.Usable(dst); !slices.Equal(us, []string{"b", "a"}) {
		t.Fatalf("usable: %v, want b before the silent a", us)
	}
	if st := m.States()[0]; !st.Registered || st.UDP {
		t.Fatalf("the silent relay: %+v, want it registered and UDP not working", st)
	}

	// The beat goes on asking. A question under way doesn't make it the first
	// choice, an answer does.
	m.get("a").udpTick()
	if us := m.Usable(dst); !slices.Equal(us, []string{"b", "a"}) {
		t.Fatalf("usable: %v while the silent a is asked again, want b, a", us)
	}
	a.mute.Store(false)
	m.get("a").udpTick()
	waitFor(t, "a to be the first choice again", func() bool { return m.Usable(dst)[0] == "a" })
}

// One frame without an answer is enough: a connection that waits for one sends
// less and less, and must not have to wait for its own next frames.
func TestSilentRelayAfterOneFrame(t *testing.T) {
	m, a, _, dst := silentSetup(t)
	for range 2 { // what asks ends with the silence, and begins again
		a.mute.Store(true)
		m.Send("a", dst, relayproto.ChannelWG, []byte("x"))
		waitFor(t, "the silent a to come after b", func() bool { return m.Usable(dst)[0] == "b" })
		a.mute.Store(false)
		m.get("a").udpTick()
		waitFor(t, "a to be the first choice again", func() bool { return m.Usable(dst)[0] == "a" })
	}
}

// A timer asks a relay whether it is there only while a frame waits for
// something from it. It begins with the frame, and ends with the answer, with
// the relay's silence and with its registration.
func TestRelayIsAskedWhileAFrameWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := managerWith(t, "r")
		m.pace = pace{askAfter: askAfter, askEvery: askEvery}
		r, asked, ctr := m.relays["r"], atomic.Int32{}, uint64(0)
		r.bindCheck, r.udpAddr, r.udpOK, r.key = true, ap("192.0.2.10:41900"), time.Now(), make([]byte, 32)
		m.cfg.SendUDP = func(b []byte, _ netip.AddrPort) error {
			if relayproto.Type(b) == relayproto.TypeBindCheck {
				asked.Add(1)
			}
			return nil
		}
		frame := func() { m.Send("r", Key{1}, relayproto.ChannelWG, []byte("x")) }
		answer := func() {
			ctr++
			r.accept(r.key, ctr)
		}
		set := func(f func()) {
			r.mu.Lock()
			defer r.mu.Unlock()
			f()
		}
		after := func(what string, d time.Duration, want int32, running bool) {
			t.Helper()
			time.Sleep(d)
			synctest.Wait()
			set(func() {
				if n := asked.Swap(0); n != want || r.watched != running {
					t.Errorf("%s: %d questions, the timer runs: %v; want %d, %v", what, n, r.watched, want, running)
				}
			})
		}
		after("nothing sent", 10*time.Second, 0, false)
		frame()
		after("just before a frame waited for 3 s", askAfter-time.Millisecond, 0, true)
		after("and then", 2*time.Millisecond, 1, true)
		answer()
		after("after the answer", 10*time.Second, 0, false)
		frame()
		after("a frame", time.Second, 0, true)
		answer()
		frame()
		after("another one after the answer waits from its own time", askAfter-time.Millisecond, 0, true)
		after("and then", 2*time.Millisecond, 1, true)
		answer()
		frame()
		after("without an answer", 10*time.Second, maxAsks, false)
		set(func() {
			if !r.silent(time.Now()) {
				t.Error("the relay isn't found silent")
			}
		})
		answer()
		frame()
		set(func() { r.registered = time.Time{} })
		after("the registration ended", 10*time.Second, 0, false)
		set(func() { r.registered = time.Now() })
		answer()
		frame()
		set(func() { r.bindCheck = false }) // the relay started again as one that takes no BindCheck
		after("a relay that can't be asked", 10*time.Second, 0, false)
	})
}

// What a relay left unanswered at one address says nothing of another one.
func TestSilentRelayAtANewAddress(t *testing.T) {
	r, now := managerWith(t, "r").relays["r"], time.Now()
	r.setUDPAddr(ap("192.0.2.10:41900"))
	r.udpOK, r.asked, r.askedAt, r.waiting = now, maxAsks, now.Add(-time.Minute), now.Add(-time.Minute)
	r.setUDPAddr(ap("192.0.2.10:41900"))
	if !r.silent(now) {
		t.Error("registered again at the address that doesn't answer, the relay is no longer silent")
	}
	r.setUDPAddr(ap("192.0.2.11:41900"))
	if r.silent(now) || !r.waiting.IsZero() {
		t.Errorf("at a new address the relay is silent: %v, and a frame waits since %v", r.silent(now), r.waiting)
	}
}

// With no other relay the silent one still gets the frames, on its stream:
// it may be the datagrams that don't get through.
func TestSilentRelayTakesTheStream(t *testing.T) {
	m, a, b, dst := silentSetup(t)
	m.Update([]api.Relay{a.info("a")}, tickets("", time.Now(), time.Now().Add(time.Hour), dst))
	_ = b
	streamed := func() int {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.streamed
	}
	a.mute.Store(true)
	if took := sending(m, dst, 5*time.Second, func(string) bool { return streamed() > 0 }); took > 2*time.Second {
		t.Fatalf("frames took the stream only after %v", took)
	}
	// While they do, it is asked on: once it answers they go over UDP.
	a.mute.Store(false)
	data := a.seen(relayproto.TypeData)
	if took := sending(m, dst, 5*time.Second, func(string) bool { return a.seen(relayproto.TypeData) > data }); took > 2*time.Second {
		t.Fatalf("frames went back to UDP only after %v", took)
	}
}

// A relay that never answered over UDP keeps its place: this network lets no
// UDP out, and it is reached by its stream.
func TestRelayWithoutUDPIsNotSilent(t *testing.T) {
	ca := newTestCA(t)
	a, b := startTestRelay(t, ca, true), startTestRelay(t, ca, true)
	a.mute.Store(true)
	m := newTestManager(t, ca)
	m.pace.askAfter, m.pace.askEvery = 20*time.Millisecond, 10*time.Millisecond
	dst := Key{1}
	ia, ib := a.info("a"), b.info("b")
	ib.Priority = 10
	m.Update([]api.Relay{ia, ib}, tickets("", time.Now(), time.Now().Add(time.Hour), dst))
	waitFor(t, "both relays", func() bool { return registered(m, "a")() && registered(m, "b")() })
	for range 2 * maxAsks {
		m.get("a").udpTick()
	}
	sending(m, dst, 300*time.Millisecond, never)
	if us := m.Usable(dst); !slices.Equal(us, []string{"a", "b"}) {
		t.Fatalf("usable: %v, want a, b", us)
	}
}
