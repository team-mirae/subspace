// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// fakeThrough stands for the tunnel of one node.
type fakeThrough struct {
	mu     sync.Mutex
	port   uint16
	salt   uint64
	fail   error
	hold   bool // run until the test is called off
	ended  chan struct{}
	served []bool // the ways it was asked for (down)
	ran    []bool
	proved []bool // what run was told
	limit  uint64
	wait   time.Duration // how long Run takes
}

func (f *fakeThrough) Serve(ctx context.Context, peer Key, from netip.AddrPort, down bool, dur time.Duration, limit, salt uint64) (uint16, func(bool) uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return 0, nil, f.fail
	}
	f.salt, f.limit = salt, limit
	f.served = append(f.served, down)
	return f.port, func(proved bool) uint64 {
		f.mu.Lock()
		f.proved = append(f.proved, proved)
		f.mu.Unlock()
		if f.hold {
			<-ctx.Done()
		}
		if f.ended != nil {
			f.ended <- struct{}{}
		}
		if down {
			return 1000
		}
		return 0
	}, nil
}

func (f *fakeThrough) Run(ctx context.Context, peer Key, to netip.AddrPort, down bool, dur time.Duration, limit uint64, port uint16, salt uint64) (float64, uint64, error) {
	time.Sleep(max(f.wait, 20*time.Millisecond)) // (the salt has to be heard meanwhile)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ran = append(f.ran, down)
	f.port, f.salt = port, salt
	return 5e6, 1000, f.fail
}

func TestThroughTheTunnel(t *testing.T) {
	a, b := testPair(t)
	b.mayTest(func(k Key) bool { return k == a.key })
	fa, fb := &fakeThrough{}, &fakeThrough{port: 4321}
	a.sock.SetThrough(fa)
	b.sock.SetThrough(fb)
	r, err := a.sock.TestRoute(context.Background(), b.key, b.addr, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Through || r.Up != 5e6 || r.Down != 5e6 || r.RTT <= 0 {
		t.Fatalf("%+v", r)
	}
	fb.mu.Lock()
	defer fb.mu.Unlock()
	if len(fb.served) != 2 || fb.served[0] || !fb.served[1] || len(fa.ran) != 2 || fa.ran[0] || !fa.ran[1] {
		t.Fatalf("asked for %v, ran %v", fb.served, fa.ran)
	}
	if fa.port != 4321 || fa.salt == 0 || fa.salt != fb.salt {
		t.Fatalf("port %d, salt %x of %x", fa.port, fa.salt, fb.salt)
	}
	if len(fb.proved) != 2 || !fb.proved[0] || !fb.proved[1] {
		t.Fatalf("run was told %v", fb.proved)
	}
	// What b sent is on a's account, and only that.
	time.Sleep(50 * time.Millisecond)
	b.sock.tests.mu.Lock()
	defer b.sock.tests.mu.Unlock()
	if got := b.sock.tests.near.of[a.key] + b.sock.tests.routed.of[a.key]; got != 1000 {
		t.Errorf("%d bytes on the account", got)
	}
	if b.sock.tests.serving || len(b.sock.tests.waiting) != 0 {
		t.Error("something is left of the tests")
	}
}

// Whoever may not test gets no port, whichever kind it asks for.
func TestThroughIsRefused(t *testing.T) {
	a, b := testPair(t)
	fb := &fakeThrough{port: 4321}
	a.sock.SetThrough(&fakeThrough{})
	b.sock.SetThrough(fb)
	if _, err := a.sock.TestRoute(context.Background(), b.key, b.addr, 100*time.Millisecond); !errors.Is(err, ErrPathRefused) {
		t.Fatal(err)
	}
	if len(fb.served) != 0 {
		t.Fatal("served")
	}
}

// With a client from before these tests the route alone is tested, and it says so.
func TestThroughWithAnOlderClient(t *testing.T) {
	a, b := testPair(t)
	b.mayTest(func(k Key) bool { return k == a.key })
	fa := &fakeThrough{}
	a.sock.SetThrough(fa)
	r, err := a.sock.TestRoute(context.Background(), b.key, b.addr, 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if r.Through || r.Up < 1e6 || r.Down < 1e6 || len(fa.ran) != 0 {
		t.Fatalf("%+v, ran %v", r, fa.ran)
	}
}

// A test the asker gives up ends at the other node at once.
func TestThroughIsCalledOff(t *testing.T) {
	a, b := testPair(t)
	b.mayTest(func(k Key) bool { return k == a.key })
	no := errors.New("no connection")
	a.sock.SetThrough(&fakeThrough{fail: no})
	fb := &fakeThrough{port: 4321, hold: true, ended: make(chan struct{}, 1)}
	b.sock.SetThrough(fb)
	if _, err := a.sock.TestRoute(context.Background(), b.key, b.addr, 5*time.Second); !errors.Is(err, no) {
		t.Fatal(err)
	}
	select {
	case <-fb.ended:
	case <-time.After(2 * time.Second):
		t.Fatal("the peer's part goes on")
	}
}

// An ask that comes from an address the peer isn't at (a copy that was faster
// than the original) moves nothing: the salt isn't shown from there.
func TestThroughNeedsTheSalt(t *testing.T) {
	n, r := newPunchNode(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	n.mayTest(func(Key) bool { return true })
	th := &fakeThrough{port: 4321, ended: make(chan struct{}, 1)}
	n.sock.SetThrough(th)
	copied, from := secUDP(t)
	now := time.Now()
	copied.WriteToUDPAddrPort(secMsg(t, r, n, now, relayproto.PathMsg{Kind: relayproto.PathAsk, Code: relayproto.PathThrough, ID: 7, Millis: 1000}), n.addr)
	time.Sleep(100 * time.Millisecond)
	// The peer's own word, from where it is, and a wrong salt from there.
	th.mu.Lock()
	salt := th.salt
	th.mu.Unlock()
	r.udp.WriteToUDPAddrPort(secMsg(t, r, n, now.Add(time.Millisecond), relayproto.PathMsg{Kind: relayproto.PathReport, ID: 7, Token: salt}), n.addr)
	copied.WriteToUDPAddrPort(secMsg(t, r, n, now.Add(2*time.Millisecond), relayproto.PathMsg{Kind: relayproto.PathReport, ID: 7, Token: salt + 1}), n.addr)
	select {
	case <-th.ended:
	case <-time.After(saltWait + 2*time.Second):
		t.Fatal("never cleared away")
	}
	th.mu.Lock()
	defer th.mu.Unlock()
	if len(th.proved) != 1 || th.proved[0] {
		t.Fatalf("asked from %v, the peer is at %v: run was told %v", from, r.addr, th.proved)
	}
}

// A peer that may not test any more has its test ended.
func TestThroughEndsWithTheRight(t *testing.T) {
	a, b := testPair(t)
	var may atomic.Bool
	may.Store(true)
	b.mayTest(func(Key) bool { return may.Load() })
	a.sock.SetThrough(&fakeThrough{wait: 2 * time.Second})
	fb := &fakeThrough{port: 4321, hold: true, ended: make(chan struct{}, 1)}
	b.sock.SetThrough(fb)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.sock.TestRoute(ctx, b.key, b.addr, 5*time.Second)
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		fb.mu.Lock()
		n := len(fb.proved)
		fb.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no test")
		}
	}
	may.Store(false)
	select {
	case <-fb.ended:
	case <-time.After(time.Second):
		t.Fatal("it goes on")
	}
}

// A peer is sent to at the route it is pinned to, and goes back.
func TestPin(t *testing.T) {
	s := newOrderSim(t)
	s.step(3)
	was := s.st.Endpoint
	other := cableAP
	if was == cableAP {
		other = lanAP
	}
	pin := func() { s.p.pinAt(s.k, other, s.now.Add(5*time.Second), s.now) }
	pin()
	s.step(2)
	if s.st.Endpoint != other {
		t.Fatalf("pinned to %v, at %v", other, s.st.Endpoint)
	}
	if !s.p.Follow(s.k) || s.p.mayRoam(s.k, was, s.now) || !s.p.mayRoam(s.k, other, s.now) {
		t.Fatal("not held to the route")
	}
	s.p.unpinAt(s.k, s.now)
	s.step(1)
	if s.st.Endpoint != was {
		t.Fatalf("back at %v, was at %v", s.st.Endpoint, was)
	}
	// The other end lets go later, and is heard on the tested route till then.
	if s.p.mayRoam(s.k, other, s.now) {
		t.Fatal("follows the peer back to the tested route")
	}
	// Another test meanwhile goes back to the same place.
	pin()
	s.step(1)
	s.p.unpinAt(s.k, s.now)
	s.step(1)
	if s.st.Endpoint != was {
		t.Fatalf("after two tests at %v, was at %v", s.st.Endpoint, was)
	}
	s.step(4)
	if !s.p.mayRoam(s.k, other, s.now) || s.p.Follow(s.k) {
		t.Fatal("still held")
	}
	// The end of the time does the same, also to a route that carries nothing.
	s.up[other] = false
	pin()
	s.step(3)
	if s.st.Endpoint != other {
		t.Fatalf("left %v for %v", other, s.st.Endpoint)
	}
	s.step(5)
	if s.st.Endpoint != was {
		t.Fatalf("after its time at %v, was at %v", s.st.Endpoint, was)
	}
}
