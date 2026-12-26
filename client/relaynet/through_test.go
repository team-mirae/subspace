// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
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
	limit  uint64
}

func (f *fakeThrough) Serve(ctx context.Context, peer Key, from netip.AddrPort, down bool, dur time.Duration, limit, salt uint64) (uint16, func() uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return 0, nil, f.fail
	}
	f.salt, f.limit = salt, limit
	f.served = append(f.served, down)
	return f.port, func() uint64 {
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
	if len(fb.served) != 2 || fb.served[0] || !fb.served[1] || len(fa.ran) != 2 || fa.ran[0] || !fa.ran[1] {
		t.Fatalf("asked for %v, ran %v", fb.served, fa.ran)
	}
	if fa.port != 4321 || fa.salt == 0 || fa.salt != fb.salt {
		t.Fatalf("port %d, salt %x of %x", fa.port, fa.salt, fb.salt)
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
