// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// testLink is one direction of a link.
type testLink struct {
	delay, jitter time.Duration
	loss          float64
	bps           float64 // 0: no limit
	queue         time.Duration
	drop          func(b []byte) bool
	mu            sync.Mutex
	free          time.Time
}

func (l *testLink) pass(b []byte, send func([]byte)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.drop != nil && l.drop(b) || rand.Float64() < l.loss {
		return
	}
	now := time.Now()
	at := now
	if l.bps > 0 {
		if l.free.Before(now) {
			l.free = now
		}
		if l.free.Sub(now) > l.queue {
			return
		}
		l.free = l.free.Add(time.Duration(float64(len(b)*8) / l.bps * 1e9))
		at = l.free
	}
	at = at.Add(l.delay)
	if l.jitter > 0 {
		at = at.Add(time.Duration(rand.Int63n(int64(l.jitter))))
	}
	c := append([]byte(nil), b...)
	time.AfterFunc(at.Sub(now), func() { send(c) })
}

// linked puts a link between a and b, and returns where a reaches b.
func linked(t *testing.T, a, b *punchNode, up, down *testLink) netip.AddrPort {
	front, fa := secUDP(t)
	back, _ := secUDP(t)
	front.SetReadBuffer(8 << 20)
	back.SetReadBuffer(8 << 20)
	run := func(from, to *net.UDPConn, l *testLink, dst netip.AddrPort) {
		buf := make([]byte, 2048)
		for {
			n, _, err := from.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			l.pass(buf[:n], func(p []byte) { to.WriteToUDPAddrPort(p, dst) })
		}
	}
	go run(front, back, up, b.addr)
	go run(back, front, down, a.addr)
	return fa
}

func isPathMsg(b []byte) bool {
	return relayproto.IsFrame(b) && relayproto.Type(b) == relayproto.TypePathMsg
}

func links(l *testLink) func() *testLink {
	return func() *testLink {
		return &testLink{delay: l.delay, jitter: l.jitter, loss: l.loss, bps: l.bps, queue: l.queue}
	}
}

// Links that are slow, far, lossy or busy: a test gives what the link carries,
// or an error, and never a figure from the first few datagrams.
func TestPathOnPoorLinks(t *testing.T) {
	const ms = time.Millisecond
	for name, c := range map[string]struct {
		l     *testLink
		least float64 // Mbit/s, each way
	}{
		"near":            {&testLink{delay: 10 * ms, bps: 50e6, queue: 50 * ms}, 30},
		"300 ms":          {&testLink{delay: 150 * ms, bps: 20e6, queue: 50 * ms}, 8},
		"600 ms":          {&testLink{delay: 300 * ms, bps: 20e6, queue: 50 * ms}, 2},
		"slow":            {&testLink{delay: 10 * ms, bps: 1e6, queue: 100 * ms}, 0.5},
		"300 ms, 5% lost": {&testLink{delay: 150 * ms, bps: 5e6, queue: 100 * ms, loss: .05}, 0.3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, b := testPair(t)
			b.mayTest(func(Key) bool { return true })
			l := links(c.l)
			r, err := a.sock.TestRoute(context.Background(), b.key, linked(t, a, b, l(), l()), 3*time.Second)
			if err != nil || r.Up < c.least*1e6 || r.Down < c.least*1e6 {
				t.Errorf("%.2f up, %.2f down (Mbit/s), %v; want at least %v", r.Up/1e6, r.Down/1e6, err, c.least)
			}
		})
	}
}

// The answer that says how to read the data is lost: the sender waits for the
// ask to come again.
func TestPathAnswerIsLost(t *testing.T) {
	for _, d := range []time.Duration{10, 150} {
		a, b := testPair(t)
		b.mayTest(func(Key) bool { return true })
		l := links(&testLink{delay: d * time.Millisecond, bps: 20e6, queue: 50 * time.Millisecond})
		down := l()
		key, answers := b.sock.punchKey(a.key), 0
		down.drop = func(p []byte) bool {
			m, err := relayproto.OpenPathMsg(p, relayproto.PathKey(key, b.key))
			if err == nil && m.Kind == relayproto.PathAnswer && m.Token != 0 {
				answers++
				return answers == 1
			}
			return false
		}
		r, err := a.sock.TestRoute(context.Background(), b.key, linked(t, a, b, l(), down), 2*time.Second)
		if err != nil || r.Down < r.Up/3 {
			t.Errorf("%v away: %.2f up, %.2f down (Mbit/s), %v", d*time.Millisecond, r.Up/1e6, r.Down/1e6, err)
		}
	}
}

// One recorded ask, dated ahead, doesn't draw anything again, however many
// reports were taken since.
func TestPathAskFromAheadIsTakenOnce(t *testing.T) {
	n, r := newPunchNode(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	n.mayTest(func(Key) bool { return true })
	at := time.Now().Add(time.Minute)
	ask := secMsg(t, r, n, at, relayproto.PathMsg{Kind: relayproto.PathAsk, Down: true, ID: 7, Millis: 1000})
	n.sock.handlePathMsg(ask, r.addr)
	for i := range 260 { // the reports of an honest test
		n.sock.handlePathMsg(secMsg(t, r, n, at.Add(time.Duration(i+1)*time.Millisecond), relayproto.PathMsg{Kind: relayproto.PathReport, ID: 7}), r.addr)
	}
	time.Sleep(700 * time.Millisecond)
	v, va := secUDP(t)
	got := secCount(v)
	for range 5 {
		n.sock.handlePathMsg(ask, va)
		time.Sleep(700 * time.Millisecond)
	}
	if got.Load() > 0 {
		t.Errorf("one recorded ask of %d bytes, replayed 5 times, had %d bytes sent to another address", len(ask), got.Load())
	}
}

// A stop is a stop at whatever moment it comes.
func TestPathStopIsHeard(t *testing.T) {
	late := 0
	const N = 12
	for range N {
		n, r := newPunchNode(t), newRawPeer(t)
		r.udp.SetReadBuffer(4 << 20)
		n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
		n.mayTest(func(Key) bool { return true })
		r.udp.WriteToUDPAddrPort(secMsg(t, r, n, time.Now(), relayproto.PathMsg{Kind: relayproto.PathAsk, Down: true, ID: 7, Millis: 5000}), n.addr)
		buf := make([]byte, 2048)
		var sink *pathSink
		key := r.punchKey(n.key)
		begun := time.Now()
		rep := begun
		for time.Since(begun) < 300*time.Millisecond {
			r.udp.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			m, _, err := r.udp.ReadFromUDPAddrPort(buf)
			if err == nil && isPathMsg(buf[:m]) {
				if a, err := relayproto.OpenPathMsg(buf[:m], relayproto.PathKey(key, n.key)); err == nil && a.Kind == relayproto.PathAnswer {
					d, _ := relayproto.NewPathData(relayproto.PathTestKey(relayproto.PathKey(key, n.key), 7, a.Token), 7)
					sink = &pathSink{id: 7, data: d, token: a.Token}
				}
			} else if err == nil && sink != nil {
				sink.take(buf[:m], time.Now())
			}
			if sink != nil && time.Since(rep) > 20*time.Millisecond {
				rep = time.Now()
				r.udp.WriteToUDPAddrPort(secMsg(t, r, n, rep, sink.report()), n.addr)
			}
		}
		time.Sleep(3 * time.Millisecond)
		stop := time.Now()
		r.udp.WriteToUDPAddrPort(secMsg(t, r, n, stop, relayproto.PathMsg{Kind: relayproto.PathStop, ID: 7}), n.addr)
		for {
			time.Sleep(time.Millisecond)
			n.sock.tests.mu.Lock()
			s := n.sock.tests.serving
			n.sock.tests.mu.Unlock()
			if !s {
				break
			}
		}
		d := time.Since(stop)
		if d > 200*time.Millisecond {
			late++
		}
	}
	if late > 0 {
		t.Errorf("%d of %d stops were lost", late, N)
	}
}

// The peer's own test ends this one, which is then no result.
func TestPathCutShortIsNoResult(t *testing.T) {
	a, b := testPair(t)
	b.mayTest(func(Key) bool { return true })
	l := links(&testLink{delay: 10 * time.Millisecond, bps: 100e6, queue: 50 * time.Millisecond})
	to := linked(t, a, b, l(), l())
	go func() {
		for { // a's Down is running at b
			time.Sleep(5 * time.Millisecond)
			b.sock.tests.mu.Lock()
			down := b.sock.tests.serving && b.sock.tests.sink == nil
			b.sock.tests.mu.Unlock()
			if down {
				break
			}
		}
		time.Sleep(60 * time.Millisecond)
		b.sock.tests.begin(context.Background())
		b.sock.tests.end()
	}()
	r, err := a.sock.TestRoute(context.Background(), b.key, to, 3*time.Second)
	if !errors.Is(err, ErrPathStopped) {
		t.Errorf("a test that ended after 60 ms of 3 s is shown as a result: %.2f Mbit/s, want an error", r.Down/1e6)
	}
}

// Two nodes that test each other at the same moment don't both fail each time.
func TestPathBothAtOnce(t *testing.T) {
	for range 6 {
		a, b := testPair(t)
		a.mayTest(func(Key) bool { return true })
		b.mayTest(func(Key) bool { return true })
		errs := make(chan error, 2)
		for _, p := range [][2]*punchNode{{a, b}, {b, a}} {
			go func() {
				_, err := p[0].sock.TestRoute(context.Background(), p[1].key, p[1].addr, 100*time.Millisecond)
				errs <- err
			}()
		}
		if e, f := <-errs, <-errs; e == nil || f == nil {
			return
		}
	}
	t.Error("both failed six times")
}
