// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// talker is a client that always has more to send.
type talker struct{ *fakeConn }

func (talker) Read(p []byte) (int, error) { return len(p), nil }

// What an address sends on anonymous connections is read as it comes up to
// ReadBurst, and then at ReadEvery's rate, on however many connections it
// comes, and four times that while few are open. A connection in its handshake
// waits for nothing, nor do a node's and another address's.
func TestReadPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const calm, every, burst, wait = 2, 250 * time.Millisecond, 16, 500 * time.Millisecond
		inner := &fakeListener{conns: make(chan net.Conn, 1), drain: true}
		l := newListener(inner, Limits{ReadCalm: calm, ReadEvery: every, ReadBurst: burst, ReadWait: wait}, time.Now)
		defer l.Close()
		accept := func(from string) net.Conn {
			inner.conns <- talker{&fakeConn{remote: net.TCPAddrFromAddrPort(mustAddrPort(from)), closed: make(chan struct{})}}
			c, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		dial := func(from string, node bool) net.Conn {
			c := accept(from)
			l.ConnState(&tlsLike{Conn: c, cert: node}, http.StateActive)
			return c
		}
		// read has the server read kib KiB of c, and returns how long it took.
		read := func(c net.Conn, kib int) time.Duration {
			start, b := time.Now(), make([]byte, 16<<10)
			for n := kib << 10; n > 0; {
				m, err := c.Read(b[:min(len(b), n)])
				if err != nil {
					t.Fatal(err)
				}
				n -= m
			}
			return time.Since(start)
		}
		// paced has the server read first KiB of c at once, and 1000 more in
		// about want.
		paced := func(when string, c net.Conn, first int, want time.Duration) {
			t.Helper()
			if d := read(c, first); d != 0 {
				t.Errorf("%s: the first %d KiB took %v", when, first, d)
			}
			if d := read(c, 1000); d < want*9/10 || d > want+2*wait {
				t.Errorf("%s: the next 1000 KiB took %v, want about %v", when, d, want)
			}
		}
		if d := read(accept("203.0.113.7:4000"), 1000); d != 0 {
			t.Errorf("a connection in its handshake waited %v", d)
		}
		if d := read(dial("203.0.113.7:4000", true), 1000); d != 0 {
			t.Errorf("a node's connection waited %v", d)
		}
		open := []net.Conn{dial("203.0.113.7:4000", false), dial("192.0.2.1:4000", false)}
		paced("two connections", open[0], 4*burst, 1000*every/4)

		const from = "198.51.100.7:4000"
		open = append(open, dial(from, false))
		paced("three connections", open[2], burst, 1000*every)
		if d := read(open[1], burst); d != 0 {
			t.Errorf("another address waited %v", d)
		}
		// Eight connections: the address's rate, and what each is read all the
		// same, 2 KiB after every wait.
		var got atomic.Int64
		start := time.Now()
		for range 8 {
			c := dial(from, false)
			open = append(open, c)
			go func() {
				for time.Since(start) < time.Minute {
					read(c, 1)
					got.Add(1)
				}
			}()
		}
		time.Sleep(time.Minute + wait)
		if n, most := got.Load(), int64(burst+time.Minute/every+8*2*(time.Minute/wait+1)); n > most || n < int64(time.Minute/every) {
			t.Errorf("%d KiB read from eight connections in a minute, want at most %d", n, most)
		}
		time.Sleep(time.Minute)
		if d := read(dial(from, false), burst); d != 0 {
			t.Errorf("a minute later the address waited %v", d)
		}
		for _, c := range open {
			c.Close()
		}
		time.Sleep(time.Minute)
		if d := read(dial(from, false), 4*burst); d != 0 {
			t.Errorf("with the others closed the address waited %v", d)
		}
	})
}
