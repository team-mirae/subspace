// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"
)

// h2Client is an HTTP/2 connection on which a test says what is sent. It has
// 63 requests: the number of their streams is one byte.
type h2Client struct {
	*tls.Conn
	last byte
	got  chan [2]byte    // the type and the stream of every frame that came
	seen map[[2]byte]int // those that were taken from got
}

const (
	h2Ping       = 6 // the type of a PING frame, and of its answer (RFC 9113, section 6.7)
	h2GoAwayType = 7 // of a GOAWAY frame (section 6.8)
)

// h2 connects to s, with the node's certificate if node.
func (s *slotsServer) h2(node bool) *h2Client { return s.h2From("192.0.2.1", node) }

// h2From is h2 from the address from.
func (s *slotsServer) h2From(from string, node bool) *h2Client {
	s.t.Helper()
	tc, err := s.dialProto(from, node, "h2")
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { tc.Close() })
	c := &h2Client{Conn: tc, got: make(chan [2]byte, 1000), seen: map[[2]byte]int{}}
	io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
	go func() {
		defer close(c.got)
		for h := [9]byte{}; ; c.got <- [2]byte{h[3], h[8]} {
			if _, err := io.ReadFull(c, h[:]); err != nil {
				return
			}
			io.CopyN(io.Discard, c, int64(h[0])<<16|int64(h[1])<<8|int64(h[2]))
		}
	}()
	return c
}

// ask sends a request, whole: HEADERS with END_STREAM and END_HEADERS, and in
// it GET, https, / and the authority "x" (RFC 7541, appendix A). more is what
// follows those.
func (c *h2Client) ask(more ...byte) (id byte) {
	if c.last == 0 {
		c.last = 1
	} else {
		c.last += 2
	}
	c.Write(append([]byte{0, 0, byte(6 + len(more)), h2Headers, 5, 0, 0, 0, c.last, 0x82, 0x87, 0x84, 0x41, 1, 'x'}, more...))
	return c.last
}

// giveUp resets the request id.
func (c *h2Client) giveUp(id byte) {
	c.Write([]byte{0, 0, 4, 3, 0, 0, 0, 0, id, 0, 0, 0, 8})
}

// ping sends a PING, which the server answers once it has read what was sent
// before it.
func (c *h2Client) ping() {
	c.Write([]byte{0, 0, 8, h2Ping, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8})
}

// saw reports whether a frame of a type came on a stream, or comes within d.
func (c *h2Client) saw(typ, stream byte, d time.Duration) bool {
	for f, late := [2]byte{typ, stream}, time.After(d); ; {
		if c.seen[f] > 0 {
			c.seen[f]--
			return true
		}
		select {
		case g, ok := <-c.got:
			if !ok {
				return false
			}
			c.seen[g]++
		case <-late:
			return false
		}
	}
}

// A request that its client has given up counts until its handler is done: as
// long as there are as many as the connection may have open, the server reads
// nothing further from it. Those are a node's, or an anonymous connection's
// also if a node's has no place in the node pool.
func TestRequestsGivenUpCount(t *testing.T) {
	for _, k := range []struct {
		what  string
		node  bool
		taken bool // the node pool is full
		most  int
	}{
		{"an anonymous connection", false, false, maxAnonStreams},
		{"a node's", true, false, maxNodeStreams},
		{"a node's outside the node pool", true, true, maxAnonStreams},
	} {
		h := &heldRequests{free: make(chan struct{})}
		s := newSlotsServerFor(t, connLimits{nodeTotal: 1, nodePerClient: 1, anonTotal: 16, anonPerClient: 8}.limits(), h.ServeHTTP)
		if k.taken {
			other := s.h2(true)
			if other.ping(); !other.saw(h2Ping, 0, 5*time.Second) {
				t.Fatal("no connection for the other node")
			}
		}
		c := s.h2(k.node)
		for range k.most - 1 {
			c.giveUp(c.ask())
		}
		last := c.ask()
		if c.ping(); !c.saw(h2Ping, 0, 5*time.Second) {
			t.Fatalf("%s: the server stopped reading before %d requests", k.what, k.most)
		}
		c.giveUp(last)
		next := c.ask()
		if c.ping(); c.saw(h2Ping, 0, 200*time.Millisecond) {
			t.Errorf("%s: the server took a request beyond %d that are not done", k.what, k.most)
		}
		if most := h.reached(k.most); most != k.most {
			t.Errorf("%s: %d requests at the handler, want %d", k.what, most, k.most)
		}
		close(h.free)
		if !c.saw(h2Headers, next, 5*time.Second) || !c.saw(h2Ping, 0, 5*time.Second) {
			t.Errorf("%s: no answer to what came after the requests given up", k.what)
		}
	}
}

// A connection that the pools close, here to make room for another network's,
// ends its requests at once, also while the server waits for room on it.
func TestClosedWhileFull(t *testing.T) {
	begun, ended := make(chan string, 10), make(chan string, 10)
	s := newSlotsServerFor(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 2, anonPerClient: 2}.limits(),
		func(w http.ResponseWriter, r *http.Request) {
			begun <- r.RemoteAddr
			<-r.Context().Done()
			ended <- r.RemoteAddr
		})
	from := func(what string, c chan string) string {
		select {
		case a := <-c:
			return a
		case <-time.After(5 * time.Second):
			t.Fatalf("no request %s within 5 s", what)
			return ""
		}
	}
	first := s.h2(false)
	for range maxAnonStreams + 1 { // the last of them waits for room
		first.ask()
	}
	var addr string
	for range maxAnonStreams {
		addr = from("began", begun)
	}
	s.h2(false).ask()
	from("began", begun)
	s.h2From("198.51.100.1", false).ask()
	for range maxAnonStreams {
		if a := from("ended", ended); a != addr {
			t.Fatalf("a request of %s ended, not of %s", a, addr)
		}
	}
	from("began", begun)
}

// A connection that has ended is out of memory once its requests are done, also
// if it ended with a request open.
func TestEndedConnIsLetGo(t *testing.T) {
	asked, gone := make(chan struct{}), make(chan struct{})
	s := newSlotsServerFor(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits(),
		func(w http.ResponseWriter, r *http.Request) {
			runtime.AddCleanup(r.Context().Value(handedKey{}).(*handedConn), func(c chan struct{}) { close(c) }, gone)
			close(asked)
			<-r.Context().Done()
		})
	c := s.h2(true)
	c.ask()
	<-asked
	c.Close()
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(50 * time.Millisecond) {
		runtime.GC()
		select {
		case <-gone:
			return
		default:
		}
	}
	t.Error("the server still holds a connection 10 s after its end")
}

// A connection without a request ends in time, and its client is told; one with
// a request doesn't, however long that takes.
func TestIdleConnEnds(t *testing.T) {
	const idle = 200 * time.Millisecond
	s := newSlotsServerFor(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits(),
		func(w http.ResponseWriter, r *http.Request) {
			r.Context().Value(handedKey{}).(*handedConn).idle = idle
			time.Sleep(2 * idle)
		})
	c := s.h2(true)
	for range 2 {
		if id := c.ask(); !c.saw(h2Headers, id, 5*time.Second) {
			t.Fatalf("no answer to request %d", id)
		}
	}
	if c.seen[[2]byte{h2GoAwayType, 0}] > 0 {
		t.Error("the connection ends while a request is open")
	}
	if !c.saw(h2GoAwayType, 0, 5*time.Second) {
		t.Fatal("the client isn't told that its idle connection ends")
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	for range c.got {
	}
	if time.Since(start) > 4*time.Second {
		t.Error("the connection is still open")
	}
}

// The end of a request that is in the server is read however many there are:
// it may be a HEADERS frame too (its trailers).
func TestTrailersDontWait(t *testing.T) {
	s := newSlotsServerFor(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits(),
		func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			io.WriteString(w, r.Trailer.Get("End"))
		})
	hc := s.client(false)
	defer hc.CloseIdleConnections()
	errs := make(chan string, maxAnonStreams)
	var bodies []*io.PipeWriter
	for range maxAnonStreams {
		body, w := io.Pipe()
		bodies = append(bodies, w)
		r, err := http.NewRequest("POST", "https://"+s.addr, body)
		if err != nil {
			t.Fatal(err)
		}
		r.Trailer = http.Header{"End": {"yes"}}
		go func() {
			resp, err := hc.Do(r)
			if err != nil {
				errs <- err.Error()
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			errs <- string(b)
		}()
	}
	for _, w := range bodies {
		io.WriteString(w, "all are in the server when this is read")
	}
	for _, w := range bodies {
		w.Close()
	}
	for range bodies {
		if got := <-errs; got != "yes" {
			t.Errorf("a request with trailers: %q", got)
		}
	}
}

// A request that the server answers by itself never reaches the handler. Once
// the client has the answer it takes no room.
func TestRequestsRefusedDontCount(t *testing.T) {
	s := newSlotsServer(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits())
	hc := s.client(false)
	defer hc.CloseIdleConnections()
	for i := range maxAnonStreams + 1 {
		want := http.StatusRequestHeaderFieldsTooLarge
		r, err := http.NewRequest("GET", "https://"+s.addr, nil)
		if err != nil {
			t.Fatal(err)
		}
		if i == maxAnonStreams {
			want = http.StatusOK
		} else {
			r.Header["X"] = strings.Split(strings.Repeat("x ", maxHeaderFields), " ")
		}
		resp, err := hc.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("request %d: %s, want %d", i+1, resp.Status, want)
		}
	}
}

// Until then it takes the room of any other, and a connection on which there is
// none left for that reason is closed.
func TestRequestsRefusedCountWhileOpen(t *testing.T) {
	s := newSlotsServer(t, connLimits{nodeTotal: 1, nodePerClient: 1, anonTotal: 16, anonPerClient: 8}.limits())
	other := s.h2(true)
	if other.ping(); !other.saw(h2Ping, 0, 5*time.Second) {
		t.Fatal("no connection for the other node")
	}
	c := s.h2(true)                                                 // which has no place in the node pool
	c.Write([]byte{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0})    // SETTINGS: a window of 0, which holds an answer's body back
	tooMany := bytes.Repeat([]byte{0x80 | 16}, maxHeaderFields+1-4) // each an "accept-encoding: gzip, deflate"
	refused := func() (ids []byte) {
		for range maxAnonStreams {
			ids = append(ids, c.ask(tooMany...))
		}
		if c.ping(); !c.saw(h2Ping, 0, 5*time.Second) {
			t.Fatal("the server stopped reading before there were too many")
		}
		return ids
	}
	for _, id := range refused() {
		c.giveUp(id)
	}
	next := c.ask()
	if !c.saw(h2Headers, next, noHandler+5*time.Second) {
		t.Fatal("no answer to a request after those refused were gone")
	}
	c.giveUp(next)
	refused()
	c.ask()
	start := time.Now()
	c.SetReadDeadline(start.Add(2*noHandler + 5*time.Second))
	for range c.got {
	}
	if took := time.Since(start); took > noHandler+5*time.Second {
		t.Errorf("the connection is still open after %v", took)
	}
}

// A client that doesn't have the server's settings yet may send more requests
// than it may have open, and what the first of them wait for after that.
func TestMoreAtOnceThanMayBeOpen(t *testing.T) {
	s := newSlotsServerFor(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits(),
		func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })
	const uploads = 3 * maxAnonStreams
	var send []byte
	for i := range byte(uploads) {
		send = append(send, 0, 0, 6, h2Headers, 4, 0, 0, 0, 2*i+1, 0x83, 0x87, 0x84, 0x41, 1, 'x') // POST
	}
	for i := range byte(uploads) {
		send = append(send, 0, 0, 1, 0, 1, 0, 0, 0, 2*i+1, 'x') // DATA, the last of the request
	}
	c := s.h2(false)
	c.Write(send)
	for i := range byte(maxAnonStreams) {
		if !c.saw(h2Headers, 2*i+1, 5*time.Second) {
			t.Errorf("no answer to the first %d uploads of %d sent at once", maxAnonStreams, uploads)
			break
		}
	}
}

// A request that waits for room finds some once it is told so, and is not
// refused, which would leave it counted: the stream of the one before has ended.
func TestRequestsThatWaitedAreTaken(t *testing.T) {
	free, held := make(chan struct{}), make(chan *handedConn, 1)
	s := newSlotsServerFor(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits(),
		func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" {
				held <- r.Context().Value(handedKey{}).(*handedConn)
				<-free
			}
		})
	defer close(free)
	for i := range byte(6) {
		c := s.h2From(string([]byte{'1', '0', '.', '1' + i})+".0.1", false)
		send := []byte{0, 0, 6, h2Headers, 5, 0, 0, 0, 1, 0x83, 0x87, 0x84, 0x41, 1, 'x'} // a POST, which stays
		for j := range byte(60) {
			send = append(send, 0, 0, 6, h2Headers, 5, 0, 0, 0, 2*j+3, 0x82, 0x87, 0x84, 0x41, 1, 'x') // GETs, which don't
		}
		c.Write(send)
		if c.ping(); !c.saw(h2Ping, 0, 10*time.Second) {
			t.Fatal("the server stopped reading")
		}
		inside := func(c *handedConn) int { c.mu.Lock(); defer c.mu.Unlock(); return c.inside }
		hc := <-held
		for end := time.Now().Add(time.Second); inside(hc) != 1 && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
		if n := inside(hc); n != 1 {
			t.Errorf("%d requests count while the server has one", n)
		}
	}
}
