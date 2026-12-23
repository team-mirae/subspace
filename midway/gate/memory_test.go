// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// Over the bound, the process closes what rests, and if that isn't enough
// the connections of the sites that have the most; a small site's request
// at an upstream goes on.
func TestGuardMemory(t *testing.T) {
	l := NewConnLimiter(0, 0, 0)
	conns := map[string][]*testConn{}
	add := func(kind, addr string, state http.ConnState, proxied bool) {
		lc, tc, ok := l.testAdmit(addr)
		if !ok {
			t.Fatal("refused")
		}
		l.ConnState(lc, state)
		if proxied {
			lc.atUpstream()
		}
		close(lc.ended) // there is no server to wait for
		conns[kind] = append(conns[kind], tc)
	}
	for i := range 5 {
		add("big", fmt.Sprintf("198.51.100.1:%d", i), http.StateActive, true)
	}
	for i := range 3 {
		add("resting", fmt.Sprintf("192.0.2.1:%d", i), http.StateActive, false)
	}
	for i := range 2 {
		add("small", fmt.Sprintf("203.0.113.1:%d", i), http.StateActive, true)
	}
	add("idle", "[2001:db8::1]:1", http.StateIdle, false)
	closed := func(kind string) (n int) {
		for _, tc := range conns[kind] {
			if tc.closed {
				n++
			}
		}
		return n
	}
	perConn := uint64(100)
	l.memory = func() uint64 { return perConn * uint64(l.Conns()) }

	l.SetMemory(11 * perConn)
	if n, _ := l.shed(); n != 0 || l.Conns() != 11 {
		t.Fatalf("%d closed though the bound is kept", n)
	}
	l.maxMemory = 10 * perConn
	if n, _ := l.shed(); n != 3 || closed("resting") != 3 {
		t.Fatalf("first the resting ones go: closed %d, %d of them resting", n, closed("resting"))
	}
	l.maxMemory = 4 * perConn
	if n, held := l.shed(); n != 5 || held != 3*perConn || closed("big") != 5 {
		t.Fatalf("then the biggest site's: closed %d (%d of the biggest), %d held", n, closed("big"), held)
	}
	if closed("small") != 0 || closed("idle") != 0 {
		t.Fatal("a small site's connection was closed though that was not needed")
	}

	// The loop does the same, and says so; where closing doesn't help it
	// ends all the same.
	logs := &logBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	l.maxMemory = 1
	go func() { l.GuardMemory(ctx, slog.New(slog.NewTextHandler(logs, nil))); close(ended) }()
	eventually(t, "a line in the log", func() bool { return strings.Contains(logs.String(), "over the memory limit") })
	if l.Conns() != 0 {
		t.Fatalf("%d connections left over the bound", l.Conns())
	}
	cancel()
	<-ended
}

// Connections that hold much go before those that hold little, wherever they
// come from and however many there are: whoever wants to stay longer than an
// ordinary visitor has to hold less.
func TestGuardMemoryOrder(t *testing.T) {
	type kind struct {
		n        int    // connections
		addr     string // of the i-th
		state    http.ConnState
		requests int   // at an upstream, on each
		gzip     int64 // of the budget for compressing, on each
		holds    uint64
		rested   time.Duration // for how long it has had none at an upstream
	}
	// What a connection holds by itself, and with each answer.
	const page, held = 100 << 10, 80 << 10
	// One stream, compressed.
	visitor := kind{1, "203.0.113.7:%d", http.StateActive, 1, gzipMemory, page + held + gzipMemory, 0}
	for name, c := range map[string]struct{ visitors, others kind }{
		"many answers, one connection from each /24": {visitor,
			kind{64, "198.51.%d.1:1", http.StateActive, 80, 0, page + 80*held, 0}},
		"many answers, from the visitor's own address": {visitor,
			kind{4, "203.0.113.7:8%d", http.StateActive, 80, 0, page + 80*held, 0}},
		"a few answers, from very many /24s": {visitor,
			kind{250, "198.18.%d.1:1", http.StateActive, 2, 0, page + 2*held, 0}},
		"one answer on each of many connections": {
			kind{1, "203.0.113.7:%d", http.StateActive, 10, gzipMemory, page + 10*held + gzipMemory, 0},
			kind{250, "198.51.100.9:%d", http.StateActive, 1, 0, page + held, 0}},
		"nothing but what the server keeps": {
			kind{1, "203.0.113.7:%d", http.StateActive, 10, 0, page + 10*held, 0},
			kind{250, "198.51.100.%d:1", http.StateIdle, 0, 0, 300 << 10, 0}},
		"an office of visitors": {
			kind{60, "203.0.113.%d:1", http.StateActive, 1, gzipMemory, page + held + gzipMemory, 0},
			kind{16, "198.51.%d.1:1", http.StateActive, 80, 0, page + 80*held, 0}},
		"compressed answers": {
			kind{1, "203.0.113.7:%d", http.StateActive, 12, gzipMemory, page + 12*held + gzipMemory, 0},
			kind{16, "198.51.%d.1:1", http.StateActive, 10, 10 * gzipMemory, page + 10*(held+gzipMemory), 0}},
		"requests only the server knows of": {
			kind{1, "203.0.113.7:%d", http.StateActive, 40, gzipMemory, page + 40*held + gzipMemory, 0},
			kind{64, "198.51.%d.1:1", http.StateActive, 0, 0, page + 100*held, time.Second}},
		"many answers, and the visitor's request has just come or is just over": {
			kind{1, "203.0.113.7:%d", http.StateActive, 0, 0, page, 0},
			kind{16, "198.51.%d.1:1", http.StateActive, 80, 0, page + 80*held, 0}},
		"idle connections, one from each /24": {
			kind{1, "203.0.113.7:%d", http.StateActive, 3, gzipMemory, page + 3*held + gzipMemory, 0},
			kind{250, "198.18.%d.1:1", http.StateIdle, 0, 0, page, 0}},
	} {
		l := NewConnLimiter(0, 1000, 1000)
		start := time.Now()
		l.now = func() time.Time { return start }
		holds := map[*limitedConn]uint64{}
		add := func(k kind) (conns []*testConn) {
			for i := range k.n {
				lc, tc, ok := l.testAdmit(fmt.Sprintf(k.addr, i))
				if !ok {
					t.Fatal("refused")
				}
				l.ConnState(lc, k.state)
				for range k.requests {
					lc.atUpstream()
				}
				lc.gzip.Store(k.gzip)
				lc.rested = lc.rested.Add(-k.rested)
				close(lc.ended)
				holds[lc] = k.holds
				conns = append(conns, tc)
			}
			return conns
		}
		visitors, others := add(c.visitors), add(c.others)
		l.memory = func() (n uint64) {
			l.mu.Lock()
			defer l.mu.Unlock()
			for lc := range l.conns {
				n += holds[lc]
			}
			return n
		}
		// Room for all the visitors, and a little.
		l.SetMemory(uint64(c.visitors.n)*c.visitors.holds + c.others.holds/2)
		_, now := l.shed()
		gone := 0
		for _, tc := range visitors {
			if tc.closed {
				gone++
			}
		}
		left := 0
		for _, tc := range others {
			if !tc.closed {
				left++
			}
		}
		if gone != 0 || left != 0 || now > l.maxMemory {
			t.Errorf("%s: %d of %d visitors closed and %d of the %d others left; %d kB held, the bound is %d", name, gone, len(visitors), left, len(others), now>>10, l.maxMemory>>10)
		}
	}
}

// No more are closed than it takes, even when all hold the same.
func TestGuardMemoryClosesEnough(t *testing.T) {
	l := NewConnLimiter(0, 0, 0)
	for i := range 200 {
		lc, _, _ := l.testAdmit(fmt.Sprintf("198.18.%d.1:1", i))
		l.ConnState(lc, http.StateActive)
		lc.atUpstream()
		close(lc.ended)
	}
	l.memory = func() uint64 { return 1000 * uint64(l.Conns()) }
	l.SetMemory(150 * 1000)
	if n, _ := l.shed(); n < 50 || n > 55 {
		t.Fatalf("%d of 200 equal connections closed, with room for 150", n)
	}
}

// On one connection of an address dozens of answers are held; a stream on
// another goes on when that one is closed for them.
func TestHeldAnswersGoFirst(t *testing.T) {
	w := packedWorld(t)
	l := NewConnLimiter(0, 0, 0)
	var each atomic.Uint64
	l.memory = func() uint64 { // each for a request at an upstream
		l.mu.Lock()
		defer l.mu.Unlock()
		n := uint64(0)
		for c := range l.conns {
			n += each.Load() * uint64(c.proxied)
		}
		return n
	}
	l.SetMemory(1000)
	addr, client := w.serveTLS(t, l)
	r, err := http.NewRequest("GET", "https://"+addr+"/flow", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = packed
	stream, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()

	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// No window for any answer's body, and forty requests.
	const path, answers = "/text/3000000", 40
	out := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), h2Frame(4, 0, 0, []byte{0, 4, 0, 0, 0, 0})...)
	head := append([]byte{0x82, 0x87, 0x04, byte(len(path))}, path...)
	head = append(append(head, 0x01, byte(len(packed))), packed...)
	for i := range uint32(answers) {
		out = append(out, h2Frame(1, 5, 2*i+1, head)...)
	}
	c.Write(out)
	eventually(t, "the requests at the upstream", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		n := 0
		for c := range l.conns {
			n += c.proxied
		}
		return n == answers+1
	})
	each.Store(100)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.GuardMemory(ctx, slog.New(slog.DiscardHandler))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the connection that takes none of its answers is still open")
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := io.ReadFull(stream.Body, make([]byte, 1000)); err != nil {
		t.Fatalf("the stream: %v", err)
	}
}

// What closed connections held is free only when the server has let go of
// them and their requests have ended. No more are closed before that.
func TestGuardMemoryLetsRequestsEnd(t *testing.T) {
	l := NewConnLimiter(0, 0, 0)
	var held atomic.Uint64
	l.memory = held.Load
	l.SetMemory(100)
	held.Store(200)
	resting, tc, _ := l.testAdmit("198.51.100.1:1")
	l.ConnState(resting, http.StateActive)
	other, otc, _ := l.testAdmit("192.0.2.1:1")
	l.ConnState(other, http.StateActive)
	other.atUpstream()

	go func() {
		<-resting.gone
		request := make(chan struct{})
		go func() { // it outlives its connection for a while
			<-request
			held.Store(50)
		}()
		time.Sleep(50 * time.Millisecond)
		close(resting.ended)
		time.Sleep(50 * time.Millisecond)
		close(request)
	}()
	if n, now := l.shed(); n != 1 || now != 50 || !tc.closed || otc.closed {
		t.Fatalf("closed %d, %d held; the one at rest closed: %v, the other: %v", n, now, tc.closed, otc.closed)
	}
}

// Nothing is closed for what only waits to be collected, objects in a
// sync.Pool included: those survive one collection.
func TestGuardMemoryCountsNoPools(t *testing.T) {
	l := NewConnLimiter(0, 0, 0)
	c, tc, _ := l.testAdmit("198.51.100.1:1")
	l.ConnState(c, http.StateActive)
	close(c.ended)
	runtime.GC()
	runtime.GC()
	l.SetMemory(heldMemory() + 32<<20)
	var pool sync.Pool
	pool.Put(&[64 << 20]byte{})
	if n, now := l.shed(); n != 0 || tc.closed {
		t.Fatalf("closed %d for what a pool held, %d MB held now", n, now>>20)
	}
	runtime.KeepAlive(&pool)
}

func TestDefaultMemory(t *testing.T) {
	if DefaultMemory() == 0 || heldMemory() == 0 {
		t.Fatal("no default bound, or nothing held")
	}
}

// The default number of connections follows the memory there is for them: as
// ever on a host with 2 GB, fewer on a small one, never fewer than one site
// may have.
func TestDefaultConns(t *testing.T) {
	for _, c := range []struct {
		host uint64 // MiB; the bound is a quarter of it
		want int
	}{{64, 256}, {128, 292}, {460, 1051}, {950, 2171}, {1792, 4096}, {1900, 4096}, {64 << 10, 4096}} {
		if n := DefaultConns(c.host << 20 / 4); n != c.want {
			t.Errorf("a host with %d MiB: %d connections, want %d", c.host, n, c.want)
		}
	}
}

// A WebSocket has its request at the upstream for as long as it is open:
// it is not among what is closed first when memory runs out.
func TestWebSocketDoesNotRest(t *testing.T) {
	const host = "ws.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	w.echoUpgrades()
	l := NewConnLimiter(0, 0, 0)
	srv := w.serveLimited(t, false, l)
	u := w.upgrade(t, srv, host)
	u.echo("a")
	for range 3 {
		if code, err := fresh(srv, w.request(t, srv, "GET", host, "/", nil)); code != 200 {
			t.Fatalf("%d %v", code, err)
		}
	}
	// The server hears of a connection the client closed a moment later.
	eventually(t, "the other connections are gone", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return len(l.conns) == 1
	})
	l.mu.Lock()
	for c := range l.conns {
		if c.rests() {
			t.Error("a connection rests, with only a WebSocket open")
		}
	}
	l.mu.Unlock()
	u.echo("b")
}

// serveTLS serves the gate as midway does, on l's TLS listener. The client
// trusts its certificate.
func (w *world) serveTLS(t *testing.T, l *ConnLimiter) (addr string, client *http.Client) {
	t.Helper()
	donor := httptest.NewTLSServer(nil) // for its certificate
	defer donor.Close()
	client = donor.Client()
	tr := client.Transport.(*http.Transport)
	tr.ForceAttemptHTTP2 = true
	cfg := &tls.Config{Certificates: donor.TLS.Certificates, NextProtos: []string{"h2", "http/1.1", "acme-tls/1"}}
	srv := &http.Server{Handler: w.g, TLSConfig: cfg, ErrorLog: slog.NewLogLogger(slog.DiscardHandler, 0)}
	l.Attach(srv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(l.TLSListener(ln, cfg))
	t.Cleanup(func() { srv.Close() })
	t.Cleanup(w.letGo)
	t.Cleanup(tr.CloseIdleConnections)
	return ln.Addr().String(), client
}

func get(t *testing.T, client *http.Client, method, addr, host, path string, body io.Reader) (*http.Response, string, error) {
	t.Helper()
	r, err := http.NewRequest(method, "https://"+addr+path, body)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = host
	resp, err := client.Do(r)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

// The gate's own TLS listener is as good as net/http's: both protocols,
// bodies in both directions, and the server name the gate checks.
func TestTLSListener(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Methods: []string{"GET", "POST"}, Rate: "100000/s"})
	addr, client := w.serveTLS(t, NewConnLimiter(0, 0, 0))
	for _, proto := range []string{"HTTP/2.0", "HTTP/1.1"} {
		tr := client.Transport.(*http.Transport).Clone()
		c := &http.Client{Transport: tr}
		if proto == "HTTP/1.1" {
			tr.ForceAttemptHTTP2, tr.TLSClientConfig.NextProtos = false, []string{"http/1.1"}
		}
		resp, body, err := get(t, c, "POST", addr, host, "/up", bytes.NewReader(make([]byte, 3<<20)))
		if err != nil || resp.StatusCode != 200 || resp.Proto != proto || !strings.Contains(body, fmt.Sprintf(`"body":%d`, 3<<20)) {
			t.Fatalf("%s: a 3 MiB upload: %v %v %.200s", proto, resp, err, body)
		}
		var wg sync.WaitGroup
		for range 50 {
			wg.Go(func() {
				if resp, _, err := get(t, c, "GET", addr, host, "/", nil); err != nil || resp.StatusCode != 200 {
					t.Errorf("%s: %v %v", proto, resp, err)
				}
			})
		}
		wg.Wait()
		tr.CloseIdleConnections()
		// On new connections, whose server name is not the Host's.
		tr = tr.Clone()
		tr.TLSClientConfig.ServerName = "example.com"
		if resp, _, err := get(t, &http.Client{Transport: tr}, "GET", addr, host, "/", nil); err != nil || resp.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("%s: a Host that is not the server name: %v %v", proto, resp, err)
		}
		tr.CloseIdleConnections()
	}
	// A connection for an ACME challenge ends with its handshake.
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"acme-tls/1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, err := io.ReadAll(c); len(b) != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a request on a challenge's connection: %q %v", b, err)
	}
}

// h2Frame is an HTTP/2 frame (RFC 9113, section 4.1).
func h2Frame(typ, flags byte, stream uint32, p []byte) []byte {
	b := []byte{byte(len(p) >> 16), byte(len(p) >> 8), byte(len(p)), typ, flags}
	return append(binary.BigEndian.AppendUint32(b, stream), p...)
}

// What the server reads is what the client sent, however either cuts it up,
// and no read goes past the end of a frame.
func TestTLSConnReads(t *testing.T) {
	donor := httptest.NewTLSServer(nil)
	defer donor.Close()
	rnd := rand.New(rand.NewPCG(1, 2))
	want := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	ends := map[int]bool{len(want): true}
	for range 300 {
		p := make([]byte, rnd.IntN(3)*rnd.IntN(6000))
		for i := range p {
			p[i] = byte(rnd.Uint32())
		}
		want = append(want, h2Frame(byte(rnd.IntN(10)), 0, rnd.Uint32(), p)...)
		ends[len(want)] = true
	}
	near, far := net.Pipe()
	defer near.Close()
	l := NewConnLimiter(0, 0, 0)
	server := &tlsConn{Conn: tls.Server(near, &tls.Config{Certificates: donor.TLS.Certificates, NextProtos: []string{"h2"}}), lc: &limitedConn{Conn: near, l: l}}
	go func() {
		c := tls.Client(far, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		for rest := want; len(rest) > 0; {
			n := min(len(rest), 1+rnd.IntN(20000))
			if _, err := c.Write(rest[:n]); err != nil {
				return
			}
			rest = rest[n:]
		}
		c.Close()
	}()
	var got []byte
	sizes := rand.New(rand.NewPCG(3, 4))
	for {
		p := make([]byte, 1+sizes.IntN(5000))
		n, err := server.Read(p)
		for i := 1; i < n; i++ {
			if ends[len(got)+i] {
				t.Fatalf("a read of %d bytes at %d goes past the end of a frame", n, len(got))
			}
		}
		got = append(got, p[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("read %d bytes that are not the %d sent", len(got), len(want))
	}
}

// While the process is over its bound a request waits; it is read when the
// memory is there again, and in the end even if it never is.
func TestRequestsWaitForMemory(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	l := NewConnLimiter(0, 0, 0)
	var held atomic.Uint64
	l.memory, l.wait = held.Load, 500*time.Millisecond
	l.SetMemory(100)
	addr, client := w.serveTLS(t, l)
	ask := func() time.Duration {
		t.Helper()
		start := time.Now()
		if resp, _, err := get(t, client, "GET", addr, host, "/", nil); err != nil || resp.StatusCode != 200 || resp.ProtoMajor != 2 {
			t.Fatalf("%v %v", resp, err)
		}
		return time.Since(start)
	}
	ask()
	held.Store(101)
	time.Sleep(2 * memoryFresh)
	if d := ask(); d < l.wait { // no GuardMemory yet
		t.Fatalf("a request went on after %s with the process over its bound", d)
	}
	// With GuardMemory it goes on when the memory is there again. What is
	// held here is garbage: gone by the second look, and nothing is closed
	// for it.
	l.wait = memoryWait
	var looks atomic.Int32
	l.memory = func() uint64 {
		if looks.Add(1) > 2 {
			held.Store(50)
		}
		return held.Load()
	}
	l.lookMu.Lock()
	l.lookAt = time.Time{}
	l.lookMu.Unlock()
	logs := &logBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	served := w.hits.Load()
	done := make(chan time.Duration)
	go func() { done <- ask() }()
	time.Sleep(50 * time.Millisecond)
	if w.hits.Load() != served {
		t.Fatal("the request was served with the process over its bound")
	}
	go func() { l.GuardMemory(ctx, slog.New(slog.NewTextHandler(logs, nil))); close(ended) }()
	if d := <-done; d >= memoryWait/2 {
		t.Fatalf("a request waited %s for memory that was there again", d)
	}
	cancel()
	<-ended
	if logs.String() != "" || l.Conns() != 1 {
		t.Fatalf("%d connections, want the one; log: %s", l.Conns(), logs)
	}
	// While GuardMemory is at work a request waits, whatever is held by now.
	l.setShedding(true)
	go func() { done <- ask() }()
	select {
	case <-done:
		t.Fatal("a request went on while connections were being closed")
	case <-time.After(50 * time.Millisecond):
	}
	l.setShedding(false)
	<-done
}

// When there is room again, the requests that waited for it are read in the
// order of what their connections hold: a visitor's goes at once, however many
// others wait, and those of a client that holds many only if there still is
// room then.
func TestWaitForMemoryLeastFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewConnLimiter(0, 0, 0)
		var held atomic.Uint64
		l.memory = func() uint64 { return held.Load() << 20 }
		l.SetMemory(100 << 20)
		held.Store(101)
		var mu sync.Mutex
		var room time.Time
		read := map[string][]time.Duration{} // how long after there was room
		conn := func(addr string, requests int) *limitedConn {
			lc, _, ok := l.testAdmit(addr)
			if !ok {
				t.Fatal("refused")
			}
			t.Cleanup(func() { lc.Close() }) // ends what still waits, if the test fails
			for range requests {
				l.ConnState(lc, http.StateActive)
				lc.atUpstream()
			}
			return lc
		}
		ask := func(name string, lc *limitedConn, times int) {
			go func() {
				for range times {
					if l.waitForMemory(lc) == nil {
						mu.Lock()
						read[name] = append(read[name], time.Since(room))
						mu.Unlock()
					}
				}
			}()
		}
		reads := func(want map[string][]time.Duration) {
			t.Helper()
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if !maps.EqualFunc(read, want, slices.Equal) {
				t.Fatalf("read %v, want %v", read, want)
			}
			clear(read)
		}
		makeRoom := func(then uint64) {
			l.setShedding(true)
			time.Sleep(300 * time.Millisecond)
			mu.Lock()
			room = time.Now()
			mu.Unlock()
			held.Store(then) // before anyone could look
			l.setShedding(false)
		}
		const ms = time.Millisecond
		l.setShedding(true)
		for i := range 100 {
			ask("flood", conn(fmt.Sprintf("198.18.%d.1:1", i), 30), 1)
		}
		ask("busy", conn("192.0.2.1:1", 3), 1)
		ask("visitor", conn("203.0.113.7:1", 0), 1)
		reads(nil)

		// Taken again at once: what was made goes to whoever holds nothing.
		makeRoom(101)
		reads(map[string][]time.Duration{"visitor": {0}})
		time.Sleep(200 * ms)
		reads(nil)

		// There for a while: the next in line has its turn too.
		makeRoom(50)
		time.Sleep(3 * ms)
		reads(map[string][]time.Duration{"busy": {3 * ms}})
		held.Store(101)
		time.Sleep(200 * ms)
		reads(nil)

		// There for long enough: everyone.
		makeRoom(50)
		time.Sleep(200 * ms)
		reads(map[string][]time.Duration{"flood": slices.Repeat([]time.Duration{30 * ms}, 100)})

		// What a connection has read since counts as well, and only since.
		c := conn("203.0.113.8:1", 0)
		makeRoom(50)
		ask("many", c, 4)
		time.Sleep(3 * ms)
		reads(map[string][]time.Duration{"many": {0, 1 * ms, 2 * ms, 3 * ms}})
		makeRoom(50)
		ask("again", c, 2)
		time.Sleep(ms)
		reads(map[string][]time.Duration{"again": {0, 1 * ms}})
		time.Sleep(200 * ms)
		ask("later", c, 4)
		reads(map[string][]time.Duration{"later": slices.Repeat([]time.Duration{200*ms + ms}, 4)})

		// Nor do they take turns when GuardMemory had only looked.
		l.setShedding(false)
		ask("any time", conn("192.0.2.2:1", 30), 4)
		reads(map[string][]time.Duration{"any time": slices.Repeat([]time.Duration{200*ms + ms}, 4)})
	})
}

// While requests are read by turn, no more go at one look at the memory than
// the bound has some room for; and where it hasn't room for a request on every
// connection, nobody's turn is later than another's.
func TestWaitForMemoryPerLook(t *testing.T) {
	const (
		bound  = 100 << 20
		look   = bound / memoryShare / requestWeight
		fits   = bound / (connWeight + requestWeight)
		ms     = time.Millisecond
		fresh  = memoryFresh
		taken  = bound + 1
		plenty = bound / 2
	)
	for _, c := range []struct {
		name         string
		conns, holds int
		then         uint64 // what is held once room was made
		want         map[time.Duration]int
	}{
		{"room for all", fits, 0, plenty, map[time.Duration]int{0: look, fresh: fits - look}},
		{"room taken again", fits, 0, taken, map[time.Duration]int{0: look}},
		{"in turn", fits, 3, plenty, map[time.Duration]int{3 * ms: look, 3*ms + fresh: fits - look}},
		{"too many for turns", fits + 1, 3, plenty, map[time.Duration]int{0: look, fresh: fits + 1 - look}},
	} {
		synctest.Test(t, func(t *testing.T) {
			l := NewConnLimiter(0, 0, 0)
			held := uint64(taken)
			l.memory = func() uint64 { return held }
			l.SetMemory(bound)
			l.setShedding(true)
			var mu sync.Mutex
			var room time.Time
			read := map[time.Duration]int{} // how many so long after there was room
			for i := range c.conns {
				lc, _, ok := l.testAdmit(fmt.Sprintf("198.18.%d.%d:1", i/250, i%250))
				if !ok {
					t.Fatal("refused")
				}
				defer lc.Close()
				for range c.holds {
					l.ConnState(lc, http.StateActive)
					lc.atUpstream()
				}
				go func() {
					if l.waitForMemory(lc) == nil {
						mu.Lock()
						defer mu.Unlock()
						read[time.Since(room)]++
					}
				}()
			}
			synctest.Wait()
			mu.Lock()
			room, held = time.Now(), c.then
			mu.Unlock()
			l.setShedding(false)
			time.Sleep(memoryTurns * memoryTurn / 2)
			mu.Lock()
			defer mu.Unlock()
			if !maps.Equal(read, c.want) {
				t.Errorf("%s: read %v, want %v", c.name, read, c.want)
			}
		})
	}
}

// A request that waits asks for a look at the memory, and waits no longer
// than its connection is there.
func TestWaitForMemoryEndsWithTheConnection(t *testing.T) {
	l := NewConnLimiter(0, 0, 0)
	l.memory = func() uint64 { return 101 }
	l.SetMemory(100)
	c, _, ok := l.testAdmit("198.51.100.1:1")
	if !ok {
		t.Fatal("refused")
	}
	start := time.Now()
	ended := make(chan error)
	go func() { ended <- l.waitForMemory(c) }()
	select {
	case <-l.asked:
	case err := <-ended:
		t.Fatalf("the request did not wait: %v", err)
	}
	c.Close()
	if err := <-ended; !errors.Is(err, net.ErrClosed) || time.Since(start) >= memoryWait {
		t.Fatalf("a request on a closed connection waited %s: %v", time.Since(start), err)
	}
}

// Over the bound, a client that takes none of its answers loses its
// connection, and a request at an upstream on another goes on.
func TestUntakenAnswersMakeRoom(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	l := NewConnLimiter(0, 0, 0)
	var held atomic.Uint64
	l.memory = func() uint64 { return held.Load() * uint64(l.Conns()) }
	l.SetMemory(100)
	addr, client := w.serveTLS(t, l)
	atUpstream := make(chan string, 1)
	go func() {
		resp, _, err := get(t, client, "GET", addr, host, "/hold", nil)
		atUpstream <- fmt.Sprint(resp != nil && resp.StatusCode == 200, err)
	}()
	eventually(t, "the request at the upstream", func() bool { return w.held.Load() == 1 })

	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// No window for any answer's body (SETTINGS_INITIAL_WINDOW_SIZE 0), and
	// a request for a host no route has.
	const none = "none.midway.test"
	out := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), h2Frame(4, 0, 0, []byte{0, 4, 0, 0, 0, 0})...)
	c.Write(append(out, h2Frame(1, 5, 1, append([]byte{0x82, 0x87, 0x84, 0x01, byte(len(none))}, none...))...))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	for typ := byte(0); typ != 1; { // until the answer's headers
		var h [9]byte
		if _, err := io.ReadFull(br, h[:]); err != nil {
			t.Fatal(err)
		}
		typ = h[3]
		io.CopyN(io.Discard, br, int64(h[0])<<16|int64(h[1])<<8|int64(h[2]))
	}
	eventually(t, "two busy connections", func() bool { return busyConns(l) == 2 })
	held.Store(60) // for each: one fits the bound
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.GuardMemory(ctx, slog.New(slog.DiscardHandler))
	if _, err := io.Copy(io.Discard, br); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the connection that takes no answer is still open")
	}
	w.letGo()
	if got := <-atUpstream; got != "true <nil>" {
		t.Fatalf("the request at the upstream: %s", got)
	}
}
