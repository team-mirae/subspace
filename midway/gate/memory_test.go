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
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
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

func TestHostMemory(t *testing.T) {
	files := map[string]string{}
	read := func(name string) ([]byte, error) {
		if s, ok := files[name]; ok {
			return []byte(s), nil
		}
		return nil, errors.New("no such file")
	}
	if n := memoryOf(read); n != 0 {
		t.Fatalf("no files: %d", n)
	}
	files["/proc/meminfo"] = "MemTotal:        1900000 kB\nMemFree:          100000 kB\n"
	if n := memoryOf(read); n != 1900000<<10 {
		t.Fatalf("host: %d", n)
	}
	files["/proc/self/cgroup"] = "0::/system.slice/midway.service\n"
	files["/sys/fs/cgroup/system.slice/midway.service/memory.max"] = "max\n"
	if n := memoryOf(read); n != 1900000<<10 {
		t.Fatalf("no limit on the group: %d", n)
	}
	files["/sys/fs/cgroup/system.slice/midway.service/memory.max"] = "536870912\n"
	if n := memoryOf(read); n != 512<<20 {
		t.Fatalf("a limit on the group: %d", n)
	}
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
	if cs := l.closeSome(true); len(cs) != 0 {
		t.Fatalf("%d connections rest, with only a WebSocket open", len(cs))
	}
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
