// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// http2Settings reads the settings the server sends on a new HTTP/2
// connection.
func http2Settings(t *testing.T, c net.Conn) map[uint16]uint32 {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"); err != nil {
		t.Fatal(err)
	}
	var head [9]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		t.Fatal(err)
	}
	if head[3] != 4 { // SETTINGS, always the first frame
		t.Fatalf("the first frame has type %d", head[3])
	}
	b := make([]byte, int(head[0])<<16|int(head[1])<<8|int(head[2]))
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	got := map[uint16]uint32{}
	for ; len(b) >= 6; b = b[6:] {
		got[binary.BigEndian.Uint16(b)] = binary.BigEndian.Uint32(b[2:])
	}
	return got
}

// A node's connection may have 32 requests in flight, every other one 4;
// neither may send a frame over 16 KiB or headers over 16 KiB, and one
// without a certificate may not send much of a body nobody reads.
func TestHTTP2LimitsPerKind(t *testing.T) {
	const streams, window, frame, headers = 3, 4, 5, 6 // RFC 9113, 6.5.2
	s := newSlotsServer(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits())
	for _, k := range []struct {
		node bool
		want map[uint16]uint32
	}{
		{false, map[uint16]uint32{streams: 4, window: 64 << 10, frame: 16 << 10, headers: 16<<10 + 320}},
		{true, map[uint16]uint32{streams: 32, window: 1 << 20, frame: 16 << 10, headers: 16<<10 + 320}},
	} {
		c, err := s.dialProto("192.0.2.1", k.node, "h2")
		if err != nil {
			t.Fatal(err)
		}
		got := http2Settings(t, c)
		c.Close()
		for id, want := range k.want {
			if got[id] != want {
				t.Errorf("node %v: setting %d is %d, want %d", k.node, id, got[id], want)
			}
		}
	}
}

// client is an HTTP client to s, over HTTP/2.
func (s *slotsServer) client(node bool) *http.Client {
	var p http.Protocols
	p.SetHTTP2(true)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Protocols: &p,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return s.dialProto("192.0.2.1", node, "h2")
		}}}
}

// heldRequests is a handler whose requests wait until they are let go.
type heldRequests struct {
	mu        sync.Mutex
	now, most int
	free      chan struct{}
}

func (h *heldRequests) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.now++
	h.most = max(h.most, h.now)
	h.mu.Unlock()
	<-h.free
	h.mu.Lock()
	h.now--
	h.mu.Unlock()
	fmt.Fprint(w, r.Proto)
}

// reached waits for n requests to be waiting, a moment longer for one too
// many to show, and returns the most there were at once.
func (h *heldRequests) reached(n int) int {
	look := func() (int, int) { h.mu.Lock(); defer h.mu.Unlock(); return h.now, h.most }
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if now, _ := look(); now >= n {
			break
		}
	}
	time.Sleep(50 * time.Millisecond)
	_, most := look()
	return most
}

// What the limits are for: of twelve requests sent at once on a connection,
// the server takes four, or all of them if the connection is a node's. The
// connection is in the pool of its kind, and gives back its place and its
// goroutines when it closes.
func TestRequestsInFlightPerKind(t *testing.T) {
	for _, k := range []struct {
		node bool
		want int
	}{{false, 4}, {true, 12}} {
		h := &heldRequests{free: make(chan struct{})}
		s := newSlotsServerFor(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits(), h.ServeHTTP)
		before := runtime.NumGoroutine()
		c, err := s.dialProto("192.0.2.1", k.node, "h2")
		if err != nil {
			t.Fatal(err)
		}
		http2Settings(t, c)
		var send []byte
		for i := range 12 {
			// HEADERS with END_STREAM and END_HEADERS: GET, https, /, and
			// the authority "x" (RFC 7541, appendix A).
			send = append(send, 0, 0, 6, 1, 5, 0, 0, 0, byte(2*i+1), 0x82, 0x87, 0x84, 0x41, 1, 'x')
		}
		if _, err := c.Write(send); err != nil {
			t.Fatal(err)
		}
		if most := h.reached(k.want); most != k.want {
			t.Errorf("node %v: %d requests in flight at once, want %d", k.node, most, k.want)
		}
		if st := s.pools.Stats(); st.Pending != 0 || st.Nodes+st.Anonymous != 1 || (st.Nodes == 1) != k.node {
			t.Errorf("node %v: pools %+v", k.node, st)
		}
		close(h.free)
		c.Close()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			st := s.pools.Stats()
			if st.Nodes+st.Anonymous+st.Pending == 0 && runtime.NumGoroutine() <= before {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("node %v: after the connection closed: pools %+v, %d goroutines, %d before", k.node, st, runtime.NumGoroutine(), before)
			}
		}
	}
}

// A client with more to ask at once than its connection carries still gets
// every answer: it waits, or opens another one (as net/http's does).
func TestManyRequestsAtOnce(t *testing.T) {
	s := newSlotsServer(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits())
	for node, n := range map[bool]int{false: 10, true: 36} {
		hc := s.client(node)
		get := func() error {
			resp, err := hc.Get("https://" + s.addr)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
					err = fmt.Errorf("%s %s", resp.Proto, resp.Status)
				}
			}
			return err
		}
		if err := get(); err != nil { // the page, before what it asks for
			t.Fatal(err)
		}
		errs := make(chan error, n)
		for range n {
			go func() { errs <- get() }()
		}
		for range n {
			if err := <-errs; err != nil {
				t.Errorf("node %v: %v", node, err)
			}
		}
		hc.CloseIdleConnections()
	}
}

// Headers a browser may well send are taken, longer ones refused, over
// either protocol and whoever sends them.
func TestLongHeaders(t *testing.T) {
	s := newSlotsServer(t, connLimits{nodeTotal: 64, nodePerClient: 32, anonTotal: 64, anonPerClient: 32}.limits())
	for _, proto := range []string{"http/1.1", "h2"} {
		for _, node := range []bool{false, true} {
			for size, want := range map[int]int{12 << 10: 200, 24 << 10: 431} {
				hc := s.client(node)
				if proto != "h2" {
					hc.Transport = &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
						return s.dialProto("192.0.2.1", node, proto)
					}}
				}
				req, _ := http.NewRequest("GET", "https://"+s.addr, nil)
				// In crumbs, as HTTP/2 clients send a long one.
				req.Header.Set("Cookie", strings.TrimSuffix(strings.Repeat("a="+strings.Repeat("b", 1020)+"; ", size>>10), "; "))
				resp, err := hc.Do(req)
				if err != nil {
					// A client that reads the limit first doesn't send
					// them at all.
					if want == 431 && proto == "h2" && strings.Contains(err.Error(), "header list larger") {
						continue
					}
					t.Errorf("%s, node %v, %d bytes: %v", proto, node, size, err)
					continue
				}
				resp.Body.Close()
				if resp.StatusCode != want {
					t.Errorf("%s, node %v, %d bytes: %d, want %d", proto, node, size, resp.StatusCode, want)
				}
				hc.CloseIdleConnections()
			}
		}
	}
}

// A request may have maxHeaderFields header fields, and announce as many
// trailers, over either protocol and whoever sends it. (A field is one byte
// on the wire once it was sent, and a place in a map of the server's.)
func TestManyHeaderFields(t *testing.T) {
	s := newSlotsServer(t, connLimits{nodeTotal: 64, nodePerClient: 32, anonTotal: 64, anonPerClient: 32}.limits())
	names := func(n int) http.Header {
		h := http.Header{}
		for i := range n {
			h[fmt.Sprintf("X%d", i)] = []string{"1"}
		}
		return h
	}
	for _, proto := range []string{"http/1.1", "h2"} {
		for _, node := range []bool{false, true} {
			for _, c := range []struct{ fields, trailers, want int }{
				{maxHeaderFields - 20, 0, 200}, // the client adds some of its own
				{maxHeaderFields + 1, 0, 431},
				{0, maxHeaderFields, 200},
				{0, maxHeaderFields + 1, 431},
			} {
				if c.trailers > 0 && proto != "h2" {
					continue // HTTP/1.1 has room for them only once the body was read
				}
				// A refusal ends the connection: each request has its own.
				tr := &http.Transport{ForceAttemptHTTP2: proto == "h2", DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
					return s.dialProto("192.0.2.1", node, proto)
				}}
				req, _ := http.NewRequest("POST", "https://"+s.addr, io.NopCloser(strings.NewReader("{}")))
				req.Header, req.Trailer = names(c.fields), names(c.trailers)
				resp, err := tr.RoundTrip(req)
				if err != nil && c.trailers > 0 && c.want == 431 {
					continue // the trailers themselves came before the answer left
				}
				if err != nil {
					t.Errorf("%s, node %v, %d fields and %d trailers: %v", proto, node, c.fields, c.trailers, err)
					continue
				}
				resp.Body.Close()
				tr.CloseIdleConnections()
				if resp.StatusCode != c.want {
					t.Errorf("%s, node %v, %d fields and %d trailers: %d, want %d", proto, node, c.fields, c.trailers, resp.StatusCode, c.want)
				}
			}
		}
	}
}

// A shutdown waits for the requests in flight on HTTP/2 connections of
// either kind, and takes no new one.
func TestShutdownWaitsForHTTP2(t *testing.T) {
	arrived, release := make(chan struct{}, 2), make(chan struct{})
	s := newSlotsServerFor(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits(),
		func(w http.ResponseWriter, r *http.Request) {
			arrived <- struct{}{}
			<-release
			io.WriteString(w, "done")
		})
	answers := make(chan error, 2)
	for _, node := range []bool{false, true} {
		go func() {
			resp, err := s.client(node).Get("https://" + s.addr)
			if err == nil {
				var b []byte
				b, err = io.ReadAll(resp.Body)
				resp.Body.Close()
				if err == nil && string(b) != "done" {
					err = fmt.Errorf("answer %q", b)
				}
			}
			answers <- err
		}()
	}
	<-arrived
	<-arrived
	down := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		down <- s.srv.Shutdown(ctx)
	}()
	select {
	case err := <-down:
		t.Fatalf("shut down with two requests in flight: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if c, err := s.dialProto("192.0.2.2", false, "h2"); err == nil {
		c.Close()
		t.Error("a connection was taken during the shutdown")
	}
	close(release)
	for range 2 {
		if err := <-answers; err != nil {
			t.Error(err)
		}
	}
	if err := <-down; err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatal(err)
	}
}

// The runtime's limit is below what the server may use, and there is none
// where that isn't known.
func TestSoftLimit(t *testing.T) {
	if n := softLimit(0); n != 0 {
		t.Fatalf("nothing known: %d", n)
	}
	if n := softLimit(1 << 30); n != 768<<20 {
		t.Fatalf("1 GiB: %d", n)
	}
}

var _ net.Conn = (*handedConn)(nil)
var _ interface{ ConnectionState() tls.ConnectionState } = (*handedConn)(nil)
