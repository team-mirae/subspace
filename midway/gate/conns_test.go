// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// A few sites holding busy connections (slow requests that never go idle)
// can't fill the listener and keep everyone else out: once full, a
// newcomer from a smaller site closes the longest-busy connection of the
// site holding the most, if that site is over its fair share (round-6
// #180).
func TestConnLimiterFairShare(t *testing.T) {
	l := NewConnLimiter(0, 0, 0)
	clk := time.Unix(1000, 0)
	l.now = func() time.Time { clk = clk.Add(time.Millisecond); return clk }
	type held struct {
		c  *limitedConn
		tc *testConn
	}
	var hogs []held
	for site := range 16 {
		for host := 1; host <= 4; host++ {
			for i := range 64 {
				lc, tc, ok := l.testAdmit(fmt.Sprintf("198.51.%d.%d:%d", site, host, 1000+i))
				if !ok {
					t.Fatalf("connection %d refused within the limits", len(hogs))
				}
				l.ConnState(lc, http.StateActive)
				hogs = append(hogs, held{lc, tc})
			}
		}
	}
	if l.Conns() != DefaultMaxConns {
		t.Fatalf("%d connections", l.Conns())
	}
	closed := func() (n int) {
		for _, h := range hogs {
			if h.tc.closed {
				n++
			}
		}
		return n
	}

	// A visitor from elsewhere gets in, and one busy connection of the
	// biggest sites makes room: the one busy longest.
	v, vtc, ok := l.testAdmit("203.0.113.7:5555")
	if !ok {
		t.Fatal("a visitor is refused while 16 sites hold every connection busy")
	}
	l.ConnState(v, http.StateActive)
	if closed() != 1 || l.Conns() != DefaultMaxConns {
		t.Fatalf("%d busy connections closed for one visitor, %d held", closed(), l.Conns())
	}
	var gone held
	for _, h := range hogs {
		if h.tc.closed {
			gone = h
		}
	}
	for _, h := range hogs {
		if !h.tc.closed && h.c.site == gone.c.site && h.c.since.Before(gone.c.since) {
			t.Fatal("not the longest-busy connection of its site was closed")
		}
	}

	// The site that lost one can't take it back from the others: that
	// would only move the excess around.
	if _, _, ok := l.testAdmit(gone.c.src.String() + ":9999"); ok {
		t.Fatal("a site at its peers' count closed one of theirs")
	}
	// Newcomers from fresh sites keep getting in (more sites, smaller fair
	// shares), and the visitor, holding one, is never the one to go.
	for i := range 200 {
		if _, _, ok := l.testAdmit(fmt.Sprintf("192.0.2.%d:1", i)); !ok {
			t.Fatalf("newcomer %d refused", i)
		}
	}
	if vtc.closed {
		t.Fatal("the visitor's busy connection was closed for the big sites' newcomers")
	}
	if l.Conns() != DefaultMaxConns {
		t.Fatalf("%d connections", l.Conns())
	}

	// Small cases: two sites holding 2 of 4 each are over a third, the
	// share once a newcomer's site is counted.
	l = NewConnLimiter(4, 2, 2)
	for _, a := range []string{"198.51.100.1:1", "198.51.100.1:2", "198.51.101.1:1", "198.51.101.1:2"} {
		lc, _, ok := l.testAdmit(a)
		if !ok {
			t.Fatal("refused within the limits")
		}
		l.ConnState(lc, http.StateActive)
	}
	if _, _, ok := l.testAdmit("198.51.102.1:1"); !ok {
		t.Fatal("2 of 4 from each of 2 sites is over a third, the share with the newcomer's")
	}
	l = NewConnLimiter(4, 1, 1)
	for _, a := range []string{"198.51.100.1:1", "198.51.101.1:1", "198.51.102.1:1", "198.51.103.1:1"} {
		lc, _, _ := l.testAdmit(a)
		l.ConnState(lc, http.StateActive)
	}
	// Each holds 1 of 4: a fifth site's share would be 0, but the newcomer
	// would then hold as much as the one it displaced.
	if _, _, ok := l.testAdmit("198.51.104.1:1"); ok {
		t.Fatal("a site with one busy connection lost it to a newcomer that would hold as much")
	}
}

// A client that takes a large response, or sends a large body, at a crawl
// is cut off once it falls below the slowest rate allowed, even though no
// single read or write stands still for the idle deadline (round-6 #180).
// Waiting on the upstream doesn't count against the client.
func TestSlowTransferCut(t *testing.T) {
	const host = "app.midway.test"
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2)+"/response", func(t *testing.T) {
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
			w.g.writeIdle, w.g.readIdle = 10*time.Second, 10*time.Second
			w.g.minRate, w.g.progressGrace = 16<<20, 300*time.Millisecond
			srv, client := w.serve(t, h2)
			resp, err := client.Do(w.request(t, srv, "GET", host, "/big", nil))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			// 1 KB every 20 ms: always moving, far below the rate.
			stop := make(chan struct{})
			crawled := make(chan struct{})
			go func() {
				defer close(crawled)
				buf := make([]byte, 1024)
				for {
					select {
					case <-stop:
						return
					case <-time.After(20 * time.Millisecond):
					}
					if _, err := io.ReadFull(resp.Body, buf); err != nil {
						return
					}
				}
			}()
			select {
			case err := <-w.bigDone:
				if err == nil {
					t.Fatal("the upstream's response ran to the end")
				}
			case <-time.After(8 * time.Second):
				t.Fatal("a client reading at a crawl holds its response, and the upstream connection")
			}
			close(stop)
			<-crawled
			// What was on the way still arrives; then the response breaks off.
			if _, err := io.Copy(io.Discard, resp.Body); err == nil {
				t.Fatal("the response ended cleanly")
			}
		})
		t.Run(protoName(h2)+"/body", func(t *testing.T) {
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Methods: []string{"POST"}})
			w.g.writeIdle, w.g.readIdle = 10*time.Second, 10*time.Second
			w.g.minRate, w.g.progressGrace = 1<<20, 300*time.Millisecond
			srv, client := w.serve(t, h2)
			pr, pw := io.Pipe()
			defer pw.Close()
			go func() {
				for range 400 { // 20 s at this pace
					if _, err := pw.Write([]byte("0123456789")); err != nil {
						return
					}
					time.Sleep(50 * time.Millisecond)
				}
				pw.Close()
			}()
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			resp, err := client.Do(w.request(t, srv, "POST", host, "/up", pr).WithContext(ctx))
			if err != nil {
				t.Fatalf("crawling upload: no answer: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusRequestTimeout {
				t.Fatalf("crawling upload: %d", resp.StatusCode)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("crawling upload held for %s", d)
			}
		})
		t.Run(protoName(h2)+"/quiet", func(t *testing.T) {
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
			w.g.minRate, w.g.progressGrace = 16<<20, 100*time.Millisecond
			w.ssePause = 600 * time.Millisecond
			srv, client := w.serve(t, h2)
			resp, err := client.Do(w.request(t, srv, "GET", host, "/sse", nil))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil || !strings.Contains(string(b), "data: 2\n") {
				t.Fatalf("a quiet upstream counted against the client: %q %v", b, err)
			}
		})
	}
}

// One site may have only so many WebSockets open; the rest of its
// requests, and other sites' WebSockets, are unaffected (round-6 #180).
func TestWebSocketsPerSite(t *testing.T) {
	const host = "ws.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	opened, ended := w.echoUpgrades()
	w.g.SetMaxUpgradesPerSite(2)
	srv, _ := w.serve(t, false)
	a := w.upgrade(t, srv, host)
	b := w.upgrade(t, srv, host)
	a.echo("a")
	b.echo("b")
	if _, status := w.tryUpgrade(t, srv, host); !strings.Contains(status, "429") {
		t.Fatalf("a third WebSocket from one site: %q", status)
	}
	if opened.Load() != 2 {
		t.Fatalf("%d upgrades reached the upstream", opened.Load())
	}
	if rec := w.do("GET", host, "/", nil, ""); rec.Code != 200 {
		t.Fatalf("a plain request from the same site: %d", rec.Code)
	}
	// Closing one gives its place back.
	a.c.Close()
	deadline := time.Now().Add(3 * time.Second)
	for ended.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	var status string
	for time.Now().Before(deadline) {
		var c *upgraded
		if c, status = w.tryUpgrade(t, srv, host); strings.HasPrefix(status, "HTTP/1.1 101") {
			c.echo("c")
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("a place given back is not taken again: %q", status)
}

// Round 11: an address is often many people's (a carrier's NAT), and one of
// them holding the address's share of connections idle kept everyone else
// behind it off every route, at the cost of a connection every two seconds.
// A client at its share makes room with its own longest-idle connection, or
// if none is idle with the one longest without a request at an upstream;
// the newcomer is refused only when all of them have one there. A site
// likewise.
func TestConnLimiterMakesRoomWithinAClientsShare(t *testing.T) {
	l := NewConnLimiter(0, 4, 6)
	clk := time.Unix(1000, 0)
	l.now = func() time.Time { clk = clk.Add(time.Millisecond); return clk }
	type held struct {
		c  *limitedConn
		tc *testConn
	}
	var idle []held
	for i := range 4 { // the address's whole share, held idle
		lc, tc, ok := l.testAdmit(fmt.Sprintf("198.51.100.7:%d", 1000+i))
		if !ok {
			t.Fatal("refused within the share")
		}
		idle = append(idle, held{lc, tc})
	}
	v, _, ok := l.testAdmit("198.51.100.7:2000")
	if !ok {
		t.Fatal("another connection from an address whose share is held idle was refused")
	}
	if !idle[0].tc.closed || idle[1].tc.closed {
		t.Fatal("room was not made with the address's longest-idle connection")
	}
	if l.Conns() != 4 {
		t.Fatalf("%d connections, want the share of 4", l.Conns())
	}
	// All of the share at an upstream: nothing to close, the newcomer goes.
	l.ConnState(v, http.StateActive)
	v.atUpstream()
	var done []func()
	for _, h := range idle[1:] {
		l.ConnState(h.c, http.StateActive)
		done = append(done, h.c.atUpstream())
	}
	if _, _, ok := l.testAdmit("198.51.100.7:2001"); ok {
		t.Fatal("a connection past a share that is all at an upstream was admitted")
	}
	// Two of them are still busy, but their requests' upstreams have
	// answered: the one that answered first makes room.
	done[1]()
	done[0]()
	n, _, ok := l.testAdmit("198.51.100.7:2002")
	if !ok || !idle[2].tc.closed || idle[1].tc.closed || idle[3].tc.closed {
		t.Fatalf("admitted %v, and not the longest-resting connection made room", ok)
	}
	l.ConnState(n, http.StateActive)
	n.atUpstream()
	// The site's share: three more addresses of the /24 fill it (4 + 2),
	// and the next one makes room with the site's longest-idle connection.
	a, atc, _ := l.testAdmit("198.51.100.8:1")
	if _, _, ok := l.testAdmit("198.51.100.9:1"); !ok || a == nil {
		t.Fatal("refused within the site's share")
	}
	if _, _, ok := l.testAdmit("198.51.100.10:1"); !ok || !atc.closed {
		t.Fatalf("at the site's share: admitted %v, its longest-idle connection closed %v", ok, atc.closed)
	}
	if l.Conns() != 6 {
		t.Fatalf("%d connections, want the site's 6", l.Conns())
	}
}

// serveLimited is serve with the listener behind l.
func (w *world) serveLimited(t *testing.T, h2 bool, l *ConnLimiter) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(w.g)
	srv.Listener = l.Listener(srv.Listener)
	l.Attach(srv.Config)
	if h2 {
		srv.EnableHTTP2 = true
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	t.Cleanup(w.letGo)
	return srv
}

// fresh sends one request on a connection of its own.
func fresh(srv *httptest.Server, r *http.Request) (int, error) {
	tr := srv.Client().Transport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(r)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// Requests the gate has refused don't hold an address's connections, even
// while their bodies are still to come; requests at an upstream do.
func TestRefusedRequestsLeaveRoom(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	l := NewConnLimiter(0, 4, 0)
	srv := w.serveLimited(t, false, l)
	open := func(req string) net.Conn {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		io.WriteString(c, req)
		return c
	}
	for range 4 { // the route takes no POST
		open("POST /up HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 1000\r\n\r\n")
	}
	eventually(t, "four busy connections", func() bool { return busyConns(l) == 4 })
	if code, err := fresh(srv, w.request(t, srv, "GET", host, "/", nil)); code != 200 {
		t.Fatalf("the address's next connection, with four refused requests open: %d %v", code, err)
	}
	for i := range 4 {
		open("GET /hold HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
		eventually(t, "a request at the upstream", func() bool { return w.held.Load() == int32(i+1) })
	}
	if code, err := fresh(srv, w.request(t, srv, "GET", host, "/", nil)); err == nil {
		t.Fatalf("a connection past a share that is all at the upstream was admitted: %d", code)
	}
}

func busyConns(l *ConnLimiter) (n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for c := range l.conns {
		if !c.idle {
			n++
		}
	}
	return n
}
