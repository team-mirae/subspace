// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// bodyServer is an HTTPS server (HTTP/2 and HTTP/1.1) on a Listener with
// CutStalls and BodyWait wait, set up as the coordinator's public server
// is: no ReadTimeout or WriteTimeout. Its handler answers "ok" without
// reading the request body, except at:
//
//	/read    reads the whole body and answers its length
//	/limit   reads at most 16 bytes within wait/2 (ReadBody)
//	/wait    reads the whole body, waits three times wait, then answers
//	/close   answers "Connection: close"
//	/shut    closes the body unread
func bodyServer(t *testing.T, wait time.Duration) (*httptest.Server, *Listener) {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := NewListener(tcp, Limits{Pending: 64, Total: 64, PerClient: 64, Idle: time.Minute, MaxAge: time.Hour, HardAge: time.Hour,
		NodeTotal: 64, NodePerClient: 16, WriteStall: 20 * wait, BodyWait: wait,
		Node: func(tls.ConnectionState) (string, string, bool) { return "n", "", true }})
	srv := httptest.NewUnstartedServer(l.CutStalls(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/read":
			b, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "%d\n", len(b))
		case "/limit":
			if _, err := ReadBody(w, r, 16, wait/2); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			io.WriteString(w, "ok\n")
		case "/wait":
			io.Copy(io.Discard, r.Body)
			select {
			case <-time.After(3 * wait):
				io.WriteString(w, "ok\n")
			case <-r.Context().Done():
				http.Error(w, "cancelled while waiting", http.StatusInternalServerError)
			}
		case "/close":
			w.Header().Set("Connection", "close")
			io.WriteString(w, "ok\n")
		case "/shut":
			r.Body.Close()
			io.WriteString(w, "ok\n")
		default:
			io.WriteString(w, "ok\n")
		}
	})))
	srv.Listener = l
	srv.Config.ConnContext = l.ConnContext
	srv.Config.ConnState = l.ConnState
	srv.Config.ReadHeaderTimeout = 10 * time.Second
	srv.Config.IdleTimeout = 2 * time.Minute
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, l
}

// busy counts the listener's anonymous connections that are in a request.
func (l *Listener) busy() (n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for c := range l.conns[poolAnon] {
		if c.active {
			n++
		}
	}
	return n
}

// quiet waits up to d for the listener to have no anonymous connection in
// a request.
func quiet(l *Listener, d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if l.busy() == 0 {
			return true
		}
	}
	return l.busy() == 0
}

// h1Client is one HTTP/1.1 connection, written to by hand.
type h1Client struct {
	t  *testing.T
	c  *tls.Conn
	br *bufio.Reader
}

func newH1(t *testing.T, srv *httptest.Server) *h1Client {
	c := dialTLS(t, srv, "http/1.1", nil)
	return &h1Client{t: t, c: c, br: bufio.NewReader(c)}
}

func (h *h1Client) send(s string) {
	h.t.Helper()
	if _, err := io.WriteString(h.c, s); err != nil {
		h.t.Fatal(err)
	}
}

// answer reads one response, which must come within d.
func (h *h1Client) answer(d time.Duration) (status int, closes bool, body string) {
	h.t.Helper()
	h.c.SetReadDeadline(time.Now().Add(d))
	resp, err := http.ReadResponse(h.br, nil)
	if err != nil {
		h.t.Fatalf("no answer within %v: %v", d, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	h.c.SetReadDeadline(time.Time{})
	return resp.StatusCode, resp.Close, string(b)
}

// An HTTP/1 request on an anonymous connection whose body is not read by
// the handler and does not come: the server read it off the connection
// before answering, with no deadline, and the connection counted as busy
// until HardAge without another byte from the client. It is given
// BodyWait now, then answered and closed. In whatever way the body is
// declared and left unsent, the connection does not stay busy.
func TestUnreadBodyNotWaitedFor(t *testing.T) {
	const wait = 300 * time.Millisecond
	srv, l := bodyServer(t, wait)
	const timedOut = "POST /limit HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nhello"
	cases := []struct {
		name, request string
		status        int
		atOnce        bool // no time given at all
	}{
		{"a declared body that never comes", "GET /x HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n", 200, false},
		{"half a body", "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nhello", 200, false},
		{"a large body that never comes", "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 200000\r\n\r\n", 200, false},
		{"a body too large to wait for", "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 100000000\r\n\r\n", 200, false},
		{"a chunked body never ended", "POST /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", 200, false},
		{"a body the client waits to be asked for", "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\n", 200, true},
		{"a handler that asks for the connection to be closed", "POST /close HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n", 200, true},
		{"a handler that closes the body", "POST /shut HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n", 200, true},
		{"a handler whose read of the body timed out", timedOut, 400, true},
		{"a handler that read part of a body too large for it", "POST /limit HTTP/1.1\r\nHost: x\r\nContent-Length: 64\r\n\r\n" + strings.Repeat("x", 32), 400, false},
	}
	t.Run("cases", func(t *testing.T) {
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := newH1(t, srv)
				start := time.Now()
				h.send(tc.request)
				status, closes, _ := h.answer(wait + 3*time.Second)
				took := time.Since(start)
				if status != tc.status || !closes {
					t.Errorf("answered %d, Connection: close %v; want %d and the connection closed", status, closes, tc.status)
				}
				if tc.request == timedOut {
					took -= wait / 2 // the handler's own wait
				}
				switch {
				case tc.atOnce && took >= wait:
					t.Errorf("answered after %v; no time was to be given", took)
				case !tc.atOnce && took < wait-20*time.Millisecond:
					t.Errorf("answered after %v, before BodyWait (%v)", took, wait)
				}
				if !closedWithin(h.c, 3*time.Second) {
					t.Error("the connection stayed open after the answer")
				}
			})
		}
	})
	if !quiet(l, 3*time.Second) {
		t.Errorf("connections still count as busy; %+v", l.Stats())
	}
	if st := l.Stats(); st.Anonymous != 0 || st.Pending != 0 {
		t.Fatalf("connections left: %+v", st)
	}
}

// A client that does send its body keeps its connection, as before: when
// the body comes with the headers, right behind them, or within BodyWait,
// and when the handler read all of it. A handler that reads the body and
// then waits (a long-poll) is not cancelled by any of this.
func TestUnreadBodyKeepsConnection(t *testing.T) {
	const wait = 400 * time.Millisecond
	srv, l := bodyServer(t, wait)
	cases := []struct {
		name          string
		head, body    string
		pause         time.Duration // between head and body
		status        int
		answer        string
		withinOfStart time.Duration
	}{
		{"body with the headers", "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello", "", 0, 200, "ok\n", wait},
		{"body right behind the headers", "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n", "hello", 20 * time.Millisecond, 200, "ok\n", wait},
		{"body within BodyWait", "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n", "hello", wait / 3, 200, "ok\n", 0},
		{"chunked body", "POST /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n", "5\r\nhello\r\n0\r\n\r\n", 20 * time.Millisecond, 200, "ok\n", 0},
		{"body asked for and read", "POST /read HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello", "", 0, 200, "5\n", 0},
		{"body read by the handler", "POST /read HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello", "", 0, 200, "5\n", 0},
		{"body read within its limit", "POST /limit HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello", "", 0, 200, "ok\n", 0},
		{"long-poll after the body", "POST /wait HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello", "", 0, 200, "ok\n", 0},
		{"no body at all", "GET /x HTTP/1.1\r\nHost: x\r\n\r\n", "", 0, 200, "ok\n", wait},
	}
	h := newH1(t, srv)
	for range 2 { // every case twice, all on one connection
		for _, tc := range cases {
			start := time.Now()
			h.send(tc.head)
			if tc.body != "" {
				time.Sleep(tc.pause)
				h.send(tc.body)
			}
			status, closes, body := h.answer(5 * wait)
			if status == http.StatusContinue {
				status, closes, body = h.answer(5 * wait)
			}
			if status != tc.status || body != tc.answer || closes {
				t.Fatalf("%s: answered %d %q, Connection: close %v; want %d %q on a kept connection", tc.name, status, body, closes, tc.status, tc.answer)
			}
			if d := time.Since(start); tc.withinOfStart > 0 && d >= tc.withinOfStart {
				t.Errorf("%s: answered after %v; it was not to wait for anything", tc.name, d)
			}
		}
	}
	// The connection idles past BodyWait and still serves.
	time.Sleep(2 * wait)
	h.send("GET /x HTTP/1.1\r\nHost: x\r\n\r\n")
	if status, closes, _ := h.answer(5 * wait); status != 200 || closes {
		t.Fatalf("after idling: %d, Connection: close %v", status, closes)
	}
	if st := l.Stats(); st.Anonymous != 1 || st.Expired != 0 || st.Refused != 0 {
		t.Fatalf("stats %+v: one connection, kept", st)
	}
}

// As many such connections as the anonymous pool has slots, one request
// each: none is still busy shortly after BodyWait, and the next client is
// served.
func TestUnreadBodyDoesNotHoldThePool(t *testing.T) {
	const wait = 200 * time.Millisecond
	srv, l := bodyServer(t, wait)
	var held []*h1Client
	for range 64 {
		h := newH1(t, srv)
		h.send("GET /x HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n")
		held = append(held, h)
	}
	if !quiet(l, wait+3*time.Second) {
		t.Fatalf("connections with an unsent body still busy; %+v", l.Stats())
	}
	for i, h := range held {
		if !closedWithin(h.c, 3*time.Second) {
			t.Fatalf("connection %d with an unsent body was left open", i)
		}
	}
	resp, err := srv.Client().Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if st := l.Stats(); resp.StatusCode != 200 || st.Refused != 0 {
		t.Fatalf("the next client: %d; %+v", resp.StatusCode, st)
	}
}

// On HTTP/2 a request whose body is not read and does not come holds
// nothing: the stream is reset once it is answered, and the connection is
// idle again.
func TestUnreadBodyHTTP2(t *testing.T) {
	const wait = 200 * time.Millisecond
	srv, l := bodyServer(t, wait)
	pr, pw := io.Pipe()
	defer pw.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/x", pr)
	req.ContentLength = 10
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 || string(body) != "ok\n" {
		t.Fatalf("%s %q", resp.Proto, body)
	}
	if !quiet(l, 3*time.Second) {
		t.Fatalf("an HTTP/2 connection stays busy for a body that never comes; %+v", l.Stats())
	}
	// The connection goes on serving.
	resp, err = srv.Client().Post(srv.URL+"/read", "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if st := l.Stats(); string(body) != "5\n" || st.Anonymous != 1 || st.Expired != 0 {
		t.Fatalf("second request %q; %+v", body, st)
	}
}
