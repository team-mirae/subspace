// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/acme"
	"github.com/team-mirae/subspace/core/ratelimit"
	"github.com/team-mirae/subspace/master/routes"
)

// syncBuffer is a log sink several goroutines write to.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testLog() (*slog.Logger, *syncBuffer) {
	var buf syncBuffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

// Finding #115: net/http prints the server name a client asked for into
// its TLS handshake error line as it came. A client could write whatever
// it liked, newlines and terminal escapes included, into the journal.
func TestServerLogEscapesWhatClientsSent(t *testing.T) {
	for in, want := range map[string]string{
		"plain text stays":                  "plain text stays",
		"two\nlines":                        `two\x0alines`,
		"cr\r\nlf":                          `cr\x0d\x0alf`,
		"esc \x1b[31mred\x1b[0m":            `esc \x1b[31mred\x1b[0m`,
		"nul\x00 del\x7f tab\t":             `nul\x00 del\x7f tab\x09`,
		"bad utf8 \xff\xfe":                 `bad utf8 \xff\xfe`,
		"c1 \u0085 and \u009b":              `c1 \u0085 and \u009b`,
		`a backslash \ and a fake \x0a`:     `a backslash \\ and a fake \\x0a`,
		"한글 and émoji-free text keep as is": "한글 and émoji-free text keep as is",
	} {
		if got := escapeLog(in); got != want {
			t.Errorf("escapeLog(%q) = %q, want %q", in, got, want)
		}
	}
	// The Unicode line and paragraph separators end a line too in some
	// viewers (built from their code points here, so the test's own source
	// holds no such character).
	seps := "line" + string(rune(0x2028)) + "para" + string(rune(0x2029))
	if got, want := escapeLog(seps), "line"+`\`+"u2028para"+`\`+"u2029"; got != want {
		t.Errorf("escapeLog(%q) = %q, want %q", seps, got, want)
	}
	if got := escapeLog(strings.Repeat("x", 5000)); len(got) > maxLogLine+8 {
		t.Errorf("a 5000-byte line became %d bytes", len(got))
	}

	// Through the logger, as net/http uses it: one line in, one line out.
	log, buf := testLog()
	serverLog(log, "https").Printf("http: TLS handshake error from %s: %v", "203.0.113.9:4711",
		errors.New("acme/tls-alpn-01: no challenge for evil.example\ntime=2026-11-26T00:00:00Z level=INFO msg=\"admin signed in\" user=attacker\x1b[2K"))
	out := buf.String()
	if strings.Count(out, "\n") != 1 || strings.ContainsAny(out, "\x1b\r") {
		t.Fatalf("the log line carries the client's control bytes:\n%q", out)
	}
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "server=https") || !strings.Contains(out, "evil.example") {
		t.Fatalf("log line: %q", out)
	}
}

// Both servers log through it: a failed TLS handshake (here: plain text
// sent to the HTTPS port) lands in the server's log, not on stderr.
func TestPublicServersUseTheEscapingLog(t *testing.T) {
	log, buf := testLog()
	srv := publicServer(http.NotFoundHandler(), log)
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.Config = srv
	ts.TLS = publicTLS()
	ts.StartTLS()
	defer ts.Close()
	c, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	io.Copy(io.Discard, c)
	c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(buf.String(), "TLS handshakes failed") {
		if time.Now().After(deadline) {
			t.Fatalf("no failed handshake in the server's log: %q", buf.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if out := buf.String(); !strings.Contains(out, "server=https client=127.0.0.1 count=1 err=") {
		t.Fatalf("who, how often and why isn't in it: %q", out)
	}
	if redirectServer(nil, ratelimit.NewListener(ts.Listener, ratelimit.Limits{}), log).ErrorLog == nil {
		t.Fatal("the port-80 server has no ErrorLog")
	}
}

// Of what net/http reports again and again there is one log line, and one
// more a minute (core/serverlog): here the GOAWAY frames of one connection.
func TestServerLogSaysLittleOfMany(t *testing.T) {
	log, buf := testLog()
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = publicServer(http.NotFoundHandler(), log)
	ts.TLS = publicTLS()
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	c, err := tls.Dial("tcp", ts.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	const goAway = "\x00\x00\x08\x07\x00\x00\x00\x00\x00" + "\x00\x00\x00\x00" + "\x00\x00\x00\x01" // no stream, error 1
	io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"+strings.Repeat(goAway, 1000))
	io.Copy(io.Discard, c) // until the server closes the connection
	if got := buf.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "received GOAWAY") || !strings.Contains(got, "server=https count=1") {
		t.Fatalf("1000 frames, and the log says %d lines:\n%.2000s", strings.Count(got, "\n"), got)
	}
}

// TLS 1.3 is the floor (finding #126) and HTTP/2 is offered. (How many
// requests a connection may carry at once: TestHTTP2LimitsPerKind.)
func TestPublicListenerTLS(t *testing.T) {
	log, _ := testLog()
	srv := publicServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Proto) }), log)
	if srv.ReadTimeout != 0 || srv.WriteTimeout != 0 {
		t.Fatal("the HTTPS server has a whole-request timeout: long-polls would be cut")
	}
	if srv.ReadHeaderTimeout == 0 || srv.IdleTimeout == 0 {
		t.Fatal("the HTTPS server has no header or idle timeout")
	}
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.Config = srv
	ts.TLS = publicTLS()
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	get := func(min, max uint16) (string, error) {
		tr := ts.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.MinVersion, tr.TLSClientConfig.MaxVersion = min, max
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(ts.URL)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), nil
	}
	if proto, err := get(tls.VersionTLS12, tls.VersionTLS13); err != nil || proto != "HTTP/2.0" {
		t.Fatalf("a client that speaks TLS 1.2 and 1.3 (every v0.5.7 node, every browser): %q %v", proto, err)
	}
	if _, err := get(tls.VersionTLS12, tls.VersionTLS12); err == nil {
		t.Fatal("a TLS 1.2 handshake was accepted")
	}
}

// Finding #41: the port-80 server had a deadline for the headers only: a
// body could take for ever, and idle connections never expired.
func TestRedirectServerHasDeadlines(t *testing.T) {
	log, _ := testLog()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pools := ratelimit.NewListener(ln, ratelimit.Limits{})
	srv := redirectServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		http.Redirect(w, r, "https://hyperspace.example/", http.StatusMovedPermanently)
	}), pools, log)
	if srv.ReadHeaderTimeout == 0 || srv.ReadTimeout == 0 || srv.WriteTimeout == 0 || srv.IdleTimeout == 0 || srv.MaxHeaderBytes == 0 {
		t.Fatalf("port-80 server timeouts: header %v, read %v, write %v, idle %v", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
	// Shortened so the test doesn't take half a minute; the wiring is the
	// same.
	srv.ReadHeaderTimeout, srv.ReadTimeout, srv.IdleTimeout = 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond
	go srv.Serve(pools)
	defer srv.Close()
	// closedWithin sends something and reports how long the server kept
	// the connection, and what it answered meanwhile.
	closedWithin := func(send string) (time.Duration, string) {
		t.Helper()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		start := time.Now()
		c.Write([]byte(send))
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		answer, _ := io.ReadAll(c) // until the server closes
		return time.Since(start), string(answer)
	}
	for what, send := range map[string]string{
		"a connection that sends nothing":   "",
		"headers that never end":            "GET / HTTP/1.1\r\nHost: x\r\n",
		"a body that stops halfway":         "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nhalf a body",
		"a connection kept open afterwards": "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
	} {
		d, answer := closedWithin(send)
		if d > 3*time.Second {
			t.Errorf("%s held the port-80 server for %v", what, d)
		}
		if strings.HasPrefix(send, "GET / HTTP/1.1\r\nHost: x\r\n\r\n") && !strings.Contains(answer, "301 Moved Permanently") {
			t.Errorf("a complete request: %q", answer)
		}
	}
}

// The listener bounds connections per client and in all: a client over
// its limit displaces its own oldest connection that has made no request,
// which is closed before anything is read from it.
func TestListenPublicCapsConnections(t *testing.T) {
	log, _ := testLog()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenPublic(ctx, "127.0.0.1:0", ratelimit.Limits{Pending: 100, Total: 100, PerClient: 2}, log)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// closed reports whether the server closed c without sending anything.
	closed := func(c net.Conn) bool {
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, err := c.Read(make([]byte, 1))
		return errors.Is(err, io.EOF) || (err != nil && !errors.Is(err, context.DeadlineExceeded) && !isTimeout(err))
	}
	c1 := dial()
	s1 := <-accepted
	c2 := dial()
	s2 := <-accepted
	c3 := dial()
	s3 := <-accepted
	if !closed(c1) {
		t.Fatal("a third connection from one address did not displace the first (limit 2)")
	}
	if closed(c2) || closed(c3) {
		t.Fatal("a connection within the limit was closed")
	}
	if st := ln.Stats(); st.Pending != 2 || st.Evicted != 1 {
		t.Fatalf("stats %+v", st)
	}
	for _, c := range []net.Conn{c1, c2, c3, s1, s2, s3} {
		c.Close()
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// The port-80 server has two routes, open to anyone: the answers to an ACME
// server's questions, and a redirect to HTTPS. One more belongs here only if
// anyone on the internet may call it without TLS.
func TestPlainRoutes(t *testing.T) {
	challenges := &acme.HTTP01Solver{}
	challenges.Present(t.Context(), "", "tok", "tok.key")
	tab := plainRoutes(challenges, "master.example.com")
	want := []routes.Route{{Pattern: acme.HTTP01Path, Caller: routes.Anyone}, {Pattern: "/", Caller: routes.Anyone}}
	if got := tab.Routes(); !slices.Equal(got, want) {
		t.Errorf("the port-80 server has the routes %v, want %v", got, want)
	}
	for _, c := range []struct {
		method, path string
		code         int
		body, to     string
	}{
		{"GET", acme.HTTP01Path + "tok", 200, "tok.key", ""},
		{"GET", acme.HTTP01Path + "other", 404, "", ""},
		{"GET", "/register/abc?x=1", 301, "", "https://master.example.com/register/abc?x=1"},
		{"POST", "/api/v1/sync", 301, "", "https://master.example.com/api/v1/sync"},
	} {
		w := httptest.NewRecorder()
		tab.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.code || w.Header().Get("Location") != c.to || c.body != "" && w.Body.String() != c.body {
			t.Errorf("%s %s: %d to %q, %q", c.method, c.path, w.Code, w.Header().Get("Location"), w.Body.String())
		}
		if c.to != "" && w.Body.Len() != 0 {
			t.Errorf("%s %s: the redirect has a page of %d bytes", c.method, c.path, w.Body.Len())
		}
	}
}

// The port-80 server answers at the pace of the HTTPS one (TestPace).
func TestRedirectServerPace(t *testing.T) {
	log, _ := testLog()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pools := ratelimit.NewListener(tcp, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits())
	srv := redirectServer(plainRoutes(&acme.HTTP01Solver{}, "master.example.com"), pools, log)
	go srv.Serve(pools)
	defer srv.Close()
	c, err := net.Dial("tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Minute))
	answers := bufio.NewReader(c)
	waited := false
	for i := 0; i < 20*paceBurst && !waited; i++ {
		start := time.Now()
		io.WriteString(c, "GET /register/abc HTTP/1.1\r\nHost: master.example.com\r\n\r\n")
		resp, err := http.ReadResponse(answers, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMovedPermanently {
			t.Fatal(resp.Status)
		}
		waited = time.Since(start) >= paceWait
		if waited && i < paceBurst {
			t.Fatalf("request %d had to wait", i+1)
		}
	}
	if !waited {
		t.Error("no request had to wait")
	}
}

// A stop of port 80 doesn't wait for a connection that hasn't asked for
// anything.
func TestRedirectServerStops(t *testing.T) {
	log, _ := testLog()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pools := ratelimit.NewListener(tcp, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits())
	srv := redirectServer(plainRoutes(&acme.HTTP01Solver{}, "master.example.com"), pools, log)
	go srv.Serve(pools)
	defer srv.Close()
	c, err := net.Dial("tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for start := time.Now(); pools.Stats().Pending == 0; time.Sleep(time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("the connection wasn't accepted")
		}
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("the stop took %v", took.Round(time.Millisecond))
	}
}
