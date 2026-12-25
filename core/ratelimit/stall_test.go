// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// stallServer is an HTTPS server (HTTP/2 and HTTP/1.1) on a Listener with
// CutStalls, whose handler answers "ok", or a large body at /big, or
// after a wait at /wait; and Limits.Node takes every client certificate.
func stallServer(t *testing.T, stall time.Duration) (*httptest.Server, *Listener) {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := NewListener(tcp, Limits{Pending: 64, Total: 64, PerClient: 16, Idle: time.Minute, MaxAge: time.Hour, HardAge: time.Hour,
		NodeTotal: 64, NodePerClient: 16, WriteStall: stall,
		Node: func(tls.ConnectionState) (string, string, bool) { return "n", "", true }})
	srv := httptest.NewUnstartedServer(l.CutStalls(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			w.Write(make([]byte, 64<<20))
		case "/wait": // a long-poll: waits well past WriteStall, then answers
			time.Sleep(3 * stall)
			io.WriteString(w, "ok\n")
		default:
			io.WriteString(w, "ok\n")
		}
	})))
	srv.Listener = l
	srv.Config.ConnContext = l.ConnContext
	srv.Config.ConnState = l.ConnState
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, l
}

// clientCert is a self-signed client certificate.
func clientCert(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func dialTLS(t *testing.T, srv *httptest.Server, proto string, cert *tls.Certificate) *tls.Conn {
	t.Helper()
	cfg := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{proto}}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// h2Frame appends an HTTP/2 frame.
func h2Frame(b []byte, typ, flags byte, stream uint32, payload []byte) []byte {
	n := len(payload)
	b = append(b, byte(n>>16), byte(n>>8), byte(n), typ, flags, byte(stream>>24), byte(stream>>16), byte(stream>>8), byte(stream))
	return append(b, payload...)
}

// zeroWindowGET is an HTTP/2 client that sends GET path on stream 1 after
// telling the server it may send no response data at all
// (SETTINGS_INITIAL_WINDOW_SIZE 0): the stream stays open, and the
// connection active, without another byte from either side.
func zeroWindowGET(c net.Conn, path string) error {
	b := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	b = h2Frame(b, 0x4, 0, 0, []byte{0, 4, 0, 0, 0, 0}) // SETTINGS: INITIAL_WINDOW_SIZE 0
	b = h2Frame(b, 0x4, 0x1, 0, nil)                    // SETTINGS ack (of the server's, sent first)
	// HPACK: :method GET, :scheme https, :authority x, :path (literal).
	block := []byte{0x82, 0x87, 0x41, 1, 'x', 0x04, byte(len(path))}
	block = append(block, path...)
	b = h2Frame(b, 0x1, 0x4|0x1, 1, block) // HEADERS, END_HEADERS|END_STREAM
	_, err := c.Write(b)
	return err
}

// closedWithin reports whether the server closes c within d (c is read
// and what it says thrown away).
func closedWithin(c net.Conn, d time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(d))
	_, err := io.Copy(io.Discard, c)
	var ne net.Error
	return !(errors.As(err, &ne) && ne.Timeout())
}

// An anonymous connection whose client takes none of its response is
// closed after WriteStall: over HTTP/2 a stream with no flow-control
// window, over HTTP/1 a response it doesn't read. A node's connection is
// not, nor is an anonymous request that waits before it answers, nor a
// keep-alive connection that sits idle between requests.
func TestCutStalls(t *testing.T) {
	const stall = 200 * time.Millisecond
	srv, l := stallServer(t, stall)

	h2 := dialTLS(t, srv, "h2", nil)
	start := time.Now() // the server may be writing before zeroWindowGET is back
	if err := zeroWindowGET(h2, "/"); err != nil {
		t.Fatal(err)
	}
	if !closedWithin(h2, 10*stall) {
		t.Fatal("an anonymous HTTP/2 connection with a stream stuck on flow control was not closed")
	}
	if d := time.Since(start); d < stall {
		t.Fatalf("closed after %v, before WriteStall", d)
	}

	cert := clientCert(t)
	node := dialTLS(t, srv, "h2", &cert)
	if err := zeroWindowGET(node, "/"); err != nil {
		t.Fatal(err)
	}
	if closedWithin(node, 4*stall) {
		t.Fatal("a node's connection was closed for a stalled stream")
	}

	h1 := dialTLS(t, srv, "http/1.1", nil)
	io.WriteString(h1, "GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
	for deadline := time.Now().Add(20 * stall); time.Now().Before(deadline) && l.Stats().Expired < 2; { // not reading
		time.Sleep(stall / 10)
	}
	if st := l.Stats(); st.Expired != 2 {
		t.Fatalf("an HTTP/1 response the client doesn't read: stats %+v, want two closed", st)
	}

	// Waiting is not writing.
	client := srv.Client()
	for _, proto := range []string{"h2", "http/1.1"} {
		tr := client.Transport.(*http.Transport).Clone()
		tr.ForceAttemptHTTP2 = proto == "h2"
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		tr.TLSClientConfig.NextProtos = []string{proto}
		c := &http.Client{Transport: tr}
		for _, path := range []string{"/wait", "/"} {
			resp, err := c.Get(srv.URL + path)
			if err != nil {
				t.Fatalf("%s %s: %v", proto, path, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "ok\n" || resp.Proto != map[string]string{"h2": "HTTP/2.0", "http/1.1": "HTTP/1.1"}[proto] {
				t.Fatalf("%s %s: %s %q", proto, path, resp.Proto, body)
			}
		}
	}

	// HTTP/1 keep-alive: the deadline left for the end of one response
	// is gone by the next request, however long the connection was idle.
	ka := dialTLS(t, srv, "http/1.1", nil)
	r := bufio.NewReader(ka)
	for i := range 2 {
		io.WriteString(ka, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatalf("request %d on a kept-alive connection: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "ok\n" || resp.ContentLength != 3 {
			t.Fatalf("request %d: %q, Content-Length %d", i, body, resp.ContentLength)
		}
		time.Sleep(2 * stall)
	}
	if st := l.Stats(); st.Expired != 2 {
		t.Fatalf("stats %+v: only the two stalled connections should have been closed", st)
	}
}
