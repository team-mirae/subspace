// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"crypto/tls"
	"io"
	"net"
)

// TLSListener is Listener with TLS on top. Its HTTP/2 connections hold back
// their next request while the process is over its memory bound (memory.go).
func (l *ConnLimiter) TLSListener(ln net.Listener, cfg *tls.Config) net.Listener {
	return &tlsListener{Listener: l.Listener(ln), cfg: cfg}
}

type tlsListener struct {
	net.Listener
	cfg *tls.Config
}

func (t *tlsListener) Accept() (net.Conn, error) {
	c, err := t.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &tlsConn{Conn: tls.Server(c, t.cfg), lc: limited(c)}, nil
}

// tlsConn is a TLS connection as net/http's server takes it (it asks for
// HandshakeContext and ConnectionState, not for a *tls.Conn). On HTTP/2 a
// Read ends where a frame does, so that there is a point before each
// request at which it can wait: a TLS record holds up to 16 KiB, which can
// be a hundred requests, and once the server has asked for more, everything
// in the record is read, even after the connection is closed.
type tlsConn struct {
	*tls.Conn
	lc *limitedConn

	// The server reads from one goroutine at a time.
	began  bool
	h2     bool
	head   [9]byte // the current frame's header (RFC 9113, section 4.1)
	filled int     // how much of it has been read
	ready  []byte  // what is left of it to hand on
	left   int     // what is left of the frame's payload, or of the preface
}

const (
	h2PrefaceLen = 24 // the client's connection preface (section 3.4)
	h2Data       = 0  // frame types (section 6)
	h2Headers    = 1
)

func (c *tlsConn) Read(p []byte) (int, error) {
	if !c.began {
		if err := c.Handshake(); err != nil {
			return 0, err
		}
		switch c.ConnectionState().NegotiatedProtocol {
		case "h2":
			c.h2, c.left = true, h2PrefaceLen
		case "", "http/1.1":
		default:
			return 0, io.EOF // an ACME challenge: the handshake was all of it
		}
		c.began = true
	}
	if !c.h2 {
		return c.Conn.Read(p)
	}
	if len(c.ready) == 0 && c.left == 0 {
		for c.filled < len(c.head) {
			n, err := c.Conn.Read(c.head[c.filled:])
			if c.filled += n; err != nil && c.filled < len(c.head) {
				return 0, err
			}
		}
		c.filled, c.ready = 0, c.head[:]
		c.left = int(c.head[0])<<16 | int(c.head[1])<<8 | int(c.head[2])
		if t := c.head[3]; t == h2Headers || t == h2Data {
			if err := c.lc.l.waitForMemory(c.lc); err != nil {
				return 0, err
			}
		}
	}
	if len(c.ready) > 0 {
		n := copy(p, c.ready)
		c.ready = c.ready[n:]
		return n, nil
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}
