// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// handedConn is the HTTP/2 connection of a handedOver. It bounds how many of
// its requests are in the server: the next one is read when there is room for
// it, and so is whatever is behind that.
//
// net/http bounds how many the client waits for. One that the client gives up
// makes room for another at once, while its handler goes on, and up to four
// times as many as may be open are then built, headers and all, to wait for a
// handler. Here a request counts until its handler is done and its stream has
// ended, given up or not. A client that waits for its answers notices nothing:
// it has no more open than it may.
//
// Some requests the server refuses by itself (headers over its limits, say), and
// those the handler never sees. It keeps them for as long as the client doesn't
// take the answer, so they count until no request of the connection is open. A
// connection that has no room because of them is closed.
//
// And a client may send more than it may have open, before it has the server's
// settings. What is behind that can be what its other requests wait for, so
// when none of them gets anywhere it is net/http's to refuse.
//
// It also ends once no request has been open for idle. net/http starts its own
// timer for that when the last request ends, also when the connection has ended
// with it, and keeps the connection and all it holds until the timer runs out.
type handedConn struct {
	*tls.Conn
	most   func() int      // how many there may be now
	told   int             // how many the client was told it may have open
	closed <-chan struct{} // closed with the connection
	idle   time.Duration

	// Read's. The server reads from one goroutine at a time.
	head  [9]byte   // the header of the frame being read (RFC 9113, section 4.1)
	ready []byte    // what is left of it to hand on
	left  int       // what is left of the frame's payload, or of the preface
	last  uint32    // the stream of the latest request
	heard time.Time // when the last frame had been read

	mu      sync.Mutex
	inside  int                    // the requests handed on that are not known to be done
	running map[*http.Request]bool // those of them that have reached the handler, and whether it is done
	moved   time.Time              // when one was last handed on, or done
	open    bool                   // a request is open (http.StateActive)
	done    chan struct{}          // holds one when a request was done
}

const (
	h2Preface = 24 // the length of a client's connection preface (section 3.4)
	h2Headers = 1  // the type of the frame that begins a request (section 6.2)

	// h2GoAway is the frame by which a client says that it goes (section 6.8).
	h2GoAway = "\x00\x00\x08\x07\x00\x00\x00\x00\x00" + "\x00\x00\x00\x00\x00\x00\x00\x00"

	// noHandler is how long the server may take to have a request at the
	// handler. One that isn't there by then won't come.
	noHandler = 2 * time.Second

	// overLimit is how long a request over the client's limit waits for one
	// of the others to be done.
	overLimit = 50 * time.Millisecond
)

func newHandedConn(c *tls.Conn, most func() int, told int, closed <-chan struct{}, idle time.Duration) *handedConn {
	return &handedConn{Conn: c, most: most, told: told, closed: closed, idle: idle, left: h2Preface, running: map[*http.Request]bool{}, done: make(chan struct{}, 1)}
}

// Read ends where a frame does, so that there is a point before each request
// at which it can wait: a TLS record holds up to 16 KiB, which can be a
// hundred of them.
func (c *handedConn) Read(p []byte) (int, error) {
	if len(c.ready) == 0 && c.left == 0 {
		if err := c.next(); err != nil {
			return 0, err
		}
	}
	if len(c.ready) > 0 {
		n := copy(p, c.ready)
		c.ready = c.ready[n:]
		return n, nil
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	if c.left -= n; c.left == 0 {
		c.heard = time.Now()
	}
	return n, err
}

// next has the next frame in ready and left. After idle without a request it is
// h2GoAway, as if the client had sent it: the server says so too, with the last
// request it has taken, and closes the connection.
func (c *handedConn) next() error {
	if n, err := io.ReadFull(c.Conn, c.head[:]); n == 0 && errors.Is(err, os.ErrDeadlineExceeded) {
		c.ready = []byte(h2GoAway)
		return c.SetReadDeadline(time.Time{})
	} else if err != nil {
		return err
	}
	// Requests number their streams upwards. A HEADERS frame on one there was
	// before is the end of that request.
	if id := binary.BigEndian.Uint32(c.head[5:]) &^ (1 << 31); c.head[3] == h2Headers && id > c.last {
		if err := c.waitForRoom(); err != nil {
			return err
		}
		c.last = id
	}
	c.ready, c.left = c.head[:], int(c.head[0])<<16|int(c.head[1])<<8|int(c.head[2])
	return nil
}

// waitForRoom counts one more request of c, once there is room for it. It
// fails when c is closed, and with io.EOF, after which the server closes c, when
// requests that the server has refused leave no room.
func (c *handedConn) waitForRoom() error {
	for {
		room, late, err := c.enter()
		if room || err != nil {
			return err
		}
		select {
		case <-c.done:
		case <-late:
		case <-c.closed:
			return net.ErrClosed
		}
	}
}

// enter counts one more request of c, if there is room for it. If there may be
// some soon although no request is done, late says when to look again. The
// server has dealt with all that came before: it reads one frame at a time.
func (c *handedConn) enter() (room bool, late <-chan time.Time, err error) {
	most := c.most()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inside >= most && len(c.running) < c.inside {
		if wait := noHandler - time.Since(c.heard); wait > 0 {
			return false, time.After(min(wait, overLimit)), nil
		}
		if c.open {
			return false, nil, io.EOF
		}
		c.inside = len(c.running)
	}
	if c.inside >= most {
		if c.waitedFor() < c.told {
			return false, nil, nil
		}
		// The client has as many open as it may, so the server refuses this
		// one. It doesn't count then.
		if wait := overLimit - time.Since(c.moved); wait > 0 {
			return false, time.After(wait), nil
		}
		return true, nil, nil
	}
	c.inside++
	c.moved = time.Now()
	return true, nil, nil
}

// waitedFor is how many requests that have reached the handler the client has
// not given up.
func (c *handedConn) waitedFor() (n int) {
	for r, done := range c.running {
		if done || r.Context().Err() == nil {
			n++
		}
	}
	return n
}

// state is for http.Server.ConnState.
func (c *handedConn) state(s http.ConnState) {
	var until time.Time
	if s == http.StateIdle {
		until = time.Now().Add(c.idle)
	}
	c.SetReadDeadline(until)
	c.mu.Lock()
	c.open = s == http.StateActive
	c.mu.Unlock()
}

type handedKey struct{}

// context returns ctx with c in it, for counted.
func (c *handedConn) context(ctx context.Context) context.Context {
	return context.WithValue(ctx, handedKey{}, c)
}

// counted returns h for the requests of handedConns, each of which counts
// until h is done with it and the server has ended its stream.
func counted(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := r.Context().Value(handedKey{}).(*handedConn)
		c.mu.Lock()
		c.running[r] = false
		c.inside = max(c.inside, len(c.running))
		c.mu.Unlock()
		ended := w.(http.CloseNotifier).CloseNotify() // the context ends with the handler
		defer func() {
			c.mu.Lock()
			c.running[r] = true
			c.mu.Unlock()
			// The server ends the stream after this. Until it has, it would
			// refuse the next request.
			go func() {
				<-ended
				c.mu.Lock()
				delete(c.running, r)
				c.inside--
				c.moved = time.Now()
				c.mu.Unlock()
				select {
				case c.done <- struct{}{}:
				default:
				}
			}()
		}()
		h.ServeHTTP(w, r)
	})
}
