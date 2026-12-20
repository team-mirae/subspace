// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
)

type writeConn struct {
	net.Conn
	writes    [][]byte
	deadlines int
	fail      error
}

func (c *writeConn) Write(b []byte) (int, error) {
	if c.fail != nil {
		return 0, c.fail
	}
	c.writes = append(c.writes, append([]byte(nil), b...))
	return len(b), nil
}

func (c *writeConn) SetWriteDeadline(time.Time) error { c.deadlines++; return nil }

func streamFrame(t *testing.T, n int, fill byte) []byte {
	t.Helper()
	f, err := AppendStream(nil, bytes.Repeat([]byte{fill}, n))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// Frames already queued go out with the one taken, in order, in writes of
// at most StreamBatch bytes (unless a frame is bigger on its own), each
// under its own deadline; nothing waits for more frames to come.
func TestWriteQueuedBatches(t *testing.T) {
	q := make(chan []byte, 64)
	c := &writeConn{}
	one := streamFrame(t, 100, 1)
	if err := WriteQueued(c, time.Second, one, q); err != nil {
		t.Fatal(err)
	}
	if len(c.writes) != 1 || !bytes.Equal(c.writes[0], one) || c.deadlines != 1 {
		t.Fatalf("a frame on its own: %d writes, %d deadlines", len(c.writes), c.deadlines)
	}

	c = &writeConn{}
	var want []byte
	frames := [][]byte{streamFrame(t, 1350, 0)}
	for i := 1; i < 30; i++ {
		frames = append(frames, streamFrame(t, 1350, byte(i)))
	}
	frames = append(frames, streamFrame(t, 3*StreamBatch, 0xee), streamFrame(t, 10, 0xff))
	for _, f := range frames[1:] {
		q <- f
	}
	for _, f := range frames {
		want = append(want, f...)
	}
	// As the stream writers do: take a frame, write it with what follows.
	for f := frames[0]; f != nil; {
		if err := WriteQueued(c, time.Second, f, q); err != nil {
			t.Fatal(err)
		}
		select {
		case f = <-q:
		default:
			f = nil
		}
	}
	if got := bytes.Join(c.writes, nil); !bytes.Equal(got, want) {
		t.Fatal("frames out of order or changed")
	}
	if c.deadlines != len(c.writes) || len(c.writes) > 6 {
		t.Fatalf("%d writes, %d deadlines for %d frames", len(c.writes), c.deadlines, len(frames))
	}
	for i, w := range c.writes {
		if len(w) > StreamBatch && len(w) != 3*StreamBatch+2 {
			t.Fatalf("write %d is %d bytes", i, len(w))
		}
	}

	c = &writeConn{fail: errors.New("gone")}
	q <- one
	if err := WriteQueued(c, time.Second, one, q); err == nil {
		t.Fatal("a failed write was not reported")
	}
}
