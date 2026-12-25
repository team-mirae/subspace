// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// deadlineWriter keeps the last read deadline that was set.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	at time.Time
}

func (w *deadlineWriter) SetReadDeadline(t time.Time) error { w.at = t; return nil }

// The deadline of a body is gone once the body is read. After a failure it
// stays on HTTP/1.1, where the rest of the body is still on the connection. On
// HTTP/2 it goes then too: the server would keep the stream until it passes.
func TestReadBodyTakesItsDeadlineBack(t *testing.T) {
	const most = 16
	for _, c := range []struct {
		what  string
		body  func() io.Reader
		http1 bool // the deadline stays there
	}{
		{"read", func() io.Reader { return strings.NewReader("all of it") }, false},
		{"given up", func() io.Reader { return iotest.ErrReader(io.ErrUnexpectedEOF) }, true},
		{"too long", func() io.Reader { return strings.NewReader(strings.Repeat("x", most+1)) }, true},
	} {
		for proto, stays := range map[int]bool{1: c.http1, 2: false} {
			r := httptest.NewRequest("POST", "/", c.body())
			r.ProtoMajor = proto
			w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			ReadBody(w, r, most, time.Minute)
			if got := !w.at.IsZero(); got != stays {
				t.Errorf("HTTP/%d, a body that is %s: a deadline left behind: %v, want %v", proto, c.what, got, stays)
			}
		}
	}
}
