// SPDX-License-Identifier: BSD-2-Clause

package serverlog

import (
	"fmt"
	stdlog "log"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// recorder is a server's log as net/http writes it, and the lines that came
// of it.
type recorder struct {
	*stdlog.Logger
	w *Writer

	mu    sync.Mutex
	lines []string
}

func record() *recorder {
	r := &recorder{}
	r.w = New(func(l Line) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.lines = append(r.lines, fmt.Sprintf("%s|%d|%s", l.Client, l.Count, l.Text))
	})
	r.Logger = stdlog.New(r.w, "", 0)
	return r
}

// fail is a failed handshake.
func (r *recorder) fail(from, why string) {
	r.Printf("http: TLS handshake error from %s: %v", from, why)
}

// want compares the lines since it was called last, in any order.
func (r *recorder) want(t *testing.T, what string, want ...string) {
	t.Helper()
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	got := slices.Sorted(slices.Values(r.lines))
	r.lines = nil
	if slices.Sort(want); !slices.Equal(got, want) {
		t.Fatalf("%s:\n%s\nwant:\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// empty reports that nothing is remembered.
func (r *recorder) empty(t *testing.T) {
	t.Helper()
	synctest.Wait()
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	if len(r.w.clients) != 0 || len(r.w.kinds) != 0 {
		t.Fatalf("%d clients and %d kinds are still remembered", len(r.w.clients), len(r.w.kinds))
	}
}

// so that nothing in these tests falls on the end of a minute
const minute = Every + time.Second/2

// Failed handshakes are one line for a client and minute, with their number,
// however many there are.
func TestFailedHandshakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := record()
		for i := range 3000 {
			r.fail(fmt.Sprintf("192.0.2.1:%d", 1024+i), "EOF")
			r.fail(fmt.Sprintf("[2001:db8:1:2::%x]:443", i), "EOF")
			time.Sleep(time.Millisecond)
		}
		r.fail("192.0.2.1:9", "client sent an HTTP request to an HTTPS server")
		r.fail("198.51.100.1:9", "EOF")
		r.want(t, "at once", "192.0.2.1|1|EOF", "198.51.100.1|1|EOF", "2001:db8:1:2::/64|1|EOF")
		time.Sleep(minute)
		r.want(t, "after a minute", "192.0.2.1|3000|client sent an HTTP request to an HTTPS server", "2001:db8:1:2::/64|2999|EOF")

		// One who goes on has a line a minute; one who comes back after a
		// quiet minute is somebody new.
		for range 180 {
			time.Sleep(time.Second)
			r.fail("192.0.2.1:9", "EOF")
		}
		r.fail("198.51.100.1:9", "EOF")
		r.want(t, "three minutes of one a second", "192.0.2.1|56|EOF", "192.0.2.1|60|EOF", "192.0.2.1|60|EOF", "198.51.100.1|1|EOF")
		time.Sleep(10 * time.Minute)
		r.want(t, "the last of them", "192.0.2.1|4|EOF")

		// Very many clients: those there is no room for share a line.
		for i := range maxClients + 100 {
			r.fail(fmt.Sprintf("198.18.%d.%d:9", i/250, i%250), "EOF")
		}
		r.mu.Lock()
		if n := len(r.lines); n != maxClients+1 || r.lines[n-1] != "others|1|EOF" {
			t.Fatalf("%d lines for %d clients, the last %q", n, maxClients+100, r.lines[n-1])
		}
		r.lines = nil
		r.mu.Unlock()
		time.Sleep(minute)
		r.want(t, "the rest of the others", "others|99|EOF")
		time.Sleep(minute)
		r.empty(t)

		// A reason has a length.
		r.fail("192.0.2.1:9", strings.Repeat("x", 100_000))
		r.want(t, "a long reason", "192.0.2.1|1|"+strings.Repeat("x", maxReason)+"...")
	})
}

// Any other message is one line for its kind and minute, whoever and
// whatever it names. A flood of one kind takes nothing from another, nor from
// failed handshakes.
func TestOtherMessages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := record()
		for i := range 5000 {
			r.Printf("http2: received GOAWAY %+v, starting graceful shutdown", "[FrameHeader GOAWAY len=8]")
			r.Printf("http2: server connection error from 192.0.2.%d:443: PROTOCOL_ERROR", i%250)
			time.Sleep(time.Millisecond)
		}
		r.fail("192.0.2.1:9", "EOF")
		r.Printf("http: panic serving 192.0.2.7:9: one\ngoroutine 1 [running]:")
		r.Printf("http: panic serving [2001:db8::7]:9: two\ngoroutine 2 [running]:")
		r.Printf("short")
		r.want(t, "at once",
			"|1|http2: received GOAWAY [FrameHeader GOAWAY len=8], starting graceful shutdown",
			"|1|http2: server connection error from 192.0.2.0:443: PROTOCOL_ERROR",
			"192.0.2.1|1|EOF",
			"|1|http: panic serving 192.0.2.7:9: one\ngoroutine 1 [running]:",
			"|1|short")
		time.Sleep(minute)
		r.want(t, "after a minute",
			"|4999|http2: received GOAWAY [FrameHeader GOAWAY len=8], starting graceful shutdown",
			"|4999|http2: server connection error from 192.0.2.249:443: PROTOCOL_ERROR",
			"|1|http: panic serving [2001:db8::7]:9: two\ngoroutine 2 [running]:")
		time.Sleep(minute)
		r.want(t, "after a quiet minute")
		r.empty(t)

		for i := range maxKinds + 100 {
			r.Printf("kind %d of message", i)
		}
		if synctest.Wait(); len(r.w.kinds) != maxKinds+1 || len(r.lines) != maxKinds+1 {
			t.Fatalf("%d kinds remembered, %d lines", len(r.w.kinds), len(r.lines))
		}
	})
}
