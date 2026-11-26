// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/relay/state"
)

// The relay shows its certificate, and asks for the client's (naming the
// mesh root), only when it is asked for by its own mesh name. A scanner of
// the port got both (finding #126).
func TestCertificateOnlyByName(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a := h.node("node-a")
	probe := func(name string) (sawCert, askedForOurs bool, err error) {
		c, err := tls.Dial("tcp", h.tlsAddr, &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
			VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error { sawCert = true; return nil },
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				askedForOurs = true
				return &a.cert, nil
			}})
		if err == nil {
			c.Close()
		}
		return sawCert, askedForOurs, err
	}
	for _, name := range []string{"", "scanner.example", "relay-node.test.evil.example", "other.test"} {
		if saw, asked, err := probe(name); err == nil || saw || asked {
			t.Fatalf("server name %q: certificate shown %v, client certificate requested %v, err %v", name, saw, asked, err)
		}
	}
	// Names compare without case.
	for _, name := range []string{"relay-node.test", "RELAY-node.Test"} {
		if saw, asked, err := probe(name); err != nil || !saw || !asked {
			t.Fatalf("server name %q: certificate shown %v, client certificate requested %v, err %v", name, saw, asked, err)
		}
	}
	// A renewed certificate under another name: that name from then on.
	renamed := h.ca.issue(t, "relay-renamed", nil, nil)
	h.r.SetCertificate(&renamed)
	if saw, _, err := probe("relay-node.test"); err == nil || saw {
		t.Fatal("certificate shown for the old name")
	}
	if saw, _, err := probe("relay-renamed.test"); err != nil || !saw {
		t.Fatalf("new name: %v", err)
	}
}

// flaky is a listener whose Accept fails a number of times first, and
// remembers what it handed out.
type flaky struct {
	net.Listener
	fails atomic.Int32
	mu    sync.Mutex
	conns []net.Conn
}

func (l *flaky) Accept() (net.Conn, error) {
	if l.fails.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: errors.New("too many open files")}
	}
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

// An error from Accept that isn't the listener closing (no descriptors
// left) doesn't end the relay's accept loop (finding #126).
func TestAcceptLoopSurvivesErrors(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fl := &flaky{Listener: ln}
	fl.fails.Store(6)
	done := make(chan error, 1)
	go func() { done <- h.r.ServeTLS(fl) }()
	h.tlsAddr = ln.Addr().String()
	a := h.node("node-a")
	h.register(a) // after the six failures, on the same loop
	if fl.fails.Load() >= 0 {
		t.Fatal("the listener's failures were not reached")
	}
	select {
	case err := <-done:
		t.Fatalf("accept loop ended: %v", err)
	default:
	}
	ln.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("accept loop ended with %v, want the listener closing", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("accept loop still running after the listener closed")
	}
}

// The cap day only moves forward: a clock stepping back across midnight
// used to start "yesterday" with an empty counter, and today again with
// another at the next midnight (finding #126).
func TestCapDayNeverGoesBack(t *testing.T) {
	payload := []byte("0123456789")
	frame := len(relayproto.Deliver(testKey, 1, [32]byte{}, 1, payload))
	h := newHarness(t, hopt{cap: uint64(3 * frame)})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	send := func() { h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, payload)) }
	rebind := func() {
		h.sendUDP(b, b.keepalive())
		h.waitFor("keepalive", func(s *state.Status) bool {
			for _, g := range s.Registrations {
				if g.NodeID == "node-b" && g.LastSeen.Equal(h.clk.Now()) {
					return true
				}
			}
			return false
		})
	}
	// Five seconds into 2026-11-21 (+09:00): two frames of the day's three.
	midnight := time.Date(2026, 11, 20, 15, 0, 0, 0, time.UTC)
	h.clk.Set(midnight.Add(5 * time.Second))
	rebind()
	for range 2 {
		send()
		readUDP(t, b.udp)
	}
	// The clock steps back ten seconds, into the 20th: same day, same
	// count, and what is left of the cap is all there is.
	h.clk.Set(midnight.Add(-5 * time.Second))
	var s state.Status
	h.r.Snapshot(&s)
	if s.Day != "2026-11-21" || s.EgressBytes != uint64(2*frame) {
		t.Fatalf("after the step back: day %s, %d bytes; want 2026-11-21 and %d", s.Day, s.EgressBytes, 2*frame)
	}
	send()
	readUDP(t, b.udp)
	send()
	// The cap is reached; it resets when the counter's day ends, not at
	// the midnight the clock is about to pass a second time.
	resume := expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusLimitReached, b.key)
	if want := midnight.Add(24 * time.Hour); !resume.Equal(want) {
		t.Fatalf("resume at %v, want the end of the counter's day %v", resume.UTC(), want)
	}
	h.clk.Set(midnight.Add(time.Second)) // midnight again: no new day
	h.clk.Add(time.Second)
	send()
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusLimitReached, b.key)
	h.r.Snapshot(&s)
	if s.Day != "2026-11-21" || s.EgressBytes != uint64(3*frame) {
		t.Fatalf("at the second midnight: day %s, %d bytes", s.Day, s.EgressBytes)
	}
	// The next day does start a new count.
	h.clk.Set(midnight.Add(24 * time.Hour))
	rebind()
	h.clk.Add(time.Second) // a's Status answers have their pace too
	send()
	readUDP(t, b.udp)
	h.r.Snapshot(&s)
	if s.Day != "2026-11-22" || s.EgressBytes != uint64(frame) {
		t.Fatalf("next day: day %s, %d bytes", s.Day, s.EgressBytes)
	}

	// A restart with the clock behind the persisted day keeps the count.
	clk := &clock{t: midnight.Add(-time.Hour)}
	r2 := New(Options{Cap: 1e9, DayOffset: 9 * time.Hour, Usage: state.Usage{Day: "2026-11-21", Bytes: 777}, Now: clk.Now})
	r2.Snapshot(&s)
	if s.Day != "2026-11-21" || s.EgressBytes != 777 {
		t.Fatalf("restart with the clock behind: day %s, %d bytes", s.Day, s.EgressBytes)
	}
	// Something that isn't a date can't hold the counter back.
	r3 := New(Options{Cap: 1e9, DayOffset: 9 * time.Hour, Usage: state.Usage{Day: "zzzz", Bytes: 777}, Now: clk.Now})
	r3.Snapshot(&s)
	if s.Day != "2026-11-20" || s.EgressBytes != 0 {
		t.Fatalf("unreadable day: day %s, %d bytes", s.Day, s.EgressBytes)
	}
}
