// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// The end of the node's keys is announced from 30 days before, more
// urgently from 7 and from one, and said plainly once it has passed: each
// time with the day and with what extends them.
func TestKeyExpiry(t *testing.T) {
	now := time.Date(2027, 2, 1, 12, 0, 0, 0, time.Local)
	const day = 24 * time.Hour
	for _, c := range []struct {
		left  time.Duration
		level int
		says  []string
	}{
		{180 * day, 0, nil},
		{30*day + time.Hour, 0, nil},
		{30 * day, 1, []string{"expire in 30 days", "2027-03-03", "before then"}},
		{12*day + 5*time.Hour, 1, []string{"expire in 12 days", "2027-02-13"}},
		{7*day + time.Minute, 1, []string{"expire in 7 days"}},
		{7 * day, 2, []string{"expire in 7 days", "2027-02-08", "out of the mesh from then on"}},
		{36 * time.Hour, 2, []string{"expire in 1 day,", "2027-02-03"}},
		{24 * time.Hour, 3, []string{"expire in 24 hours", "2027-02-02 at 12:00", "now"}},
		{90 * time.Minute, 3, []string{"expire in 1 hour,", "at 13:30"}},
		{20 * time.Minute, 3, []string{"expire in less than 1 hour", "at 12:20"}},
		{0, 4, []string{"expired on 2027-02-01", "out of the mesh until"}},
		{-40 * day, 4, []string{"expired on 2026-12-23"}},
	} {
		level, text := keyExpiry("relay-seoul", now.Add(c.left), now)
		if level != c.level || (level == 0) != (text == "") {
			t.Errorf("keys ending in %v: level %d, %q; want level %d", c.left, level, text, c.level)
			continue
		}
		wants := c.says
		if level > 0 {
			wants = append(wants, "hyperspace node reauthorize relay-seoul")
		}
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("keys ending in %v: %q lacks %q", c.left, text, want)
			}
		}
	}
	// A map that names no end (none is known) is no warning.
	if level, text := keyExpiry("x", time.Time{}, now); level != 0 || text != "" {
		t.Errorf("no expiry known: level %d, %q", level, text)
	}
}

// syncBuffer is a log sink that a test reads while the daemon writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) count(sub string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Count(b.b.String(), sub)
}

// The warning is in the status for as long as it holds, and in the log
// once for each step it takes: a node nobody runs status on still says it.
func TestKeyExpiryInStatusAndLog(t *testing.T) {
	d, ts := enrolledSession(t)
	var logged syncBuffer
	d.log = slog.New(slog.NewTextHandler(&logged, nil))
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	const day = 24 * time.Hour
	version := uint64(0)
	in := func(left time.Duration) Status {
		version++
		m := testMap(version)
		m.Self.KeyExpiresAt = time.Now().Add(left).Round(0)
		ts.apply(m)
		return d.Status()
	}
	warnings := func() int { return logged.count("level=WARN msg=\"this node's keys") }

	if st := in(100 * day); st.KeyWarning != "" || warnings() != 0 {
		t.Fatalf("keys good for 100 days: status warning %q, %d in the log", st.KeyWarning, warnings())
	}
	st := in(20*day + time.Hour)
	if !strings.Contains(st.KeyWarning, "expire in 20 days") || !strings.Contains(st.KeyWarning, "hyperspace node reauthorize laptop") || warnings() != 1 {
		t.Fatalf("keys good for 20 days: status warning %q, %d in the log", st.KeyWarning, warnings())
	}
	// The same step again, in other maps: in the status still, not in the
	// log again.
	if st := in(19*day + time.Hour); !strings.Contains(st.KeyWarning, "expire in 19 days") || warnings() != 1 {
		t.Fatalf("a day later: status warning %q, %d in the log", st.KeyWarning, warnings())
	}
	if in(6*day + time.Hour); warnings() != 2 {
		t.Fatalf("within 7 days: %d warnings in the log, want 2", warnings())
	}
	if in(5 * time.Hour); warnings() != 3 {
		t.Fatalf("within a day: %d warnings in the log, want 3", warnings())
	}
	if st := in(-time.Hour); !strings.Contains(st.KeyWarning, "expired on") || warnings() != 4 {
		t.Fatalf("expired: status warning %q, %d in the log", st.KeyWarning, warnings())
	}
	// Extended on the coordinator: nothing left to say, and the next time
	// starts over.
	if st := in(180 * day); st.KeyWarning != "" || warnings() != 4 {
		t.Fatalf("extended: status warning %q, %d in the log", st.KeyWarning, warnings())
	}
	if in(29 * day); warnings() != 5 {
		t.Fatalf("near again after being extended: %d warnings in the log, want 5", warnings())
	}
}

// The status carries the address the coordinator sees this node at, as the
// map says it (self.public_addr), in canonical form; a map without one, or
// with one that can be nobody's view of this node, leaves it out.
func TestPublicAddrInStatus(t *testing.T) {
	d, ts := enrolledSession(t)
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	version := uint64(0)
	with := func(a netip.Addr) string {
		version++
		m := testMap(version)
		m.Self.PublicAddr = a
		ts.apply(m)
		return d.Status().PublicAddr
	}
	for _, c := range []struct{ in, want string }{
		{"203.0.113.7", "203.0.113.7"},
		{"2001:db8::7", "2001:db8::7"},
		{"::ffff:203.0.113.7", "203.0.113.7"},
		{"192.168.1.20", "192.168.1.20"}, // a coordinator on the LAN: the CLI says what it is
		{"fe80::1%\x1b[2J", ""},          // a zone is free text
		{"::ffff:203.0.113.7%\x1b[2J", ""},
		{"0.0.0.0", ""}, {"::", ""}, {"224.0.0.1", ""}, {"ff02::1", ""},
	} {
		if got := with(netip.MustParseAddr(c.in)); got != c.want {
			t.Errorf("self.public_addr %q: status has %q, want %q", c.in, got, c.want)
		}
	}
	if got := with(netip.Addr{}); got != "" {
		t.Errorf("a map with no public_addr: status has %q", got)
	}
	// As the coordinator sends it: the map's JSON, with a zone that would
	// act on a terminal.
	var m api.NetMap
	if err := json.Unmarshal([]byte(`{"self":{"public_addr":"fe80::1%\u001b]0;owned\u0007"}}`), &m); err != nil {
		t.Fatalf("the map's decoder refuses a zoned address (then so much the better; adjust this test): %v", err)
	}
	if got := with(m.Self.PublicAddr); got != "" {
		t.Errorf("a zoned public_addr from the map's JSON: status has %q", got)
	}
}
