// SPDX-License-Identifier: BSD-2-Clause

package filter

import (
	"encoding/json"
	"testing"
	"time"
)

const (
	finack = 0x11
	pshack = 0x18
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func idleFilter() (*Filter, *clock) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	f := newFilter()
	f.now = c.now
	f.SetLocal(self)
	f.SetRules(rules)
	return f, c
}

// open sets up a TCP connection between self and core and returns the
// local and the remote port: opened by this node (to core:22) or by core
// (to self:22, which the rules allow).
func open(t *testing.T, f *Filter, byPeer bool) (lp, rp uint16) {
	t.Helper()
	if byPeer {
		if !f.Inbound(tcp(core, self, 50000, 22, syn)) {
			t.Fatal("allowed SYN dropped")
		}
		f.Outbound(tcp(self, core, 22, 50000, synack))
		if !f.Inbound(tcp(core, self, 50000, 22, ack)) {
			t.Fatal("ACK dropped")
		}
		return 22, 50000
	}
	f.Outbound(tcp(self, core, 50000, 22, syn))
	if !f.Inbound(tcp(core, self, 22, 50000, synack)) {
		t.Fatal("SYN-ACK dropped")
	}
	f.Outbound(tcp(self, core, 50000, 22, ack))
	return 50000, 22
}

// Findings P5: an established TCP connection that is silent for a quarter
// of an hour (an idle ssh, a pooled database connection) was cut, and
// nothing could bring it back. It may be silent for a day now, whichever
// side opened it and whichever speaks first afterwards.
func TestIdleEstablishedTCPSurvives(t *testing.T) {
	for _, byPeer := range []bool{false, true} {
		for _, idle := range []time.Duration{16 * time.Minute, 3 * time.Hour, tcpEstablishedTimeout - time.Minute} {
			// This node speaks first after the silence.
			f, c := idleFilter()
			lp, rp := open(t, f, byPeer)
			c.advance(idle)
			f.Outbound(tcp(self, core, lp, rp, pshack))
			if !f.Inbound(tcp(core, self, rp, lp, ack)) {
				t.Errorf("opened by peer=%v, idle %v: the peer's ACK to this node's data was dropped", byPeer, idle)
			}
			// The peer speaks first.
			f, c = idleFilter()
			lp, rp = open(t, f, byPeer)
			c.advance(idle)
			if !f.Inbound(tcp(core, self, rp, lp, pshack)) {
				t.Errorf("opened by peer=%v, idle %v: the peer's data was dropped", byPeer, idle)
			}
		}
		// Past the day it is gone, like any other entry.
		f, c := idleFilter()
		lp, rp := open(t, f, byPeer)
		c.advance(tcpEstablishedTimeout + time.Minute)
		if f.Inbound(tcp(core, self, rp, lp, pshack)) {
			t.Errorf("opened by peer=%v: the connection outlived its idle time", byPeer)
		}
	}
}

// The long idle time is for connections that were answered. A SYN nobody
// answered, and a peer's SYN this node never answered, keep the short one.
func TestUnansweredTCPStaysShort(t *testing.T) {
	f, c := idleFilter()
	f.Outbound(tcp(self, edge, 50000, 443, syn))
	f.Outbound(tcp(self, edge, 50000, 443, syn)) // retransmissions are one-way too
	c.advance(tcpTimeout + time.Second)
	if f.Inbound(tcp(edge, self, 443, 50000, synack)) {
		t.Fatal("a SYN-ACK long after an unanswered SYN passed")
	}
	if !f.Inbound(tcp(core, self, 40000, 22, syn)) {
		t.Fatal("allowed SYN dropped")
	}
	c.advance(tcpTimeout + time.Second)
	if f.Inbound(tcp(core, self, 40000, 22, ack)) {
		t.Fatal("a peer's unanswered SYN held the tuple past the short time")
	}
}

// The rule that a remote peer alone can't keep a tuple open holds for
// established connections too: the day counts from this node's last
// packet, whatever the peer sends meanwhile.
func TestRemoteAloneCannotKeepEstablishedTCPOpen(t *testing.T) {
	for _, byPeer := range []bool{false, true} {
		f, c := idleFilter()
		lp, rp := open(t, f, byPeer)
		for range 30 { // the peer sends every hour for 30 hours; this node never answers
			c.advance(time.Hour)
			passed := f.Inbound(tcp(core, self, rp, lp, pshack))
			if elapsed := c.t.Sub(time.Unix(1_800_000_000, 0)); elapsed > tcpEstablishedTimeout && passed {
				t.Fatalf("opened by peer=%v: the peer's packets alone kept the connection open for %v", byPeer, elapsed)
			}
		}
		// With this node answering, the same exchange goes on for good.
		f, c = idleFilter()
		lp, rp = open(t, f, byPeer)
		for range 30 {
			c.advance(time.Hour)
			if !f.Inbound(tcp(core, self, rp, lp, pshack)) {
				t.Fatalf("opened by peer=%v: a connection both sides use was cut", byPeer)
			}
			f.Outbound(tcp(self, core, lp, rp, ack))
		}
	}
}

// Findings P5: a half-closed connection was cut 30 s after the first FIN,
// however busy it was. This node's packets extend it now.
func TestHalfClosedTCPLivesWhileThisNodeSends(t *testing.T) {
	// This node is done sending; the peer streams on and this node
	// acknowledges.
	f, c := idleFilter()
	lp, rp := open(t, f, false)
	f.Outbound(tcp(self, core, lp, rp, finack))
	for i := range 120 {
		c.advance(time.Second)
		if !f.Inbound(tcp(core, self, rp, lp, pshack)) {
			t.Fatalf("the peer's data was dropped %d s after this node's FIN, although this node acknowledged every second", i+1)
		}
		f.Outbound(tcp(self, core, lp, rp, ack))
	}
	// The peer is done sending; this node streams on.
	f, c = idleFilter()
	lp, rp = open(t, f, true)
	if !f.Inbound(tcp(core, self, rp, lp, finack)) {
		t.Fatal("FIN dropped")
	}
	for i := range 120 {
		c.advance(time.Second)
		f.Outbound(tcp(self, core, lp, rp, pshack))
		if !f.Inbound(tcp(core, self, rp, lp, ack)) {
			t.Fatalf("the peer's ACK was dropped %d s after its FIN, although this node was still sending", i+1)
		}
	}
	// Once this node stops, the entry ends after the closing time, whatever
	// the peer still sends: a closed connection doesn't linger for a day.
	c.advance(closingTimeout / 2)
	if !f.Inbound(tcp(core, self, rp, lp, ack)) {
		t.Fatal("dropped inside the closing time")
	}
	c.advance(closingTimeout/2 + time.Second)
	if f.Inbound(tcp(core, self, rp, lp, ack)) {
		t.Fatal("a closing connection outlived the closing time after this node's last packet")
	}
}

// After the peer's FIN, the peer alone doesn't keep the entry either.
func TestRemoteAloneCannotKeepClosingTCPOpen(t *testing.T) {
	f, c := idleFilter()
	lp, rp := open(t, f, true)
	if !f.Inbound(tcp(core, self, rp, lp, finack)) {
		t.Fatal("FIN dropped")
	}
	for i := range 60 {
		c.advance(time.Second)
		if passed := f.Inbound(tcp(core, self, rp, lp, pshack)); passed && i+1 > int(closingTimeout/time.Second) {
			t.Fatalf("the peer's packets alone kept a closing connection open for %d s", i+1)
		}
	}
}

// A new connection this node opens on a tuple whose last connection closed
// is a new connection: not closing, and established once answered.
func TestTupleReusedAfterClose(t *testing.T) {
	f, c := idleFilter()
	lp, rp := open(t, f, false)
	f.Outbound(tcp(self, core, lp, rp, finack))
	f.Inbound(tcp(core, self, rp, lp, finack))
	f.Outbound(tcp(self, core, lp, rp, ack))
	c.advance(5 * time.Second) // inside the closing time: the entry is still there
	lp, rp = open(t, f, false)
	c.advance(time.Hour)
	if !f.Inbound(tcp(core, self, rp, lp, pshack)) {
		t.Fatal("a new connection on a reused tuple kept the old one's closing time")
	}
}

// A cut connection's tombstone doesn't get the long lifetime, and revoking
// still cuts an established connection the peer opened at once.
func TestRevokedEstablishedTCP(t *testing.T) {
	f, c := idleFilter()
	lp, rp := open(t, f, true)
	f.SetRules(nil)
	if f.Inbound(tcp(core, self, rp, lp, pshack)) {
		t.Fatal("an established inbound connection survived the rule change")
	}
	f.Outbound(tcp(self, core, lp, rp, ack)) // the local server still answering
	c.advance(tcpTimeout + time.Second)
	f.SetRules(rules)
	if f.Inbound(tcp(core, self, rp, lp, pshack)) {
		t.Fatal("a tombstone lived for the long idle time and came back with the rule")
	}
}

// A restart carries established connections over with their long expiry,
// and still refuses an expiry no flow can have.
func TestSaveRestoreEstablished(t *testing.T) {
	f, c := idleFilter()
	lp, rp := open(t, f, false)
	f.Outbound(tcp(self, edge, 51000, 443, syn)) // unanswered
	c.advance(time.Hour)
	b := f.Save()
	c.advance(2 * time.Second)
	g := newFilter()
	g.now = c.now
	if n := g.Restore(b, time.Minute); n != 1 {
		t.Fatalf("restored %d flows, want the established one only (the unanswered SYN is an hour old)", n)
	}
	g.SetLocal(self)
	g.SetRules(rules)
	c.advance(20 * time.Hour)
	if !g.Inbound(tcp(core, self, rp, lp, pshack)) {
		t.Fatal("an established connection lost its idle time in the restart")
	}
	at := c.t.Format(time.RFC3339)
	forged := func(est string, exp time.Duration) []byte {
		return []byte(`{"at":"` + at + `","flows":[{"proto":6,"remote":"10.98.0.2:1","local":"10.97.0.2:2","exp":"` + c.t.Add(exp).Format(time.RFC3339) + `"` + est + `}]}`)
	}
	for _, tc := range []struct {
		est  string
		exp  time.Duration
		want int
	}{
		{``, tcpTimeout + time.Hour, 0},                       // not established: the short bound
		{`,"est":true`, tcpEstablishedTimeout + time.Hour, 0}, // nothing lives longer than a day
		{`,"est":true,"closing":true`, time.Hour, 0},          // closing: the closing bound
		{`,"est":true`, tcpEstablishedTimeout - time.Hour, 1}, // an expiry an established flow can have
		{``, tcpTimeout - time.Minute, 1},                     // and a table from before v0.5.8
		{`,"est":true,"closing":true`, closingTimeout / 2, 1}, //
		// The real expiry beside one an older daemon accepts (what Save
		// writes), held to the same bounds.
		{`,"est":true,"until":"` + c.t.Add(tcpEstablishedTimeout-time.Hour).Format(time.RFC3339) + `"`, tcpTimeout, 1},
		{`,"est":true,"until":"` + c.t.Add(tcpEstablishedTimeout+time.Hour).Format(time.RFC3339) + `"`, tcpTimeout, 0},
		{`,"until":"` + c.t.Add(time.Hour).Format(time.RFC3339) + `"`, tcpTimeout, 0},
		{`,"est":true,"until":"` + c.t.Add(-time.Hour).Format(time.RFC3339) + `"`, tcpTimeout, 0},
	} {
		h := newFilter()
		h.now = c.now
		if n := h.Restore(forged(tc.est, tc.exp), time.Minute); n != tc.want {
			t.Errorf("flow {%s} expiring in %v: restored %d, want %d", tc.est, tc.exp, n, tc.want)
		}
	}
}

// A daemon before v0.5.8 refuses a saved flow that expires more than
// tcpTimeout from now: no flow of its own could. Had Save written an
// established connection's expiry, up to a day out, as it is, rolling an
// update back would have cut every established connection through the
// filter. The expiry such a daemon reads is one it accepts, and gives the
// connection all the idle time that daemon gives any; the real one is
// beside it for a daemon that knows it.
func TestSaveIsTakenByAnOlderDaemon(t *testing.T) {
	f, c := idleFilter()
	lp, rp := open(t, f, true)                   // established
	f.Outbound(tcp(self, edge, 51000, 443, syn)) // unanswered
	c.advance(5 * time.Minute)
	var tbl struct {
		At    time.Time
		Flows []struct {
			Proto      uint8
			Exp, Until time.Time
			Est        bool
		}
	}
	b := f.Save()
	if err := json.Unmarshal(b, &tbl); err != nil || len(tbl.Flows) != 2 {
		t.Fatalf("saved table: %v, %d flows", err, len(tbl.Flows))
	}
	for _, fl := range tbl.Flows {
		// What Restore checked before v0.5.8, at the moment of the save and
		// a while after it.
		if !tbl.At.Before(fl.Exp) || fl.Exp.After(tbl.At.Add(tcpTimeout)) {
			t.Errorf("a flow saved with expiry %v after the save (est=%v): an older daemon refuses it", fl.Exp.Sub(tbl.At), fl.Est)
		}
		if fl.Est != !fl.Until.IsZero() {
			t.Errorf("est=%v, real expiry %v: only the established flow needs one", fl.Est, fl.Until)
		}
		if fl.Est && fl.Until.Sub(tbl.At) != tcpEstablishedTimeout-5*time.Minute {
			t.Errorf("the established flow's real expiry is %v after the save", fl.Until.Sub(tbl.At))
		}
	}
	// This daemon gives the connection back its day.
	g := newFilter()
	g.now = c.now
	if n := g.Restore(b, time.Minute); n != 2 {
		t.Fatalf("restored %d flows, want 2", n)
	}
	g.SetLocal(self)
	g.SetRules(rules)
	c.advance(20 * time.Hour)
	if !g.Inbound(tcp(core, self, rp, lp, pshack)) {
		t.Fatal("an established connection lost its idle time in the restart")
	}
}
