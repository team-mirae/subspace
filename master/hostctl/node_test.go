// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Node keys expire 90 or 180 days after enrollment, and nothing could move
// the date (finding #94): at the instant, the node dropped out of the mesh
// (a relay out of every map) and could only be deleted and enrolled again.
// `node reauthorize` moves it, and status and node list say when it is
// near, relays included.
func TestNodeReauthorize(t *testing.T) {
	c := meshWorld(t) // web (cloud, 180 days), mw (gate, 180 in this fixture), aws (relay, 90 days)
	row := func(name string) model.Node {
		t.Helper()
		var n model.Node
		c.Store.View(func(v *store.View) error { n, _ = nodeByName(v, name); return nil })
		return n
	}
	real := time.Now()
	at := func(d time.Duration) { c.Now = func() time.Time { return real.Add(d) } }
	day := 24 * time.Hour
	lines := func(out, about string) (got []string) {
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, about) {
				got = append(got, l)
			}
		}
		return got
	}

	// Far from expiry: nothing said.
	if out := mustRun(t, c, "status"); strings.Contains(out, "): keys ") {
		t.Fatalf("status mentions keys with every expiry months away:\n%s", out)
	}
	if out := mustRun(t, c, "node list"); strings.Contains(out, "left") || strings.Contains(out, "EXPIRED") {
		t.Fatalf("node list marks an expiry months away:\n%s", out)
	}
	// 30, 7 and 1 days before the relay's keys expire, and after.
	for _, c2 := range []struct {
		in                time.Duration
		status, list, cmd string
	}{
		{90*day - 29*day, "keys expire", "days left)", "node reauthorize aws"},
		{90*day - 6*day, "keys expire", "days left!)", "node reauthorize aws"},
		{90*day - 5*time.Hour, "keys expire", "hours left!!)", "node reauthorize aws"},
		{90*day + time.Hour, "keys EXPIRED", "(EXPIRED)", "node reauthorize aws"},
	} {
		at(c2.in)
		st := lines(mustRun(t, c, "status"), "node aws")
		if len(st) != 1 || !strings.Contains(st[0], c2.status) || !strings.Contains(st[0], c2.cmd) || !strings.Contains(st[0], "(relay)") {
			t.Errorf("%v on: status says %q about the relay's keys", c2.in, st)
		}
		if ls := lines(mustRun(t, c, "node list"), "aws"); len(ls) != 1 || !strings.Contains(ls[0], c2.list) {
			t.Errorf("%v on: node list says %q, want a note ending %q", c2.in, ls, c2.list)
		}
		if out := mustRun(t, c, "relay show", "aws"); !strings.Contains(out, c2.list[:len(c2.list)-1]) {
			t.Errorf("%v on: relay show doesn't say so:\n%s", c2.in, out)
		}
		if st := lines(mustRun(t, c, "status"), "node web1"); len(st) != 0 {
			t.Errorf("%v on: status warns about web, whose keys last 180 days: %q", c2.in, st)
		}
	}
	at(0)

	// Re-authorizing: the tranche's lifetime from now by default.
	was := row("aws").KeyExpiresAt
	out := mustRun(t, c, "node reauthorize", "aws")
	if got := row("aws").KeyExpiresAt; !got.After(was) || got.Sub(time.Now()) < 89*day || got.Sub(time.Now()) > 90*day+time.Hour || !strings.Contains(out, "keys now expire") {
		t.Fatalf("reauthorize aws: keys expire %v (was %v): %s", got, was, out)
	}
	mustRun(t, c, "node reauthorize", "web1", "-days", "20")
	if got := row("web1").KeyExpiresAt.Sub(time.Now()); got < 19*day || got > 20*day+time.Hour {
		t.Fatalf("reauthorize web -days 20: %v left", got)
	}
	if st := lines(mustRun(t, c, "status"), "node web1"); len(st) != 1 || !strings.Contains(st[0], "days left") {
		t.Fatalf("status after shortening web's keys to 20 days: %q", st)
	}
	// Never past what the tranche allows: 90 days where exposed, else 180.
	mustRefuse(t, c, "1 to 90", "node reauthorize", "aws", "-days", "91")
	mustRefuse(t, c, "1 to 180", "node reauthorize", "web1", "-days", "181")
	mustRefuse(t, c, "1 to 180", "node reauthorize", "web1", "-days", "-5")
	// (2^64 nanoseconds and 25 minutes: not 25 minutes.)
	mustRefuse(t, c, "1 to 180", "node reauthorize", "web1", "-days", "213504")
	for _, s := range []string{"213504d", "106752d", "36501d", "0d", "-1d"} {
		if d, err := parseDays(s); err == nil {
			t.Errorf("parseDays(%q) = %v", s, d)
		}
	}
	if d, err := parseDays("36500d"); err != nil || d != 36500*24*time.Hour {
		t.Errorf("a hundred years: %v, %v", d, err)
	}
	mustRefuse(t, c, "no node", "node reauthorize", "nosuch")
	mustRun(t, c, "node reauthorize", "web1", "-days", "180")

	// A node whose certificate ran out while its keys were expired is told
	// apart: within the renewal grace it comes back by itself, past it it
	// doesn't.
	setCert := func(end time.Time) {
		t.Helper()
		if err := c.Store.Update(hostActor, "test", func(tx *store.Tx) error {
			n, _ := nodeByName(tx, "web1")
			n.CertSerial, n.CertNotAfter = "abc123", end
			return store.Put(tx, db.Nodes, n)
		}); err != nil {
			t.Fatal(err)
		}
	}
	setCert(time.Now().Add(-10 * day))
	if out := mustRun(t, c, "node reauthorize", "web1"); !strings.Contains(out, "renews by itself") {
		t.Fatalf("certificate expired 10 days ago:\n%s", out)
	}
	setCert(time.Now().Add(-31 * day))
	if out := mustRun(t, c, "node reauthorize", "web1"); !strings.Contains(out, "enroll it again") {
		t.Fatalf("certificate expired 31 days ago:\n%s", out)
	}
}
