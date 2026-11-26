// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"testing"
	"time"
)

// An idle node with no peers has no timer of the daemon's own that goes off
// more than once a minute (finding W1): with every loop of a session
// running at its real waits, each does its first pass and then nothing for
// as long as nothing happens. (The sync loop is not among them: it waits
// for the coordinator's answer, not for a timer.)
func TestIdleSessionHasNoShortTimers(t *testing.T) {
	// The waits themselves: none below a minute but the looks at the DNS
	// hook while the tunnel comes up, which end.
	if netCheckEvery < time.Minute || dnsCheckEvery < time.Minute || maintainMax < time.Minute {
		t.Fatalf("a loop's idle wait is below a minute: network %v, DNS %v, maintenance at most %v", netCheckEvery, dnsCheckEvery, maintainMax)
	}
	if (pathTimes{}).orDefault(false).slow < 30*time.Second {
		t.Fatal("the path loop's slow looks are less than 30 s apart")
	}

	_, ts := enrolledSession(t)
	withStub(t, ts)
	ts.netEvents = func(<-chan struct{}) <-chan struct{} { return nil } // not this machine's
	ts.netSig = func() string { return "here" }
	ts.apply(testMap(1)) // no peers; the lease, the certificate and the keys are far from their end
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ts.maintain(ctx) // with the DNS watch
	go ts.pathLoop(ctx)
	go ts.sshLoop(ctx)
	go ts.watchNetwork(ctx)
	eventually(t, 5*time.Second, "each loop's first pass", func() bool {
		return ts.maintRuns.Load() >= 1 && ts.pathLooks.Load() >= 1 && ts.sshRuns.Load() >= 1
	})
	time.Sleep(200 * time.Millisecond) // what the apply's pokes set off
	maint, paths, ssh, dns := ts.maintRuns.Load(), ts.pathLooks.Load(), ts.sshRuns.Load(), ts.dnsRuns.Load()
	stats := ts.dp.called("stats")
	// (Shorter than the first look at the DNS hook after the tunnel came
	// up, which is 2 s in.)
	never(t, 1500*time.Millisecond, "a loop of an idle session with no peers ran again", func() bool {
		return ts.maintRuns.Load() != maint || ts.pathLooks.Load() != paths || ts.sshRuns.Load() != ssh || ts.dnsRuns.Load() != dns ||
			ts.kicks.Load() != 0 || ts.dp.called("stats") != stats
	})
}
