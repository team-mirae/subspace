// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/meshdns"
)

// heldAddr is a loopback address that something else listens on, on UDP and
// on TCP, until release is called.
func heldAddr(t *testing.T) (addr netip.AddrPort, release func()) {
	t.Helper()
	holder, err := meshdns.Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { holder.Close() })
	return holder.Addr(), func() { holder.Close() }
}

func (ts *testSession) stub() *meshdns.Server {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.dns
}

// withStub gives a test session a DNS stub on a loopback port.
func withStub(t *testing.T, ts *testSession) {
	t.Helper()
	stub, err := meshdns.Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ts.dns = stub
}

// The DNS hook is looked at when it says something changed, and now and
// then; not every two seconds. One that was overwritten is installed again.
func TestDNSWatchActsOnChanges(t *testing.T) {
	_, ts := enrolledSession(t)
	withStub(t, ts)
	ts.dnsTimes = dnsTimes{check: time.Hour, listen: time.Hour, early: noEarly}
	ts.apply(testMap(1))
	if n, domain := ts.hook.installed(); n != 1 || domain != meshDomain {
		t.Fatalf("the hook was installed %d times for %q", n, domain)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go ts.watchDNS(ctx)
	never(t, 300*time.Millisecond, "the DNS watch ran with nothing reported", func() bool { return ts.dnsRuns.Load() > 0 })

	// A report with nothing wrong: looked at, left alone.
	ts.hook.changes <- struct{}{}
	eventually(t, 5*time.Second, "a look when the hook reported a change", func() bool { return ts.dnsRuns.Load() == 1 })
	if n, _ := ts.hook.installed(); n != 1 {
		t.Fatalf("an intact hook was installed again (%d times in all)", n)
	}
	// Overwritten by someone else: installed again.
	ts.hook.mu.Lock()
	ts.hook.broken = true
	ts.hook.mu.Unlock()
	never(t, 200*time.Millisecond, "the DNS watch found the overwritten hook with no report and no check due", func() bool {
		n, _ := ts.hook.installed()
		return n > 1
	})
	ts.hook.changes <- struct{}{}
	eventually(t, 5*time.Second, "the hook installed again after the report", func() bool {
		n, _ := ts.hook.installed()
		return n == 2 && ts.hook.Intact()
	})
	cancel()

	// Without a report (one that got lost, a hook that makes none), the
	// check that comes now and then finds it.
	ts.dnsTimes = dnsTimes{check: 50 * time.Millisecond, listen: time.Hour, early: noEarly}
	ts.hook.mu.Lock()
	ts.hook.broken, ts.hook.changes = true, nil // a hook with nothing to report (systemd-resolved)
	ts.hook.mu.Unlock()
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	go ts.watchDNS(ctx)
	eventually(t, 5*time.Second, "the hook installed again by the check", func() bool {
		n, _ := ts.hook.installed()
		return n == 3 && ts.hook.Intact()
	})
}

// noEarly leaves out the looks at the hook while the tunnel comes up.
var noEarly = []time.Duration{}

// While the tunnel comes up the hook is asked a few times whatever it
// reports: that is when other programs rewrite what it set, and a rewrite
// then must not wait for the check that comes every five minutes.
func TestDNSWatchLooksWhileTheTunnelComesUp(t *testing.T) {
	if len(dnsEarly) < 3 || dnsEarly[0] > 5*time.Second || dnsEarly[len(dnsEarly)-1] >= time.Minute {
		t.Fatalf("the early looks are at %v: want a few within the first minute, the first within seconds", dnsEarly)
	}
	_, ts := enrolledSession(t)
	withStub(t, ts)
	ts.dnsTimes = dnsTimes{check: time.Hour, listen: time.Hour, early: []time.Duration{100 * time.Millisecond, 600 * time.Millisecond}}
	ts.apply(testMap(1))
	ts.hook.mu.Lock()
	ts.hook.broken, ts.hook.changes = true, nil // overwritten, and nothing reports it
	ts.hook.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	begun := time.Now()
	go ts.watchDNS(ctx)
	eventually(t, 5*time.Second, "the hook installed again at the first early look", func() bool {
		n, _ := ts.hook.installed()
		return n == 2
	})
	if d := time.Since(begun); d < 90*time.Millisecond {
		t.Fatalf("the first early look came after %v, want 100 ms", d)
	}
	ts.hook.mu.Lock()
	ts.hook.broken = true
	ts.hook.mu.Unlock()
	eventually(t, 5*time.Second, "the hook installed again at the second early look", func() bool {
		n, _ := ts.hook.installed()
		return n == 3
	})
	// After the last of them only a report or the check brings a look.
	eventually(t, 5*time.Second, "both early looks", func() bool { return ts.dnsRuns.Load() >= 2 })
	runs := ts.dnsRuns.Load()
	never(t, 400*time.Millisecond, "the DNS watch went on looking after the tunnel had come up", func() bool { return ts.dnsRuns.Load() > runs })
}

// A hook that can't be installed again when it was found overwritten is
// tried again like any step of an apply that failed, not left until the
// next map.
func TestDNSReinstallFailureIsRetried(t *testing.T) {
	_, ts := enrolledSession(t)
	withStub(t, ts)
	shortApplyRetry(ts, 20*time.Millisecond, time.Second, time.Second)
	ts.apply(testMap(1))
	ts.hook.mu.Lock()
	ts.hook.broken, ts.hook.fail = true, errTest
	ts.hook.mu.Unlock()
	ts.checkDNS(false)
	ts.mu.Lock()
	retry, said := ts.applyRetryAt, ts.dnsErr
	ts.mu.Unlock()
	if retry.IsZero() || said == "" {
		t.Fatalf("after a reinstall that failed: retry at %v, DNS error %q; want both", retry, said)
	}
	ts.hook.mu.Lock()
	ts.hook.fail = nil
	ts.hook.mu.Unlock()
	ts.maintainOnce(context.Background(), retry.Add(time.Millisecond))
	ts.mu.Lock()
	retry, said, key := ts.applyRetryAt, ts.dnsErr, ts.dnsKey
	ts.mu.Unlock()
	if !retry.IsZero() || said != "" || key == "" || !ts.hook.Intact() {
		t.Fatalf("after the retry: retry at %v, DNS error %q, installed for %q", retry, said, key)
	}
}

// A stub that couldn't listen when the tunnel came up (its address was
// taken on UDP or TCP) is started later, with the map's names and the hook;
// it used to stay away for as long as the tunnel was up.
func TestDNSStubListensLater(t *testing.T) {
	d, ts := enrolledSession(t)
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	addr, release := heldAddr(t)
	ts.hook.listen = addr
	ts.dnsErr = "the mesh DNS stub can't listen (trying again): address already in use" // as newSession leaves it
	ts.dnsTimes = dnsTimes{check: time.Hour, listen: 20 * time.Millisecond, early: noEarly}
	ts.apply(testMap(1))
	if n, _ := ts.hook.installed(); n != 0 {
		t.Fatal("a DNS hook was installed with no stub to answer")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ts.watchDNS(ctx)
	// Tried again, less and less often, while the address is taken.
	eventually(t, 5*time.Second, "a few tries at the address", func() bool { return ts.dnsRuns.Load() >= 3 })
	if ts.stub() != nil {
		t.Fatal("the stub listens on an address that is taken")
	}
	if st := d.Status(); st.DNS != "" || st.DNSError == "" {
		t.Fatalf("status with no stub: dns %q, error %q", st.DNS, st.DNSError)
	}
	release()
	eventually(t, 10*time.Second, "the stub listening once its address is free", func() bool { return ts.stub() != nil })
	eventually(t, 5*time.Second, "the hook installed for the stub", func() bool {
		n, domain := ts.hook.installed()
		return n == 1 && domain == meshDomain
	})
	if st := d.Status(); st.DNS == "" || st.DNSError != "" || ts.stub().Addr() != addr {
		t.Fatalf("status with the stub up: dns %q, error %q", st.DNS, st.DNSError)
	}
	// And then it is left alone.
	runs := ts.dnsRuns.Load()
	never(t, 300*time.Millisecond, "the DNS watch went on trying with the stub up", func() bool { return ts.dnsRuns.Load() > runs })
}

// The same for the address that takes all of the system's queries: taken
// when the map asked for it, the system's DNS is left alone, and taken over
// once the address is free.
func TestDNSCaptureListensLater(t *testing.T) {
	_, ts := enrolledSession(t)
	withStub(t, ts)
	addr, release := heldAddr(t)
	ts.hook.capture = addr
	ts.dnsTimes = dnsTimes{check: time.Hour, listen: 20 * time.Millisecond, early: noEarly}
	m := testMap(1)
	m.DNSUpstreams = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}
	ts.apply(m)
	all := func() (int, bool) {
		ts.hook.mu.Lock()
		defer ts.hook.mu.Unlock()
		return ts.hook.installs, ts.hook.all
	}
	if n, taken := all(); n != 1 || taken {
		t.Fatalf("with the capture address taken: %d installs, all queries = %v; want the mesh domain only", n, taken)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ts.watchDNS(ctx)
	eventually(t, 5*time.Second, "a few tries at the capture address", func() bool { return ts.dnsRuns.Load() >= 3 })
	if n, taken := all(); n != 1 || taken {
		t.Fatalf("while the capture address is taken: %d installs, all queries = %v", n, taken)
	}
	release()
	eventually(t, 10*time.Second, "all queries taken once the capture address is free", func() bool {
		n, taken := all()
		return n == 2 && taken
	})
	if !ts.stub().Listening(addr) {
		t.Fatal("the hook takes all queries and the stub doesn't listen for them")
	}
	runs := ts.dnsRuns.Load()
	never(t, 300*time.Millisecond, "the DNS watch went on trying with the capture address taken over", func() bool { return ts.dnsRuns.Load() > runs })
}

// A stub that comes up as the session ends is closed, not left listening.
func TestDNSStubNotStartedAfterClose(t *testing.T) {
	_, ts := enrolledSession(t)
	addr, release := heldAddr(t)
	release()
	ts.hook.listen = addr
	ts.cancel() // as close does first
	ts.listenDNS()
	if ts.stub() != nil {
		t.Fatal("a stub was started for a session that is over")
	}
	again, err := meshdns.Listen(addr, nil)
	if err != nil {
		t.Fatalf("the stub's address is still held after the session ended: %v", err)
	}
	again.Close()
}
