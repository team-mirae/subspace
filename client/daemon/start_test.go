// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// shortStartRetry makes d's waits between tunnel starts short for a test.
func shortStartRetry(d *Daemon, first, most, held time.Duration) {
	d.mu.Lock()
	d.startTimes = startTimes{first, most, held}
	d.mu.Unlock()
}

func running(d *Daemon) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sess != nil
}

// A daemon started while another answers on its socket (one run by hand,
// then `systemctl start subspace`) refuses to start, before it touches
// anything: the socket stays the first one's, and the system's DNS is not
// put back under it. A socket file nobody listens on (a killed daemon's)
// doesn't stop a start.
func TestSecondDaemonRefuses(t *testing.T) {
	sock := filepath.Join(shortDir(t), "s")
	first := testDaemon(t)
	first.cfg.Socket = sock
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- first.Run(ctx) }()
	eventually(t, 5*time.Second, "the first daemon answers", func() bool {
		_, err := CallTimeout(sock, Request{Cmd: "status"}, time.Second)
		return err == nil
	})

	second := testDaemon(t)
	second.cfg.Socket = sock
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	err := second.Run(ctx2) // returns at once, or it ran
	var other *OtherDaemonError
	if !errors.As(err, &other) || other.Socket != sock || !strings.Contains(err.Error(), "stop that one first") {
		t.Fatalf("second daemon: %v", err)
	}
	if n := restoredFor(second.cfg.StateDir); n != 0 {
		t.Fatalf("the second daemon put the DNS back %d times under the first", n)
	}
	if _, err := CallTimeout(sock, Request{Cmd: "status"}, time.Second); err != nil {
		t.Fatalf("the first daemon's socket after the second's start: %v", err)
	}
	if err := CheckNoOtherDaemon(sock, time.Second); err == nil {
		t.Fatal("CheckNoOtherDaemon: no daemon seen")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// What a killed daemon leaves: the socket file, with no one listening.
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if _, err := os.Stat(sock); err != nil {
		t.Fatal(err)
	}
	if err := CheckNoOtherDaemon(sock, time.Second); err != nil {
		t.Fatalf("a dead daemon's socket: %v", err)
	}
	third := testDaemon(t)
	third.cfg.Socket = sock
	ctx, cancel = context.WithCancel(context.Background())
	go func() { done <- third.Run(ctx) }()
	eventually(t, 5*time.Second, "a daemon starts over a dead one's socket", func() bool {
		_, err := CallTimeout(sock, Request{Cmd: "status"}, time.Second)
		return err == nil
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The system's DNS is put back before anything else when the daemon
// starts, and on a down that finds no tunnel to take down (finding #110):
// both used to leave it pointing at a stub that was gone.
func TestDNSRestoredAtStartAndOnDown(t *testing.T) {
	pki := newMeshPKI(t)
	d := testDaemon(t)
	pki.enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(time.Hour))
	d.cfg.Socket = filepath.Join(shortDir(t), "s")
	dir := d.cfg.StateDir
	restoredAtOpen := -1
	d.openSession = func() (*session, error) {
		restoredAtOpen = restoredFor(dir)
		return nil, errors.New("no datapath in tests")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	eventually(t, 5*time.Second, "the daemon tried to bring the tunnel up", func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return restoredAtOpen >= 0
	})
	if restoredAtOpen != 1 {
		t.Fatalf("DNS was restored %d times before the tunnel's first start, want once", restoredAtOpen)
	}

	// down with no tunnel up: restored again.
	d.Down()
	if n := restoredFor(dir); n != 2 {
		t.Fatalf("DNS restored %d times after a down with the tunnel already down, want 2", n)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// down with a tunnel up: the session's own hook puts it back.
	d2 := testDaemon(t)
	pki.enroll(d2, "https://hyperspace.example", "desktop", time.Now().Add(time.Hour))
	ts := newTestSession(t, d2)
	ts.open(d2)
	d2.mu.Lock()
	d2.startLocked()
	d2.mu.Unlock()
	if !running(d2) {
		t.Fatalf("the test session did not start: %s", d2.Status().Error)
	}
	d2.Down()
	if n := restoredFor(d2.cfg.StateDir); n != 0 {
		t.Fatalf("down with the tunnel up restored DNS %d times beside the session's hook", n)
	}
	ts.hook.mu.Lock()
	removes := ts.hook.removes
	ts.hook.mu.Unlock()
	if removes != 1 || !ts.dp.closed {
		t.Fatalf("down: DNS hook removed %d times, datapath closed %v; want once and closed", removes, ts.dp.closed)
	}
	// Taken down on purpose: the unreachable routes beneath the mesh
	// ranges, which outlive a restart, go too.
	if ts.dp.called("backstops removed while open") != 1 {
		t.Fatalf("down: backstops removed %d times before the datapath closed, want once", ts.dp.called("backstops removed while open"))
	}
}

// A tunnel that can't be brought up is tried again, each time after twice
// the wait, until it comes up; it used to be tried once (findings #110, P9).
func TestTunnelStartIsRetried(t *testing.T) {
	pki := newMeshPKI(t)
	d := testDaemon(t)
	shortStartRetry(d, 20*time.Millisecond, 80*time.Millisecond, time.Hour)
	pki.enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(time.Hour))
	ts := newTestSession(t, d)
	var mu sync.Mutex
	var tries []time.Time
	d.openSession = func() (*session, error) {
		mu.Lock()
		defer mu.Unlock()
		tries = append(tries, time.Now())
		if len(tries) <= 5 {
			return nil, errors.New("utun: no buffer space available")
		}
		return ts.session, nil
	}
	if st, err := d.Up("", "", "", "", ""); err != nil || st.Running {
		t.Fatalf("up: %v, running %v; want a first start that fails", err, st.Running)
	}
	if st := d.Status(); st.Error == "" {
		t.Fatal("status shows no error while the tunnel can't be brought up")
	}
	eventually(t, 10*time.Second, "the tunnel came up after starts that failed", func() bool { return running(d) })
	mu.Lock()
	defer mu.Unlock()
	if len(tries) != 6 {
		t.Fatalf("%d starts, want 6 (five that failed and one that didn't)", len(tries))
	}
	// 20, 40, 80, 80, 80 ms: each wait at least what it was set to, and
	// never shorter than the one before it.
	want := []time.Duration{20, 40, 80, 80, 80}
	for i, w := range want {
		if got := tries[i+1].Sub(tries[i]); got < w*time.Millisecond {
			t.Errorf("start %d came %v after the one before it, want at least %v", i+2, got, w*time.Millisecond)
		}
	}
	if st := d.Status(); !st.Running || st.Error != "" {
		t.Fatalf("status after the start that worked: running %v, error %q", st.Running, st.Error)
	}
}

// down, logout and the daemon's end stop the retries.
func TestDownStopsStartRetries(t *testing.T) {
	pki := newMeshPKI(t)
	d := testDaemon(t)
	shortStartRetry(d, 10*time.Millisecond, 20*time.Millisecond, time.Hour)
	pki.enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(time.Hour))
	var mu sync.Mutex
	tries := 0
	d.openSession = func() (*session, error) {
		mu.Lock()
		defer mu.Unlock()
		tries++
		return nil, errors.New("no datapath in tests")
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return tries
	}
	d.Up("", "", "", "", "")
	eventually(t, 5*time.Second, "the start was tried again", func() bool { return count() >= 3 })
	d.Down()
	n := count()
	never(t, 150*time.Millisecond, "a start was tried after down", func() bool { return count() != n })

	// Up again: tried at once, and again after that.
	d.Up("", "", "", "", "")
	eventually(t, 5*time.Second, "the start was tried again after up", func() bool { return count() >= n+2 })
	d.mu.Lock()
	d.closed = true // as when Run returns
	d.stopLocked()
	d.mu.Unlock()
	n = count()
	never(t, 150*time.Millisecond, "a start was tried after the daemon ended", func() bool { return count() != n })
}
