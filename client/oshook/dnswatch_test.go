// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package oshook

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary plays the watchdog (and a daemon that starts one) when
// run with these arguments; the watchdog's restore then only records that
// it ran, in the state directory.
const watchdogTestEnv = "OSHOOK_DNS_WATCHDOG_TEST"

func TestMain(m *testing.M) {
	if os.Getenv(watchdogTestEnv) == "1" && len(os.Args) == 3 {
		switch os.Args[1] {
		case DNSWatchdogCmd:
			watchdogRestore = func(dir string) error {
				f, err := os.OpenFile(filepath.Join(dir, "restored"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
				if err != nil {
					return err
				}
				defer f.Close()
				_, err = f.WriteString("restored\n")
				return err
			}
			if err := RunDNSWatchdog(os.Args[2], os.Stdin, os.Stdout); err != nil {
				os.Exit(1)
			}
			os.Exit(0)
		case "fake-daemon":
			// A daemon: it starts its watchdog, says so, and runs until killed.
			w, err := StartDNSWatchdog(os.Args[0], os.Args[2], 5*time.Second)
			if err != nil {
				os.Stdout.WriteString("error " + err.Error() + "\n")
				os.Exit(1)
			}
			os.Stdout.WriteString("up\n")
			// Not select {}: with every goroutine blocked the runtime (under
			// -race it always notices) declares a deadlock and exits, and the
			// watchdog then rightly restores before the test kills anything.
			// The handle stays reachable so no finalizer closes the pipe.
			for {
				time.Sleep(time.Hour)
				runtime.KeepAlive(w)
			}
		}
	}
	os.Exit(m.Run())
}

func restoredCount(dir string) int {
	b, _ := os.ReadFile(filepath.Join(dir, "restored"))
	return strings.Count(string(b), "restored\n")
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// A daemon killed with SIGKILL doesn't get to put the system's DNS back; its
// watchdog does, at once, and not before (finding #64: until the service
// was restarted, whoever listened where the DNS settings pointed answered
// the host's queries).
func TestDNSWatchdogRestoresWhenTheDaemonIsKilled(t *testing.T) {
	t.Setenv(watchdogTestEnv, "1")
	dir := t.TempDir()
	daemon := exec.Command(os.Args[0], "fake-daemon", dir)
	out, err := daemon.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { daemon.Process.Kill(); daemon.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || line != "up\n" {
		t.Fatalf("fake daemon: %q, %v", line, err)
	}
	time.Sleep(200 * time.Millisecond)
	if n := restoredCount(dir); n != 0 {
		t.Fatalf("restored %d times while the daemon runs", n)
	}
	killed := time.Now()
	if err := daemon.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	daemon.Wait()
	waitFor(t, "the watchdog to restore the DNS after the daemon was killed", func() bool { return restoredCount(dir) == 1 })
	if d := time.Since(killed); d > 5*time.Second {
		t.Fatalf("restored %v after the daemon died", d)
	}
	// It is done, and has let go of its lock.
	waitFor(t, "the watchdog to let go of its lock", func() bool { return !lockHeld(t, dir) })
}

// lockHeld reports whether a watchdog holds the lock in dir.
func lockHeld(t *testing.T, dir string) bool {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, dnsWatchdogLock), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return true
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}

// A daemon that starts again waits for the last one's watchdog: a new
// watchdog is ready only once the earlier one has put the DNS back, so
// that restore can't undo what the new daemon sets up.
func TestDNSWatchdogWaitsForTheEarlierOne(t *testing.T) {
	t.Setenv(watchdogTestEnv, "1")
	dir := t.TempDir()
	a, err := StartDNSWatchdog(os.Args[0], dir, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	if !lockHeld(t, dir) {
		t.Fatal("a ready watchdog doesn't hold its lock")
	}
	b, err := StartDNSWatchdog(os.Args[0], dir, 300*time.Millisecond)
	if !errors.Is(err, ErrWatchdogLate) || b == nil {
		t.Fatalf("a second watchdog while the first runs: %v, %v; want it late and running", b, err)
	}
	t.Cleanup(func() { b.Close() })
	if n := restoredCount(dir); n != 0 {
		t.Fatalf("restored %d times with both daemons alive", n)
	}
	a.Close()
	waitFor(t, "the first watchdog to restore", func() bool { return restoredCount(dir) == 1 })
	// The second now holds the lock (it is the one watching), and restores
	// only when its own daemon ends.
	time.Sleep(200 * time.Millisecond)
	if !lockHeld(t, dir) {
		t.Fatal("the second watchdog didn't take the lock after the first was done")
	}
	if n := restoredCount(dir); n != 1 {
		t.Fatalf("restored %d times, want 1 (the second daemon is alive)", n)
	}
	b.Close()
	waitFor(t, "the second watchdog to restore", func() bool { return restoredCount(dir) == 2 })
}

// A program that isn't a watchdog (an older binary at the path) is
// reported, not waited for.
func TestDNSWatchdogNotReady(t *testing.T) {
	if _, err := StartDNSWatchdog("/bin/sh", t.TempDir(), 5*time.Second); err == nil {
		t.Fatal("a program that exited at once counted as a ready watchdog")
	}
}
