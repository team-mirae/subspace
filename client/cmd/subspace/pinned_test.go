// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeProcs is a process table for pinned: what runs under each pid, and
// what happens to it when it is signalled.
type fakeProcs struct {
	mu     sync.Mutex
	procs  map[int]string // pid -> identity
	onTerm map[int]func() // what SIGTERM does to a pid (default: nothing)
	sent   []string
}

func useFakeProcs(t *testing.T) *fakeProcs {
	t.Helper()
	f := &fakeProcs{procs: map[int]string{}, onTerm: map[int]func(){}}
	oldID, oldSend := identityOf, sendSignal
	t.Cleanup(func() { identityOf, sendSignal = oldID, oldSend })
	identityOf = func(pid int) (string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		id, ok := f.procs[pid]
		if !ok {
			return "", errors.New("no such process")
		}
		return id, nil
	}
	sendSignal = func(pid int, sig syscall.Signal) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if _, ok := f.procs[pid]; !ok {
			return errors.New("no such process")
		}
		if sig == 0 {
			return nil
		}
		f.sent = append(f.sent, fmt.Sprintf("%v to %d (%s)", sig, pid, f.procs[pid]))
		switch {
		case sig == syscall.SIGKILL:
			delete(f.procs, pid)
		case f.onTerm[pid] != nil:
			f.onTerm[pid]()
		}
		return nil
	}
	return f
}

// A pid is only signalled while it still belongs to the sshd that was
// found (finding #89): one that exits after SIGTERM and whose pid goes to
// another process is not followed up with SIGKILL.
func TestEvictDoesNotKillAReusedPID(t *testing.T) {
	f := useFakeProcs(t)
	const exits, stubborn, reused, notSSHD, gone = 100, 200, 300, 400, 500
	f.procs[exits] = "Thu Nov 26 18:03:12 2026 /usr/sbin/sshd-session"
	f.procs[stubborn] = "Thu Nov 26 18:04:00 2026 /usr/sbin/sshd-session"
	f.procs[reused] = "Thu Nov 26 18:05:30 2026 /usr/sbin/sshd-session"
	f.procs[notSSHD] = "Thu Nov 26 18:06:00 2026 /usr/bin/postgres" // the pid changed hands before it was pinned
	f.onTerm[exits] = func() { delete(f.procs, exits) }
	// The session ends on SIGTERM and its pid is given to a new process.
	f.onTerm[reused] = func() { f.procs[reused] = "Thu Nov 26 19:00:00 2026 /usr/local/bin/backup" }

	procs := pin([]int{exits, stubborn, reused, notSSHD, gone})
	if len(procs) != 3 {
		t.Fatalf("pinned %v, want the three sshd processes", procs)
	}
	terminate(procs, 150*time.Millisecond)

	want := []string{
		"terminated to 100 (Thu Nov 26 18:03:12 2026 /usr/sbin/sshd-session)",
		"terminated to 200 (Thu Nov 26 18:04:00 2026 /usr/sbin/sshd-session)",
		"terminated to 300 (Thu Nov 26 18:05:30 2026 /usr/sbin/sshd-session)",
		"killed to 200 (Thu Nov 26 18:04:00 2026 /usr/sbin/sshd-session)",
	}
	if !slices.Equal(f.sent, want) {
		t.Fatalf("signals sent:\n  %s\nwant:\n  %s", strings.Join(f.sent, "\n  "), strings.Join(want, "\n  "))
	}
	if f.procs[reused] == "" || f.procs[notSSHD] == "" {
		t.Fatal("a process that is not the pinned sshd was killed")
	}
	// The same guard for the session an update ends after its restart.
	f.sent = nil
	f.procs[600] = "Thu Nov 26 20:00:00 2026 /usr/sbin/sshd"
	own := pin([]int{600})
	f.procs[600] = "Thu Nov 26 20:01:00 2026 /bin/zsh" // gone and reused meanwhile
	for _, p := range own {
		p.signal(syscall.SIGTERM)
	}
	if len(f.sent) != 0 {
		t.Fatalf("a reused pid was signalled: %q", f.sent)
	}
}

// A process's identity from Linux's /proc/<pid>/stat: its name and its
// start time (field 22), whatever the name contains.
func TestParseProcIdentity(t *testing.T) {
	stat := "4242 (sshd-session) S 911 4242 4242 0 -1 4194560 1563 0 0 0 4 2 0 0 20 0 1 0 8765432 15663104 1924 18446744073709551615 1 1 0 0 0 0 0 4096 81925 0 0 0 17 1 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
	if id, err := parseProcIdentity(stat); err != nil || id != "sshd-session started 8765432" {
		t.Fatalf("%q, %v", id, err)
	}
	odd := "7 (a b) c) R 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 99 0 0\n"
	if id, err := parseProcIdentity(odd); err != nil || id != "a b) c started 99" {
		t.Fatalf("a name with spaces and parentheses: %q, %v", id, err)
	}
	for _, bad := range []string{"", "4242 sshd S 1", "4242 (sshd) S 1 2 3"} {
		if id, err := parseProcIdentity(bad); err == nil {
			t.Errorf("%q: identity %q without an error", bad, id)
		}
	}
}

// The identity of a real process: stable while it runs, different for
// another process, gone with the process.
func TestProcIdentity(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no process identity on this platform")
	}
	me, err := procIdentity(os.Getpid())
	if err != nil || me == "" {
		t.Fatalf("own identity: %q, %v", me, err)
	}
	if again, _ := procIdentity(os.Getpid()); again != me {
		t.Fatalf("identity changed: %q then %q", me, again)
	}
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	child, err := procIdentity(cmd.Process.Pid)
	if err != nil || child == me || !strings.Contains(child, "sleep") {
		t.Fatalf("child identity %q (own %q), %v", child, me, err)
	}
	cmd.Process.Kill()
	cmd.Wait()
	if id, err := procIdentity(cmd.Process.Pid); err == nil && id == child {
		t.Fatalf("a dead process still has its identity: %q", id)
	}
}
