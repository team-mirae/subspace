// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package oshook

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// The DNS watchdog: on macOS the system's DNS settings that point at the
// stub (/etc/resolver/<domain>, and with all queries the network services'
// DNS servers) are files and preferences, and they outlived a daemon that
// died until launchd started it again. Meanwhile any local user could
// listen where they point and answer the host's queries: on 127.0.0.1:53530,
// and on port 53 too, because macOS lets anyone bind a port below 1024 on
// the wildcard address, which then gets what is sent to 127.0.0.1 (finding
// #64). So the daemon starts a small process of its own that does nothing
// but wait for the daemon to end, however it ends (a crash, SIGKILL, a
// re-exec), and then puts the system's DNS back at once (RestoreDNS).
//
// The watchdog learns of the end by its stdin: the daemon holds the only
// write end of that pipe (close-on-exec, so no other child holds it), and
// the kernel closes it when the daemon goes. The watchdog runs in a session
// of its own, so nothing aimed at the daemon's process group (a terminal's
// ^C, launchd ending the job) reaches it before it has done its work. It
// holds a lock in the state directory for as long as it runs, and a new
// watchdog takes it before it reports ready: a daemon that starts again
// sets up the DNS only after the last one's watchdog has finished undoing
// it.

// DNSWatchdogCmd is the hidden subcommand that runs the watchdog
// (`subspace dns-watchdog <state dir>`).
const DNSWatchdogCmd = "dns-watchdog"

const dnsWatchdogLock = "dns-watchdog.lock"

// DNSWatchdog is a running watchdog, as its daemon holds it.
type DNSWatchdog struct {
	cmd  *exec.Cmd
	end  *os.File // the pipe's write end: closing it ends the watchdog
	once sync.Once
}

// ErrWatchdogLate: the watchdog started but didn't report ready in time
// (an earlier one is still putting the DNS back). It is running, and will
// take over once the earlier one is done.
var ErrWatchdogLate = errors.New("the DNS watchdog is waiting for an earlier one to finish")

// StartDNSWatchdog starts the watchdog (exe dns-watchdog stateDir) and
// waits up to wait for it to hold its lock. On ErrWatchdogLate the returned
// watchdog is running all the same.
func StartDNSWatchdog(exe, stateDir string, wait time.Duration) (*DNSWatchdog, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, err
	}
	cmd := exec.Command(exe, DNSWatchdogCmd, stateDir)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	inR.Close()
	outW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		return nil, err
	}
	w := &DNSWatchdog{cmd: cmd, end: inW}
	ready := make(chan error, 1)
	go func() {
		defer outR.Close()
		line, err := bufio.NewReader(outR).ReadString('\n')
		if err == nil && line != "ready\n" {
			err = fmt.Errorf("the DNS watchdog said %q", line)
		} else if err != nil {
			err = fmt.Errorf("the DNS watchdog ended before it was ready: %w", err)
		}
		ready <- err
	}()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case err := <-ready:
		if err != nil {
			w.Close()
			return nil, err
		}
		return w, nil
	case <-t.C:
		return w, ErrWatchdogLate
	}
}

// Close ends the watchdog: it puts the DNS back (nothing to do after a
// daemon that removed its hook itself) and exits.
func (w *DNSWatchdog) Close() error {
	w.once.Do(func() {
		w.end.Close()
		go w.cmd.Wait()
	})
	return nil
}

// RunDNSWatchdog is the watchdog: it takes the lock in stateDir, says
// "ready" on out, waits for in to end, and then puts the system's DNS back.
func RunDNSWatchdog(stateDir string, in io.Reader, out io.Writer) error {
	// Only the end of in ends it (see above).
	signal.Ignore(syscall.SIGINT, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGPIPE)
	f, err := os.OpenFile(filepath.Join(stateDir, dnsWatchdogLock), os.O_RDWR|os.O_CREATE|noFollow, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := flockWait(f); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(out, "ready"); err != nil {
		return err
	}
	io.Copy(io.Discard, in)
	return watchdogRestore(stateDir)
}

func flockWait(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

// watchdogRestore puts the system's DNS back after the daemon ended: what
// sends queries to the stub first (the resolver files go at once; the
// network services take a networksetup run each), then the system's
// resolver cache, which may hold answers from whoever listened meanwhile.
// (A variable: tests don't touch the system.)
var watchdogRestore = func(stateDir string) error { return restoreAfterDaemon(runtime.GOOS, stateDir) }

func restoreAfterDaemon(goos, stateDir string) error {
	if goos != "darwin" {
		return RestoreDNS(stateDir)
	}
	dropStaleExitGuard()
	r := newResolverDir(stateDir)
	if len(r.ourResolverFiles("")) == 0 && !fileExists(r.state) {
		return nil // the daemon put it back itself (or never set it)
	}
	err := errors.Join(r.removeResolverFiles(""), macRestoreDNS(r.state))
	command("", "/usr/bin/dscacheutil", "-flushcache")
	command("", "/usr/bin/killall", "-HUP", "mDNSResponder")
	return err
}

// ExitGuardAnchor is the pf anchor the macOS datapath keeps its rules in
// (datapath.PFAnchor; a test there holds the two together).
const ExitGuardAnchor = "com.apple/000.subspace"

var exitGuardRule = regexp.MustCompile("(?m)^block drop out quick on ! (utun[0-9]+) all\\s*$")

// dropStaleExitGuard empties the datapath's pf anchor if it still holds the
// rules that keep traffic in the tunnel of an exit's client, for a tunnel
// that is gone: a daemon that ended without closing its datapath (a crash,
// a kill) leaves them, and with the utun gone they would drop everything
// this Mac sends to the internet until a reboot. A daemon that stops in
// order empties the anchor itself, and one that is running again has its
// tunnel and its own rules: those are left alone.
func dropStaleExitGuard() {
	out, err := command("", "/sbin/pfctl", "-a", ExitGuardAnchor, "-s", "rules")
	if err != nil {
		return
	}
	m := exitGuardRule.FindStringSubmatch(string(out))
	if m == nil {
		return
	}
	if _, err := command("", "/sbin/ifconfig", m[1]); err == nil {
		return // the tunnel is there: its daemon's rules
	}
	command("", "/sbin/pfctl", "-a", ExitGuardAnchor, "-F", "rules")
}
