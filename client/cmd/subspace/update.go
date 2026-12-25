// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/oshook"
	"github.com/team-mirae/subspace/core/release"
)

// subspace update [--check] [--force]: install the coordinator's current
// signed release and reconnect (spec §8). The daemon fetches and stages
// the binary; this command, as root, verifies it again, swaps it in next
// to the daemon's binary (keeping the previous one), has the daemon
// re-exec itself, and rolls back if the new version doesn't come up.
func cmdUpdate(args []string) error {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	check := fs.Bool("check", false, "only report whether an update is available")
	force := fs.Bool("force", false, "reinstall even if this version is already running (never downgrades)")
	timeout := fs.Duration("timeout", 30*time.Second, "how long to wait for the new version to come up")
	fs.Parse(args)

	r, err := daemon.CallTimeout(*socket, daemon.Request{Cmd: "release", Name: "check"}, daemon.LongCallTimeout)
	if err != nil {
		return err
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	// Version strings from the daemon and the coordinator are printed below.
	running, offered := clean(r.Release.Running), clean(r.Release.Offered)
	for _, w := range r.Release.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", clean(w))
	}
	// A running version that can't be placed among the releases is no
	// reason to take whatever is offered for an upgrade (finding #71): the
	// update is refused, unless the daemon was started to allow it.
	cmp, err := daemon.UpgradeOrder(running, offered, r.Release.DevUpdate)
	if err != nil {
		return err
	}
	switch {
	case *check && cmp > 0:
		fmt.Printf("update available: %s -> %s (sudo subspace update)\n", running, offered)
		return nil
	case *check:
		fmt.Printf("up to date: %s (coordinator offers %s)\n", running, offered)
		return nil
	case cmp < 0:
		return fmt.Errorf("running %s is newer than the offered %s; not downgrading", running, offered)
	case cmp == 0 && !*force:
		fmt.Printf("already up to date: %s\n", running)
		return nil
	}
	if os.Geteuid() != 0 {
		return errors.New("installing needs root: sudo subspace update")
	}
	st, err := call(*socket, daemon.Request{Cmd: "status"})
	if err != nil {
		return err
	}
	target := st.Executable
	if !filepath.IsAbs(target) {
		return fmt.Errorf("the daemon didn't report its binary path (%q)", target)
	}

	fmt.Printf("downloading %s for %s/%s...\n", offered, runtime.GOOS, runtime.GOARCH)
	r, err = daemon.CallTimeout(*socket, daemon.Request{Cmd: "release"}, daemon.LongCallTimeout)
	if err != nil {
		return err
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	if r.Release.Delta > 0 {
		fmt.Printf("downloaded what changed since %s: %d kB\n", running, (r.Release.Delta+999)/1000)
	}
	// Verify again here: don't trust the daemon's word, or the staged file.
	keys, err := release.Trusted()
	if err != nil {
		return err
	}
	m, err := release.Verify(*r.Release.Signed, keys)
	if err != nil {
		return err
	}
	if _, err := m.Freshness(time.Now(), r.Release.Sequence); err != nil {
		os.Remove(r.Release.Staged)
		return err
	}
	// The no-downgrade check above saw the first fetch's manifest; this is
	// the one being installed, and it may differ.
	if err := daemon.CheckUpgrade(running, m.Version, *force, r.Release.DevUpdate); err != nil {
		os.Remove(r.Release.Staged)
		return err
	}
	f, ok := m.Find("subspace", runtime.GOOS, runtime.GOARCH)
	if !ok {
		return fmt.Errorf("release %s has no build for %s/%s", m.Version, runtime.GOOS, runtime.GOARCH)
	}
	if m.Commit != "" {
		// Signed with the rest: what to build to check this release.
		fmt.Printf("release %s: built from commit %s with %s\n", m.Version, m.Commit, m.Go)
	}
	staged, err := os.Open(r.Release.Staged)
	if err != nil {
		return err
	}
	defer staged.Close()
	if err := f.Check(staged); err != nil {
		return err
	}
	if _, err := staged.Seek(0, io.SeekStart); err != nil {
		return err
	}

	if why := writableBy(target); why != "" {
		fmt.Fprintln(os.Stderr, clean("warning: "+why+": whoever can write there can replace "+target+", which runs as root"))
	}
	prev, err := installBinary(staged, f, target, running != m.Version)
	if err != nil {
		return err
	}
	os.Remove(r.Release.Staged)

	// The new binary may bring a newer service unit (sandbox changes only
	// apply on a real restart, not a re-exec).
	// Restarting the daemon cuts inbound mesh connections without closing
	// them (the packet filter forgets them). If this command runs in an
	// SSH session that came in over the mesh, that session would hang:
	// find it now, end it once the outcome is printed.
	own := ownMeshSSH(st)
	const bye = "ending this ssh session: it came in over the mesh and doesn't survive the daemon restart"
	restart := reexecAndWait
	if out, err := exec.Command(target, "install", "--refresh-unit").Output(); err == nil && strings.Contains(string(out), "refreshed") {
		fmt.Println("service unit refreshed; restarting the service")
		restart = systemdRestartAndWait
	}
	if err := restart(*socket, m.Version, *timeout); err != nil {
		fmt.Fprintf(os.Stderr, "the new version didn't come up (%s); rolling back to %s\n", clean(err.Error()), running)
		err = rollback(*socket, prev, target, m.Version, running, *timeout)
		if len(own) > 0 {
			fmt.Fprintln(os.Stderr, "subspace:", clean(err.Error()))
			endOwnSSH(own, bye)
			os.Exit(1)
		}
		return err
	}
	// Give handshakes a moment so the summary means something.
	live := 0
	for i := 0; i < 20; i++ {
		st, _ = call(*socket, daemon.Request{Cmd: "status"})
		live = 0
		for _, p := range st.Peers {
			if !p.LastHandshake.IsZero() && time.Since(p.LastHandshake) < 3*time.Minute {
				live++
			}
		}
		if live > 0 || len(st.Peers) == 0 || !st.Running {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	state := "tunnel down"
	if st.Running {
		state = fmt.Sprintf("tunnel up, %d peers (%d live)", len(st.Peers), live)
	}
	fmt.Printf("updated %s -> %s; %s\n", running, clean(m.Version), state)
	endOwnSSH(own, bye)
	return nil
}

// installBinary puts the new binary, which src holds, at target and keeps
// the one that was there as target.prev (its path is returned, for a
// rollback). What is checked against f, the signed manifest's entry, is the
// copy as it is written: unless that is f, target stays as it is. The new one
// is written beside the target, synced, and renamed into place, and the
// directory is synced: the running daemon keeps its inode, and a crash or
// power loss right after leaves the old binary or the whole new one. It
// used to be renamed without a sync, which on XFS (Amazon Linux's root
// file system) can leave a zero-length binary, on a node nobody can reach
// any more (finding #76).
//
// An upgrade that was cut short before the daemon restarted, and is run again,
// finds f at target already and at target.prev what the daemon still runs.
// That stays: it is what a rollback needs.
func installBinary(src io.Reader, f release.File, target string, upgrade bool) (prev string, err error) {
	prev = target + ".prev"
	_, placed := holds(target, f)
	kept, same := holds(prev, f)
	if !upgrade || !placed || !kept || same {
		os.Remove(prev)
		if err := os.Link(target, prev); err != nil {
			return "", fmt.Errorf("keep the previous binary: %w", err)
		}
	}
	if err := replaceWith(target, f.Checked(src), 0o755); err != nil {
		return "", err
	}
	return prev, nil
}

// holds reports whether there is a regular file at path, and whether it is f.
func holds(path string, f release.File) (file, same bool) {
	r, err := os.Open(path)
	if err != nil {
		return false, false
	}
	defer r.Close()
	if fi, err := r.Stat(); err != nil || !fi.Mode().IsRegular() {
		return false, false
	}
	return true, f.Check(r) == nil
}

// rollback puts the previous binary back and restarts the daemon with it.
// It returns the error to report: the update failed either way.
func rollback(socket, prev, target, failed, running string, timeout time.Duration) error {
	if rerr := os.Rename(prev, target); rerr != nil {
		return fmt.Errorf("roll back failed (%v); the previous binary is at %s", rerr, prev)
	}
	if err := reexecAndWait(socket, running, timeout); err != nil {
		return fmt.Errorf("rolled back the binary, but the daemon isn't answering: %v (it restarts with the restored binary under launchd/systemd)", err)
	}
	return fmt.Errorf("update to %s failed; still running %s", failed, running)
}

// reexecAndWait asks the daemon to re-exec and waits until it answers with
// version want (and, if the tunnel was up, is running again).
func reexecAndWait(socket, want string, timeout time.Duration) error {
	before, _ := call(socket, daemon.Request{Cmd: "status"})
	resp, err := daemon.Call(socket, daemon.Request{Cmd: "reexec"})
	if err == nil && resp.Error != "" {
		return errors.New(resp.Error)
	}
	// A dead daemon is fine here: launchd/systemd restart it.
	deadline := time.Now().Add(timeout)
	time.Sleep(500 * time.Millisecond)
	var last string
	for time.Now().Before(deadline) {
		st, err := call(socket, daemon.Request{Cmd: "status"})
		switch {
		case err != nil:
			last = err.Error()
		case st.Version != want:
			last = "daemon reports " + st.Version
		case before.Up && !st.Running:
			last = "tunnel not up yet"
			if st.Error != "" {
				last += ": " + st.Error
			}
		default:
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New(last)
}

// systemdRestartAndWait restarts the unit (applying a refreshed unit) and
// waits like reexecAndWait.
func systemdRestartAndWait(socket, want string, timeout time.Duration) error {
	before, _ := call(socket, daemon.Request{Cmd: "status"})
	if err := exec.Command(oshook.SystemTool("systemctl"), "restart", "subspace").Run(); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
		st, err := call(socket, daemon.Request{Cmd: "status"})
		switch {
		case err != nil:
			last = err.Error()
		case st.Version != want:
			last = "daemon reports " + st.Version
		case before.Up && !st.Running:
			last = "tunnel not up yet"
		default:
			return nil
		}
	}
	return errors.New(last)
}
