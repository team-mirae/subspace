// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
)

// sockInfo is a TCP socket held by an sshd process.
type sockInfo struct {
	pid    int
	local  netip.AddrPort
	remote netip.AddrPort // invalid for a listening socket
}

// cmdEvictSSH ends every SSH session that came in over the mesh: those of
// the built-in mesh sshd and of a system sshd reached on the mesh address
// (ssh setup-host). Sessions that came in over other networks are left alone.
// New logins are still accepted; `subspace ssh server off` refuses them.
func cmdEvictSSH(args []string) error {
	fs := flag.NewFlagSet("evict-ssh", flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	dry := fs.Bool("n", false, "list the sessions, end none")
	fs.Parse(args)
	if fs.NArg() != 0 {
		return errors.New("usage: subspace evict-ssh [-n]")
	}
	if os.Geteuid() != 0 && !*dry {
		return errors.New("needs root (sudo subspace evict-ssh)")
	}
	st, err := call(*socket, daemon.Request{Cmd: "status"})
	if err != nil {
		return err
	}
	mesh := meshAddrs(st)
	if len(mesh) == 0 {
		return errors.New("no mesh address (is the node enrolled and up?)")
	}
	socks, err := sshdSockets()
	if err != nil {
		return err
	}
	victims := meshSessions(socks, mesh, st.SSHServer.Port)
	if len(victims) == 0 {
		fmt.Println("no inbound ssh sessions over the mesh")
		return nil
	}
	names := map[netip.Addr]string{}
	for _, p := range st.Peers {
		if a, err := netip.ParseAddr(p.MeshIP); err == nil {
			names[a] = p.FQDN
		}
	}
	var pids []int
	seen := map[netip.AddrPort]bool{}
	for _, v := range victims {
		if !slices.Contains(pids, v.pid) {
			pids = append(pids, v.pid)
		}
		if seen[v.remote] {
			continue
		}
		seen[v.remote] = true
		from := v.remote.Addr().String()
		if n := names[v.remote.Addr()]; n != "" {
			from = n + " (" + from + ")"
		}
		fmt.Printf("session from %s to port %d\n", from, v.local.Port())
	}
	if *dry {
		return nil
	}
	// Our own session (evict-ssh run over mesh ssh) goes last.
	mine := ancestors(os.Getpid())
	var others, own []pinned
	for _, p := range pin(pids) {
		if mine[p.pid] {
			own = append(own, p)
		} else {
			others = append(others, p)
		}
	}
	terminate(others, 2*time.Second)
	fmt.Printf("ended %d session(s); new logins are still accepted (subspace ssh server off refuses them)\n", len(seen))
	if len(own) > 0 {
		fmt.Println("ending this session too")
		os.Stdout.Sync()
		for _, p := range own {
			p.signal(syscall.SIGTERM)
		}
	}
	return nil
}

// pinned is a process to signal, held to the process it was when it was
// found: its pid together with when it started and what it runs
// (procIdentity). A pid alone names whatever process has it now. An sshd
// that exits after SIGTERM frees its pid, and within the two seconds
// before SIGKILL, or the minute an update takes before it ends its own
// session, another process can have been given it (finding #89).
type pinned struct {
	pid      int
	identity string
}

// What pinned uses (tests replace them).
var (
	identityOf = procIdentity
	sendSignal = func(pid int, sig syscall.Signal) error {
		p, err := os.FindProcess(pid)
		if err != nil {
			return err
		}
		return p.Signal(sig)
	}
)

// pin holds each pid to its process. Pids that are gone already, or that
// no longer belong to an sshd (the pid was reused between listing the
// sessions and now), are left out.
func pin(pids []int) []pinned {
	var out []pinned
	for _, pid := range pids {
		if id, err := identityOf(pid); err == nil && strings.Contains(id, "sshd") {
			out = append(out, pinned{pid, id})
		}
	}
	return out
}

// same reports whether the pid still belongs to the pinned process.
func (p pinned) same() bool {
	id, err := identityOf(p.pid)
	return err == nil && id == p.identity
}

// signal sends sig to the process if it is still the one that was pinned.
func (p pinned) signal(sig syscall.Signal) bool {
	return p.same() && sendSignal(p.pid, sig) == nil
}

// terminate asks the processes to end (SIGTERM) and kills (SIGKILL) those
// that are still there, and still themselves, after grace.
func terminate(procs []pinned, grace time.Duration) {
	for _, p := range procs {
		p.signal(syscall.SIGTERM)
	}
	deadline := time.Now().Add(grace)
	for _, p := range procs {
		// Waiting only asks whether the pid is in use; whose it is matters
		// when it is about to be killed.
		for time.Now().Before(deadline) && sendSignal(p.pid, syscall.Signal(0)) == nil {
			time.Sleep(50 * time.Millisecond)
		}
		p.signal(syscall.SIGKILL)
	}
}

// meshAddrs returns the node's own mesh addresses.
func meshAddrs(st daemon.Status) []netip.Addr {
	var mesh []netip.Addr
	for _, s := range []string{st.MeshIP, st.MeshIP6} {
		if a, err := netip.ParseAddr(s); err == nil {
			mesh = append(mesh, a)
		}
	}
	return mesh
}

// ownMeshSSH returns the sshd processes of the SSH session this command
// runs in, if that session came in over the mesh (none otherwise, or when
// it can't be told), pinned: they are signalled later, after the daemon's
// restart.
func ownMeshSSH(st daemon.Status) []pinned {
	mesh := meshAddrs(st)
	if len(mesh) == 0 {
		return nil
	}
	socks, err := sshdSockets()
	if err != nil {
		return nil
	}
	return pin(ownSessions(meshSessions(socks, mesh, st.SSHServer.Port), ancestors(os.Getpid())))
}

// ownSessions picks the processes of sessions that are among mine.
func ownSessions(sessions []sockInfo, mine map[int]bool) []int {
	var out []int
	for _, s := range sessions {
		if mine[s.pid] && !slices.Contains(out, s.pid) {
			out = append(out, s.pid)
		}
	}
	return out
}

// endOwnSSH ends the SSH session this command runs in (processes from
// ownMeshSSH), after giving sshd a moment to send what was printed.
func endOwnSSH(procs []pinned, why string) {
	if len(procs) == 0 {
		return
	}
	fmt.Println(why)
	time.Sleep(300 * time.Millisecond)
	for _, p := range procs {
		p.signal(syscall.SIGTERM)
	}
}

// meshSessions picks the established connections to an sshd port on a
// mesh address. sshd ports are those any sshd listens on, the built-in
// sshd's port, and 22.
func meshSessions(socks []sockInfo, mesh []netip.Addr, builtinPort uint16) []sockInfo {
	ports := map[uint16]bool{22: true}
	if builtinPort != 0 {
		ports[builtinPort] = true
	}
	for _, s := range socks {
		if !s.remote.IsValid() {
			ports[s.local.Port()] = true
		}
	}
	var out []sockInfo
	for _, s := range socks {
		if !s.remote.IsValid() || !ports[s.local.Port()] || !slices.Contains(mesh, s.local.Addr().Unmap()) {
			continue
		}
		s.local = netip.AddrPortFrom(s.local.Addr().Unmap(), s.local.Port())
		s.remote = netip.AddrPortFrom(s.remote.Addr().Unmap(), s.remote.Port())
		out = append(out, s)
	}
	return out
}

// ancestors returns the process IDs above pid.
func ancestors(pid int) map[int]bool {
	out := map[int]bool{}
	for i := 0; i < 64 && pid > 1; i++ {
		p, err := parentPID(pid)
		if err != nil || p <= 1 || out[p] {
			break
		}
		out[p], pid = true, p
	}
	return out
}

// parseProcIdentity reads a process's identity from the contents of
// Linux's /proc/<pid>/stat: its command name and the time it started
// (field 22, in clock ticks since boot). The name stands in parentheses
// and may itself contain spaces and parentheses.
func parseProcIdentity(stat string) (string, error) {
	open, shut := strings.IndexByte(stat, '('), strings.LastIndexByte(stat, ')')
	if open < 0 || shut < open {
		return "", fmt.Errorf("bad stat %q", stat)
	}
	// After the name: state (field 3) ... starttime (field 22).
	f := strings.Fields(stat[shut+1:])
	if len(f) < 20 {
		return "", fmt.Errorf("bad stat %q", stat)
	}
	return stat[open+1:shut] + " started " + f[19], nil
}
