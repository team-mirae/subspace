// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"slices"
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
	var own []int
	for _, pid := range pids {
		if mine[pid] {
			own = append(own, pid)
			continue
		}
		signalPID(pid, syscall.SIGTERM)
	}
	deadline := time.Now().Add(2 * time.Second)
	for _, pid := range pids {
		if mine[pid] {
			continue
		}
		for time.Now().Before(deadline) && signalPID(pid, syscall.Signal(0)) == nil {
			time.Sleep(50 * time.Millisecond)
		}
		if signalPID(pid, syscall.Signal(0)) == nil {
			signalPID(pid, syscall.SIGKILL)
		}
	}
	fmt.Printf("ended %d session(s); new logins are still accepted (subspace ssh server off refuses them)\n", len(seen))
	if len(own) > 0 {
		fmt.Println("ending this session too")
		os.Stdout.Sync()
		for _, pid := range own {
			signalPID(pid, syscall.SIGTERM)
		}
	}
	return nil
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
// it can't be told).
func ownMeshSSH(st daemon.Status) []int {
	mesh := meshAddrs(st)
	if len(mesh) == 0 {
		return nil
	}
	socks, err := sshdSockets()
	if err != nil {
		return nil
	}
	return ownSessions(meshSessions(socks, mesh, st.SSHServer.Port), ancestors(os.Getpid()))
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

// endOwnSSH ends the SSH session this command runs in (pids from
// ownMeshSSH), after giving sshd a moment to send what was printed.
func endOwnSSH(pids []int, why string) {
	if len(pids) == 0 {
		return
	}
	fmt.Println(why)
	time.Sleep(300 * time.Millisecond)
	for _, pid := range pids {
		signalPID(pid, syscall.SIGTERM)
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

func signalPID(pid int, sig syscall.Signal) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Signal(sig)
}
