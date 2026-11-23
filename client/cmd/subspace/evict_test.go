// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"net/netip"
	"testing"
)

func TestMeshSessions(t *testing.T) {
	ap := netip.MustParseAddrPort
	mesh := []netip.Addr{netip.MustParseAddr("10.96.1.2"), netip.MustParseAddr("fd7a::2")}
	socks := []sockInfo{
		{pid: 1, local: ap("[::]:22")},                                        // system sshd listening
		{pid: 2, local: ap("10.96.1.2:41822")},                                // built-in listening
		{pid: 10, local: ap("10.96.1.2:41822"), remote: ap("10.96.1.3:5000")}, // mesh, built-in
		{pid: 11, local: ap("[::ffff:10.96.1.2]:22"), remote: ap("[::ffff:10.96.1.4]:5001")},
		{pid: 12, local: ap("[fd7a::2]:2200"), remote: ap("[fd7a::3]:5002")},   // builtin port from status
		{pid: 20, local: ap("192.168.1.5:22"), remote: ap("192.168.1.9:5003")}, // LAN: not ours
		{pid: 21, local: ap("10.96.1.2:40000"), remote: ap("10.96.1.5:8080")},  // sshd forwarding out
	}
	got := meshSessions(socks, mesh, 2200)
	var pids []int
	for _, s := range got {
		pids = append(pids, s.pid)
	}
	if len(pids) != 3 || pids[0] != 10 || pids[1] != 11 || pids[2] != 12 {
		t.Fatalf("got %v", pids)
	}
	if got[1].remote != ap("10.96.1.4:5001") {
		t.Fatalf("not unmapped: %v", got[1].remote)
	}
}

func TestAncestors(t *testing.T) {
	if a := ancestors(1); len(a) != 0 {
		t.Fatal(a)
	}
}

func TestOwnSessions(t *testing.T) {
	ap := netip.MustParseAddrPort
	sessions := []sockInfo{
		{pid: 10, local: ap("10.96.1.2:41822"), remote: ap("10.96.1.3:5000")}, // someone else's
		{pid: 11, local: ap("10.96.1.2:41822"), remote: ap("10.96.1.4:5001")}, // ours: monitor
		{pid: 12, local: ap("10.96.1.2:41822"), remote: ap("10.96.1.4:5001")}, // ours: session child
		{pid: 12, local: ap("10.96.1.2:41822"), remote: ap("10.96.1.4:5001")},
	}
	// 30: the shell, 40: sudo. Neither holds a session socket.
	got := ownSessions(sessions, map[int]bool{11: true, 12: true, 30: true, 40: true})
	if len(got) != 2 || got[0] != 11 || got[1] != 12 {
		t.Fatalf("got %v", got)
	}
	// Run from the console or over another network: nothing to end.
	if got := ownSessions(sessions, map[int]bool{30: true, 40: true}); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}
