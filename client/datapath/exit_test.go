// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/filter"
	"github.com/team-mirae/subspace/client/netlink"
	"github.com/team-mirae/subspace/core/wireguard"
)

// exitHost is a Linux host as an exit node's datapath sees it: the fake
// kernel, and the two files of the forwarding switch.
type exitHost struct {
	nl    *fakeNL
	ln    *linuxNet
	proc  string
	note  string
	gates []bool // what the gate was told, in order
}

var (
	exitSelf    = netip.MustParseAddr("10.97.0.1")
	exitClientA = netip.MustParseAddr("10.96.0.5")
	exitClientB = netip.MustParseAddr("10.96.0.6")
	exitMesh    = []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}
)

// newExitHost is a host with forwarding set to forward ("0" or "1") and
// the mesh address in place.
func newExitHost(t *testing.T, forward string) *exitHost {
	t.Helper()
	dir := t.TempDir()
	h := &exitHost{nl: newFakeNL(), proc: filepath.Join(dir, "ip_forward"), note: filepath.Join(dir, ForwardFileName)}
	boot := filepath.Join(dir, "boot_id")
	if err := os.WriteFile(h.proc, []byte(forward+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(boot, []byte("boot-one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.ln = &linuxNet{nl: h.nl, guard: true, log: quiet(), fwd: forwarding{proc: h.proc, bootID: boot, marker: h.note}}
	if err := h.ln.setAddress("subspace0", exitSelf); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *exitHost) want(clients ...netip.Addr) *exitWant {
	return &exitWant{clients: clients, blocked: filter.ExitBlocked(exitMesh), gate: func(open bool) { h.gates = append(h.gates, open) }}
}

func (h *exitHost) forward(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(h.proc)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func (h *exitHost) noted() bool {
	_, err := os.Stat(h.note)
	return err == nil
}

// open reports whether the gate is open as last told.
func (h *exitHost) open() bool { return len(h.gates) > 0 && h.gates[len(h.gates)-1] }

// The exit role, start to end: the table is installed for the granted
// clients and the mesh address before forwarding is turned on, the gate
// opens only then, and when the role ends the table is gone and forwarding
// is as it was found.
func TestExitRoleLeavesTheHostAsItFoundIt(t *testing.T) {
	for _, was := range []string{"0", "1"} {
		t.Run("forwarding "+was+" before", func(t *testing.T) {
			h := newExitHost(t, was)
			atApply := ""
			h.nl.afterExitApply = func() { atApply = h.forward(t) }
			if err := h.ln.setExit("subspace0", h.want(exitClientA, exitClientB)); err != nil {
				t.Fatal(err)
			}
			spec, ok := h.nl.exits[ExitTableName]
			if !ok || spec.Interface != "subspace0" || spec.Local != exitSelf || !slices.Equal(spec.Clients, []netip.Addr{exitClientA, exitClientB}) {
				t.Fatalf("exit table: %+v", spec)
			}
			for _, b := range []string{"10.96.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8"} {
				if !slices.Contains(spec.Blocked, netip.MustParsePrefix(b)) {
					t.Errorf("the table does not block %s", b)
				}
			}
			if atApply != was {
				t.Errorf("forwarding was %s when the table was installed: it is turned on after it, not before", atApply)
			}
			if h.forward(t) != "1" || !h.open() || h.ln.exitErr() != nil {
				t.Fatalf("role on: forwarding %s, gate %v, error %v", h.forward(t), h.gates, h.ln.exitErr())
			}
			if h.noted() != (was == "0") {
				t.Errorf("note that forwarding was off before: %v", h.noted())
			}
			// Asked again for the same: nothing is done.
			applies := h.nl.called("ApplyExitTable")
			if err := h.ln.setExit("subspace0", h.want(exitClientA, exitClientB)); err != nil || h.nl.called("ApplyExitTable") != applies {
				t.Fatalf("the same role was installed again: %v", err)
			}
			if err := h.ln.setExit("subspace0", nil); err != nil {
				t.Fatal(err)
			}
			if _, ok := h.nl.tables[ExitTableName]; ok {
				t.Error("the exit table outlived the role")
			}
			if h.forward(t) != was || h.noted() || h.open() {
				t.Errorf("after the role: forwarding %s (was %s), note %v, gate %v", h.forward(t), was, h.noted(), h.gates)
			}
			if _, ok := h.nl.tables[TableName]; !ok || h.ln.guardErr() != nil {
				t.Error("the guard table went with the exit table")
			}
		})
	}
}

// A datapath that is closed while it is an exit node ends the role too.
func TestCloseEndsTheExitRole(t *testing.T) {
	h := newExitHost(t, "0")
	if err := h.ln.setExit("subspace0", h.want(exitClientA)); err != nil {
		t.Fatal(err)
	}
	h.ln.close("subspace0")
	if _, ok := h.nl.tables[ExitTableName]; ok || h.forward(t) != "0" || h.noted() || h.open() {
		t.Fatalf("after close: table %v, forwarding %s, note %v, gate %v", ok, h.forward(t), h.noted(), h.gates)
	}
}

// The exit table is looked after like the guard: after a flushed ruleset
// it is installed again, and from the moment the change is seen until it
// is in place nothing is passed for the clients. While it can't be
// installed the gate stays closed and the datapath says why.
func TestExitTableIsRestoredAndGated(t *testing.T) {
	h := newExitHost(t, "0")
	if err := h.ln.setExit("subspace0", h.want(exitClientA)); err != nil {
		t.Fatal(err)
	}
	h.gates = nil
	h.ln.checkGuard()
	if len(h.gates) != 0 || h.nl.called("ApplyExitTable") != 1 {
		t.Fatal("an unchanged exit table was installed again")
	}

	// Another program flushes the ruleset.
	delete(h.nl.tables, ExitTableName)
	delete(h.nl.tables, TableName)
	delete(h.nl.exits, ExitTableName)
	h.nl.gen++
	closedWhileMissing := false
	h.nl.afterExitApply = func() { closedWhileMissing = len(h.gates) > 0 && !h.gates[len(h.gates)-1] }
	h.ln.checkGuard()
	if _, ok := h.nl.exits[ExitTableName]; !ok {
		t.Fatal("the exit table was not installed again")
	}
	if !closedWhileMissing || !h.open() {
		t.Fatalf("the gate was not closed until the table was back, then opened: %v", h.gates)
	}
	if h.ln.exit.restored != 1 || h.ln.restored != 1 {
		t.Errorf("restored: exit %d, guard %d", h.ln.exit.restored, h.ln.restored)
	}
	// Both tables are this process's again: the next look installs nothing.
	applies := h.nl.called("ApplyExitTable") + h.nl.applies
	h.ln.checkGuard()
	if h.nl.called("ApplyExitTable")+h.nl.applies != applies {
		t.Error("the two tables keep replacing each other")
	}

	// Flushed, and the exit table can't be put back.
	delete(h.nl.tables, ExitTableName)
	delete(h.nl.exits, ExitTableName)
	h.nl.gen++
	h.nl.fail["ApplyExitTable"] = errors.New("nf_tables: no nat")
	if err := h.ln.exitErr(); err == nil || h.open() {
		t.Fatalf("exit table gone: error %v, gate %v", err, h.gates)
	}
	h.ln.checkGuard()
	if h.open() {
		t.Fatal("the gate opened without the table")
	}
	if h.ln.guardErr() != nil {
		t.Errorf("the guard is reported missing with the exit table: %v", h.ln.guardErr())
	}
	delete(h.nl.fail, "ApplyExitTable")
	if err := h.ln.exitErr(); err != nil || !h.open() {
		t.Fatalf("exit table back: error %v, gate %v", err, h.gates)
	}
}

// The table follows the clients and the node's address.
func TestExitTableFollowsClientsAndAddress(t *testing.T) {
	h := newExitHost(t, "1")
	if err := h.ln.setExit("subspace0", h.want(exitClientA)); err != nil {
		t.Fatal(err)
	}
	if err := h.ln.setExit("subspace0", h.want(exitClientB)); err != nil {
		t.Fatal(err)
	}
	if spec := h.nl.exits[ExitTableName]; !slices.Equal(spec.Clients, []netip.Addr{exitClientB}) {
		t.Fatalf("clients after a change: %v", spec.Clients)
	}
	if slices.Contains(h.gates, false) {
		t.Errorf("the gate closed for a change of clients, which replaces the table in one step: %v", h.gates)
	}
	moved := netip.MustParseAddr("10.97.0.9")
	if err := h.ln.setAddress("subspace0", moved); err != nil {
		t.Fatal(err)
	}
	if spec := h.nl.exits[ExitTableName]; spec.Local != moved || !h.open() {
		t.Fatalf("after another address: local %v, gate %v", spec.Local, h.gates)
	}
}

// A role that can't be set up leaves nothing behind, and says so.
func TestExitRoleThatFailsLeavesNothing(t *testing.T) {
	h := newExitHost(t, "0")
	h.nl.fail["ApplyExitTable"] = errors.New("nf_tables: no nat")
	if err := h.ln.setExit("subspace0", h.want(exitClientA)); err == nil {
		t.Fatal("no error for a table that can't be installed")
	}
	if h.forward(t) != "0" || h.noted() || h.open() || h.ln.exit != nil {
		t.Fatalf("after a failed start: forwarding %s, note %v, gate %v", h.forward(t), h.noted(), h.gates)
	}
	// Forwarding that can't be turned on: the table goes again.
	delete(h.nl.fail, "ApplyExitTable")
	h.ln.fwd.proc = filepath.Join(t.TempDir(), "missing", "ip_forward")
	if err := h.ln.setExit("subspace0", h.want(exitClientA)); err == nil {
		t.Fatal("no error for forwarding that can't be turned on")
	}
	if _, ok := h.nl.tables[ExitTableName]; ok || h.open() {
		t.Fatalf("after forwarding failed: table %v, gate %v", ok, h.gates)
	}
	// Without a mesh address there is nothing to hold the table to.
	bare := &linuxNet{nl: newFakeNL(), guard: true, log: quiet()}
	if err := bare.setExit("subspace0", h.want(exitClientA)); err == nil {
		t.Fatal("an exit role without a mesh address")
	}
}

// What a daemon that died as an exit node left is taken away by the next
// one before it does anything else: the table, which may name an address
// that is no longer this node's, and forwarding it had turned on.
func TestExitLeftoversAreSwept(t *testing.T) {
	h := newExitHost(t, "0")
	if err := h.ln.setExit("subspace0", h.want(exitClientA)); err != nil {
		t.Fatal(err)
	}
	// The process dies: nothing is closed. Another one starts.
	next := &linuxNet{nl: h.nl, guard: true, log: quiet(), fwd: forwarding{proc: h.proc, bootID: h.ln.fwd.bootID, marker: h.note}}
	if err := next.setAddress("subspace0", netip.MustParseAddr("10.97.0.2")); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.nl.tables[ExitTableName]; ok || h.forward(t) != "0" || h.noted() {
		t.Fatalf("leftovers: table %v, forwarding %s, note %v", ok, h.forward(t), h.noted())
	}
	if _, ok := h.nl.tables[TableName]; !ok {
		t.Fatal("no guard table")
	}
}

// RestoreForwarding, for after a daemon that died: forwarding is turned
// off again only on the word of a note from this boot. A note from an
// earlier boot says nothing about a switch that started over since.
func TestRestoreForwardingByTheNote(t *testing.T) {
	dir := t.TempDir()
	proc, boot, note := filepath.Join(dir, "ip_forward"), filepath.Join(dir, "boot_id"), filepath.Join(dir, ForwardFileName)
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func() string { b, _ := os.ReadFile(proc); return strings.TrimSpace(string(b)) }
	write(boot, "boot-two")
	write(proc, "1")
	f := forwarding{proc: proc, bootID: boot, marker: note}
	// No note: forwarding is the host's own.
	if did, err := f.restore(nil); did || err != nil || read() != "1" {
		t.Fatalf("without a note: %v, %v, forwarding %s", did, err, read())
	}
	// A note from another boot.
	write(note, "boot-one")
	if did, err := f.restore(nil); did || err != nil || read() != "1" {
		t.Fatalf("with an old note: %v, %v, forwarding %s", did, err, read())
	}
	if _, err := os.Stat(note); err == nil {
		t.Error("the old note stayed")
	}
	// A note from this boot.
	write(note, "boot-two")
	if did, err := f.restore(nil); !did || err != nil || read() != "0" {
		t.Fatalf("with this boot's note: %v, %v, forwarding %s", did, err, read())
	}
	if _, err := os.Stat(note); err == nil {
		t.Error("the note stayed after forwarding was put back")
	}
	if did, err := RestoreForwarding(""); did || err != nil {
		t.Errorf("no note file: %v, %v", did, err)
	}
	if did, err := RestoreForwarding(filepath.Join(dir, "none")); did || err != nil {
		t.Errorf("a note file that is not there: %v, %v", did, err)
	}
}

// The watch looks more often on an exit node, and puts a removed exit
// table back by itself.
func TestExitTableWatch(t *testing.T) {
	tableCheckEvery, exitCheckEvery = time.Hour, 5*time.Millisecond
	defer func() { tableCheckEvery, exitCheckEvery = 0, 250*time.Millisecond }()
	dir := t.TempDir()
	proc := filepath.Join(dir, "ip_forward")
	os.WriteFile(proc, []byte("1\n"), 0o644)
	nl := &lockedNL{fakeNL: newFakeNL()}
	ln := &linuxNet{nl: nl, guard: true, log: quiet(), fwd: forwarding{proc: proc, bootID: filepath.Join(dir, "boot_id")}}
	if err := ln.setAddress("subspace0", exitSelf); err != nil {
		t.Fatal(err)
	}
	defer ln.close("subspace0")
	gate := make(chan bool, 64)
	if err := ln.setExit("subspace0", &exitWant{clients: []netip.Addr{exitClientA}, blocked: filter.ExitBlocked(exitMesh), gate: func(open bool) { gate <- open }}); err != nil {
		t.Fatal(err)
	}
	if open := <-gate; !open {
		t.Fatal("the gate did not open")
	}
	nl.do(func(f *fakeNL) { delete(f.tables, ExitTableName); delete(f.exits, ExitTableName); f.gen++ })
	for _, want := range []bool{false, true} {
		select {
		case open := <-gate:
			if open != want {
				t.Fatalf("gate told %v, want %v", open, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the watch did not see the exit table go")
		}
	}
	back := false
	nl.do(func(f *fakeNL) { _, back = f.exits[ExitTableName] })
	if !back {
		t.Fatal("the watch did not install the exit table again")
	}
}

// exitUserspace is the userspace datapath on a fake Linux host.
func exitUserspace(t *testing.T, h *exitHost) *userspace {
	t.Helper()
	priv, _ := wireguard.GeneratePrivateKey(nil)
	u, err := newUserspaceOn(Options{Private: priv, Log: quiet()}, h.ln, newIdleTUN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	return u
}

// Through the datapath: an exit node's filter passes its clients' packets
// to the internet only while the host's table is in place, never to an
// address the host itself holds, and no longer once the role ended.
func TestUserspaceExitNode(t *testing.T) {
	uplink := netip.MustParseAddr("203.0.113.10")
	hostAddrs = func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), uplink, exitSelf}, nil
	}
	defer func() { hostAddrs = systemHostAddrs }()
	h := newExitHost(t, "0")
	u := exitUserspace(t, h)
	if err := u.SetAddress(exitSelf); err != nil {
		t.Fatal(err)
	}
	inet := netip.MustParseAddr("198.51.100.80")
	pkt := func(dst netip.Addr) []byte { return testUDP(exitClientA, dst) }
	if u.filter.Inbound(pkt(inet)) {
		t.Fatal("forwarded before the node was an exit")
	}
	if err := u.SetExitClients([]netip.Addr{exitClientA}, exitMesh); err != nil {
		t.Fatal(err)
	}
	if !u.filter.Inbound(pkt(inet)) {
		t.Fatal("the client's packet to the internet was dropped")
	}
	if u.filter.Inbound(pkt(uplink)) {
		t.Fatal("the client reached the exit host's own address")
	}
	if u.filter.Inbound(testUDP(exitClientB, inet)) {
		t.Fatal("a node that was not granted the exit was forwarded")
	}
	if u.ExitErr() != nil {
		t.Fatal(u.ExitErr())
	}
	// No client's packet is to leave from the ports WireGuard and the key
	// exchange are on.
	if got, want := h.nl.exits[ExitTableName].OwnPorts, (netlink.PortRange{From: u.Port(), To: u.Port() + 1}); got != want || got.From == 0 {
		t.Fatalf("the node's own ports in the exit table: %v, want %v", got, want)
	}
	// The host's addresses are read again with every call.
	second := netip.MustParseAddr("198.51.100.6")
	hostAddrs = func() ([]netip.Addr, error) { return []netip.Addr{uplink, second}, nil }
	applies := h.nl.called("ApplyExitTable")
	if err := u.SetExitClients([]netip.Addr{exitClientA}, exitMesh); err != nil || h.nl.called("ApplyExitTable") != applies {
		t.Fatalf("the same clients again: %v, table installed again: %v", err, h.nl.called("ApplyExitTable") != applies)
	}
	if u.filter.Inbound(pkt(second)) {
		t.Fatal("the client reached an address the host gained")
	}

	// The ruleset is flushed and the table can't be installed again:
	// nothing is passed, and the datapath says why.
	delete(h.nl.tables, ExitTableName)
	h.nl.gen++
	h.nl.fail["ApplyExitTable"] = errors.New("nf_tables: no nat")
	if u.ExitErr() == nil {
		t.Fatal("no error with the exit table gone")
	}
	if u.filter.Inbound(pkt(inet)) {
		t.Fatal("a client's packet was handed to the OS without the exit table")
	}
	delete(h.nl.fail, "ApplyExitTable")
	if u.ExitErr() != nil || !u.filter.Inbound(pkt(inet)) {
		t.Fatalf("with the table back: %v", u.ExitErr())
	}

	// The role ends.
	if err := u.SetExitClients(nil, exitMesh); err != nil {
		t.Fatal(err)
	}
	if u.filter.Inbound(pkt(inet)) {
		t.Fatal("forwarded after the role ended")
	}
	if _, ok := h.nl.tables[ExitTableName]; ok || h.forward(t) != "0" {
		t.Fatalf("after the role: table %v, forwarding %s", ok, h.forward(t))
	}

	// The host's addresses can't be read: no role.
	hostAddrs = func() ([]netip.Addr, error) { return nil, errors.New("netlink: no buffer space") }
	if err := u.SetExitClients([]netip.Addr{exitClientA}, exitMesh); err == nil || u.filter.Inbound(pkt(inet)) {
		t.Fatalf("an exit role without knowing the host's addresses: %v", err)
	}
}

// An exit node must be a Linux host: anywhere else the role is refused and
// nothing is passed.
func TestUserspaceExitNodeNeedsLinux(t *testing.T) {
	priv, _ := wireguard.GeneratePrivateKey(nil)
	u, err := newUserspaceOn(Options{Private: priv, Log: quiet()}, &fakeNet{}, newIdleTUN())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.SetAddress(exitSelf)
	if err := u.SetExitClients([]netip.Addr{exitClientA}, exitMesh); err == nil {
		t.Fatal("an exit node on a host that can't forward")
	}
	u.filter.SetExitOpen(true)
	if u.filter.Inbound(testUDP(exitClientA, netip.MustParseAddr("198.51.100.80"))) {
		t.Fatal("forwarded")
	}
	if err := u.SetExitClients(nil, exitMesh); err != nil || u.ExitErr() != nil {
		t.Fatalf("no clients: %v, %v", err, u.ExitErr())
	}
}

// The exit node a node uses: its share of IPv4 goes to the device, where
// it decides what is sent to that peer and taken from it, and never
// becomes a route of its own. SetExitRoute routes everything into the
// tunnel; an IPv6 route that can't be added is a warning, an IPv4 one the
// error, and turning it off takes the routes away again.
func TestUserspaceExitPeerAndRoutes(t *testing.T) {
	priv, _ := wireguard.GeneratePrivateKey(nil)
	osn := &fakeNet{fail: map[netip.Prefix]error{}}
	u, err := newUserspaceOn(Options{Private: priv, Log: quiet()}, osn, newIdleTUN())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	exitAddr, other := netip.MustParseAddr("10.96.0.3"), netip.MustParseAddr("10.96.0.4")
	host := func(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, 32) }
	exitPeer, plain := peer(2, "192.0.2.2:41820"), peer(3, "192.0.2.3:41820")
	exitPeer.AllowedIPs, exitPeer.ExitIPs = []netip.Prefix{host(exitAddr)}, filter.ExitRoutes(exitMesh)
	plain.AllowedIPs = []netip.Prefix{host(other)}
	if err := u.SetPeers([]Peer{exitPeer, plain}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(osn.added, []netip.Prefix{host(exitAddr), host(other)}) {
		t.Fatalf("routes from the peers: %v", osn.added)
	}

	v6 := netip.MustParsePrefix("::/1")
	osn.fail[v6] = errors.New("permission denied")
	warn, err := u.SetExitRoute(true)
	if err != nil || warn == nil || !strings.Contains(warn.Error(), "::/1") {
		t.Fatalf("an IPv6 route that can't be added: warning %v, error %v", warn, err)
	}
	for _, p := range []string{"0.0.0.0/1", "128.0.0.0/1", "8000::/1"} {
		if !slices.Contains(osn.added, netip.MustParsePrefix(p)) {
			t.Errorf("%s is not routed into the tunnel", p)
		}
	}
	// Tried again with the next call, and then no warning is left.
	delete(osn.fail, v6)
	if warn, err := u.SetExitRoute(true); warn != nil || err != nil || !slices.Contains(osn.added, v6) {
		t.Fatalf("the IPv6 route was not tried again: %v, %v, %v", warn, err, osn.added)
	}
	if _, err := u.SetExitRoute(false); err != nil || len(osn.added) != 2 {
		t.Fatalf("exit routes off: %v, %v", err, osn.added)
	}
	osn.fail[netip.MustParsePrefix("128.0.0.0/1")] = errors.New("file exists")
	if _, err := u.SetExitRoute(true); err == nil {
		t.Fatal("an IPv4 route that can't be added is no error")
	}
}

// testUDP is a UDP datagram from src to dst.
func testUDP(src, dst netip.Addr) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	p[3] = 28
	p[8], p[9] = 64, 17
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	p[20], p[21], p[22], p[23] = 0x9c, 0x40, 0, 53
	p[25] = 8
	return p
}

// Round 11: an exit node that itself turned IPv4 forwarding on must not
// become a router between the host's other networks. The table names the
// interfaces that were there when the role began and forwards nothing
// between them; a host that forwarded already (a container runtime's, a
// router) is left as it was, and the interfaces are the ones of the role's
// beginning for as long as it lasts.
func TestExitRoleKeepsOtherNetworksApart(t *testing.T) {
	was := otherIfaces
	t.Cleanup(func() { otherIfaces = was })
	ifaces := []string{"eth0", "eth1"}
	otherIfaces = func(skip string) []string {
		if skip != "subspace0" {
			t.Errorf("the mesh interface to leave out: %q", skip)
		}
		return slices.Clone(ifaces)
	}
	h := newExitHost(t, "0")
	if err := h.ln.setExit("subspace0", h.want(exitClientA)); err != nil {
		t.Fatal(err)
	}
	if got := h.nl.exits[ExitTableName].Others; !slices.Equal(got, []string{"eth0", "eth1"}) {
		t.Fatalf("others on a host that did not forward: %q", got)
	}
	// A bridge that appears later is someone else's, and the clients
	// changing doesn't look again.
	ifaces = append(ifaces, "docker0")
	if err := h.ln.setExit("subspace0", h.want(exitClientA, exitClientB)); err != nil {
		t.Fatal(err)
	}
	if got := h.nl.exits[ExitTableName].Others; !slices.Equal(got, []string{"eth0", "eth1"}) {
		t.Fatalf("others after the clients changed: %q", got)
	}
	if err := h.ln.setExit("subspace0", nil); err != nil {
		t.Fatal(err)
	}

	router := newExitHost(t, "1")
	if err := router.ln.setExit("subspace0", router.want(exitClientA)); err != nil {
		t.Fatal(err)
	}
	if got := router.nl.exits[ExitTableName].Others; len(got) != 0 {
		t.Fatalf("a host that forwarded already is kept from forwarding between %q", got)
	}
}

// One client of an exit may hold as many connections as one peer of the
// kernel datapath, and no more. A kernel that can't count them gets the
// table without the limit, once and for all; one that refuses the table for
// another reason has no exit.
func TestExitClientsAreLimited(t *testing.T) {
	h := newExitHost(t, "0")
	if err := h.ln.setExit("subspace0", h.want(exitClientA)); err != nil {
		t.Fatal(err)
	}
	limits := func(h *exitHost) exitLimits {
		spec := h.nl.exits[ExitTableName]
		return exitLimits{spec.PerClientLimit, spec.PerClientRate, spec.PerClientBurst}
	}
	full := exitLimits{perSourceConns, 100, perSourceConns}
	if got := limits(h); got != full || h.ln.exitWarning() != "" {
		t.Fatalf("a client's limits are %+v, want %+v; warning %q", got, full, h.ln.exitWarning())
	}
	// On a host whose conntrack table is small, a quarter of it open, and as
	// many opened as don't fill half of it.
	for text, want := range map[string]exitLimits{"4096\n": {1024, 8, 1024}, "8192\n": {2048, 17, 2048}, "32768\n": {4096, 100, 4096}, "65536\n": full, "262144\n": full,
		"3\n": {1, 1, 1}, "0\n": full, "": full, "many": full} {
		h := newExitHost(t, "0")
		h.ln.conntrackMax = filepath.Join(t.TempDir(), "max")
		if err := os.WriteFile(h.ln.conntrackMax, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := h.ln.setExit("subspace0", h.want(exitClientA)); err != nil {
			t.Fatal(err)
		}
		if got := limits(h); got != want || h.nl.called("ApplyExitTable") != 1 {
			t.Errorf("conntrack for %q: a client's limits are %+v, want %+v; applied %d times", text, got, want, h.nl.called("ApplyExitTable"))
		}
	}
	// So one client can't fill the table, whatever it opens and closes: what
	// is in there was open two minutes ago, or was opened since.
	h = newExitHost(t, "0")
	h.ln.conntrackMax = filepath.Join(t.TempDir(), "max")
	for n := 1024; n <= 1<<20; n *= 2 {
		os.WriteFile(h.ln.conntrackMax, []byte(strconv.Itoa(n)), 0o644)
		a := h.ln.exitLimits()
		if most := a.open + a.burst + a.rate*120; most > n*3/4 {
			t.Errorf("one client can have %d of the %d connections the host tracks (%+v)", most, n, a)
		}
		if a.open < 256 || a.burst < 256 || a.rate < 1 {
			t.Errorf("%+v is too little to work with, with %d connections tracked", a, n)
		}
	}
	// The exit's own table is what loads conntrack: applied once more, and
	// then it stays.
	h = newExitHost(t, "0")
	h.ln.conntrackMax = filepath.Join(t.TempDir(), "max")
	h.nl.afterExitApply = func() {
		h.nl.afterExitApply = nil
		os.WriteFile(h.ln.conntrackMax, []byte("8192\n"), 0o644)
	}
	if err := h.ln.setExit("subspace0", h.want(exitClientA)); err != nil {
		t.Fatal(err)
	}
	h.ln.checkGuard()
	if got := limits(h); got != (exitLimits{2048, 17, 2048}) || h.nl.called("ApplyExitTable") != 2 {
		t.Errorf("a client's limits are %+v; applied %d times", got, h.nl.called("ApplyExitTable"))
	}

	// A kernel without one of the two does the other, and one that is too old
	// for either gets the table all the same.
	h = newExitHost(t, "0")
	h.nl.noRates = true
	for i, clients := range [][]netip.Addr{{exitClientA}, {exitClientA, exitClientB}} {
		if err := h.ln.setExit("subspace0", h.want(clients...)); err != nil {
			t.Fatal(err)
		}
		if got := limits(h); got != (exitLimits{open: perSourceConns}) || h.nl.called("ApplyExitTable") != 2+i || !h.open() {
			t.Fatalf("on a kernel without rates: %+v; applied %d times", got, h.nl.called("ApplyExitTable"))
		}
	}
	// What is missing is said for as long as the host is an exit node.
	if w := h.ln.exitWarning(); !strings.Contains(w, "nft_limit") || strings.Contains(w, "nft_connlimit") {
		t.Errorf("on a kernel without rates the warning is %q", w)
	}
	if err := h.ln.setExit("subspace0", nil); err != nil || h.ln.exitWarning() != "" {
		t.Errorf("no exit node any more: %v, warning %q", err, h.ln.exitWarning())
	}
	h = newExitHost(t, "0")
	h.nl.oldKernel = true
	for i, clients := range [][]netip.Addr{{exitClientA}, {exitClientA, exitClientB}} {
		if err := h.ln.setExit("subspace0", h.want(clients...)); err != nil {
			t.Fatal(err)
		}
		spec := h.nl.exits[ExitTableName]
		if limits(h) != (exitLimits{}) || !slices.Equal(spec.Clients, clients) || !h.open() || h.ln.exitErr() != nil {
			t.Fatalf("on an old kernel: %+v, gate %v, error %v", spec, h.gates, h.ln.exitErr())
		}
		if n := h.nl.called("ApplyExitTable"); n != 3+i {
			t.Fatalf("the exit table was sent %d times for %d changes", n, i+1)
		}
	}
	applies := h.nl.called("ApplyExitTable")
	h.ln.checkGuard()
	if h.nl.called("ApplyExitTable") != applies {
		t.Error("the table without the limit is taken for someone else's")
	}
	if w := h.ln.exitWarning(); !strings.Contains(w, "nft_limit") || !strings.Contains(w, "nft_connlimit") {
		t.Errorf("on an old kernel the warning is %q", w)
	}

	h = newExitHost(t, "0")
	h.nl.fail["ApplyExitTable"] = syscall.EPERM
	if err := h.ln.setExit("subspace0", h.want(exitClientA)); !errors.Is(err, syscall.EPERM) || h.open() || h.ln.noExitLimit {
		t.Fatalf("a refused table: error %v, gate %v, no limit %v", err, h.gates, h.ln.noExitLimit)
	}
	if n := h.nl.called("ApplyExitTable"); n != 1 {
		t.Fatalf("a table refused for another reason than the limit was sent %d times", n)
	}
}
