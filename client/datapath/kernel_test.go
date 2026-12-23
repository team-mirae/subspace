// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/netlink"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/wireguard"
)

// fakeNL is the kernel as the Linux datapaths see it: one WireGuard
// device, the nftables tables with their generation, addresses and routes.
type fakeNL struct {
	calls  []string         // method names, in order
	fail   map[string]error // by method name
	refuse map[netlink.Key]error
	// refuseAdd: the peer can be removed and not configured.
	refuseAdd map[netlink.Key]error
	closed    bool

	link   bool
	mtu    int
	peers  map[netlink.Key]netlink.Peer
	addrs  []netip.Prefix
	routes []netip.Prefix
	// backstops are the unreachable routes added.
	backstops []netlink.Route
	// oldKernel: tables with a per-source limit or a lease are refused, and
	// exit tables with a per-client limit.
	oldKernel bool
	// noRates: an exit table with a limit on its clients' new connections is
	// refused.
	noRates bool

	tables map[string]netlink.TableSpec
	// cut and forgot are the selectors of the last MarkConntrack and
	// DeleteConntrack.
	cut        func(netlink.Flow) bool
	forgot     func(netlink.Flow) bool
	gen        uint32
	applies    int
	afterApply func() // runs right after a successful ApplyTable
	// exits are the exit tables as applied (each is in tables too).
	exits map[string]netlink.ExitSpec
	// links are the host's interfaces.
	links []netlink.Link
	// outs are the out guards as applied (each is in tables too).
	outs           map[string]netlink.OutGuardSpec
	afterExitApply func() // runs right after a successful ApplyExitTable
}

func newFakeNL() *fakeNL {
	return &fakeNL{fail: map[string]error{}, refuse: map[netlink.Key]error{}, peers: map[netlink.Key]netlink.Peer{},
		tables: map[string]netlink.TableSpec{}, gen: 100}
}

var errFakeClosed = errors.New("netlink: client closed")

func (f *fakeNL) call(name string) error {
	f.calls = append(f.calls, name)
	if f.closed {
		return errFakeClosed
	}
	return f.fail[name]
}

func (f *fakeNL) called(name string) int {
	n := 0
	for _, c := range f.calls {
		if c == name {
			n++
		}
	}
	return n
}

func (f *fakeNL) CreateWireGuard(string) error {
	if err := f.call("CreateWireGuard"); err != nil {
		return err
	}
	f.link = true
	return nil
}

func (f *fakeNL) DeleteLink(string) error {
	if err := f.call("DeleteLink"); err != nil {
		return err
	}
	f.link, f.peers = false, map[netlink.Key]netlink.Peer{}
	return nil
}

func (f *fakeNL) SetLinkMTU(_ string, mtu int) error {
	if err := f.call("SetLinkMTU"); err != nil {
		return err
	}
	f.mtu = mtu
	return nil
}

func (f *fakeNL) SetLinkUp(string, bool) error { return f.call("SetLinkUp") }

func (f *fakeNL) AddAddress(_ string, p netip.Prefix) error {
	if err := f.call("AddAddress"); err != nil {
		return err
	}
	f.addrs = append(f.addrs, p)
	return nil
}

func (f *fakeNL) DeleteRoute(_ string, r netlink.Route) error {
	if err := f.call("DeleteRoute"); err != nil {
		return err
	}
	f.routes = slices.DeleteFunc(f.routes, func(p netip.Prefix) bool { return p == r.Dst })
	return nil
}

func (f *fakeNL) ApplyOutGuard(name string, spec netlink.OutGuardSpec) error {
	if err := f.call("ApplyOutGuard"); err != nil {
		return err
	}
	if f.outs == nil {
		f.outs = map[string]netlink.OutGuardSpec{}
	}
	f.outs[name] = spec
	f.tables[name] = netlink.TableSpec{Interface: spec.Interface, Expires: spec.Expires}
	f.gen++
	return nil
}

func (f *fakeNL) ApplyExitTable(name string, spec netlink.ExitSpec) error {
	if err := f.call("ApplyExitTable"); err != nil {
		return err
	}
	if f.oldKernel && (spec.PerClientLimit > 0 || spec.PerClientRate > 0) || f.noRates && spec.PerClientRate > 0 {
		return syscall.EOPNOTSUPP
	}
	if f.exits == nil {
		f.exits = map[string]netlink.ExitSpec{}
	}
	f.exits[name] = spec
	f.tables[name] = netlink.TableSpec{Interface: spec.Interface}
	f.gen++
	if f.afterExitApply != nil {
		f.afterExitApply()
	}
	return nil
}

func (f *fakeNL) AddRoute(_ string, r netlink.Route) error {
	if err := f.call("AddRoute"); err != nil {
		return err
	}
	f.routes = append(f.routes, r.Dst)
	return nil
}

// ConfigureDevice applies all of cfg or, if the kernel refuses one of its
// peers, none of it.
func (f *fakeNL) ConfigureDevice(_ string, cfg netlink.DeviceConfig) error {
	if err := f.call("ConfigureDevice"); err != nil {
		return err
	}
	for _, p := range cfg.Peers {
		if err := f.refuse[p.PublicKey]; err != nil {
			return err
		}
		if err := f.refuseAdd[p.PublicKey]; err != nil && !p.Remove {
			return err
		}
	}
	if cfg.ReplacePeers {
		f.peers = map[netlink.Key]netlink.Peer{}
	}
	for _, p := range cfg.Peers {
		old, exists := f.peers[p.PublicKey]
		switch {
		case p.Remove:
			delete(f.peers, p.PublicKey)
			continue
		case p.UpdateOnly && !exists:
			continue
		}
		old.PublicKey = p.PublicKey
		if p.Endpoint.IsValid() {
			old.Endpoint = p.Endpoint
		}
		if p.ReplaceAllowedIPs {
			old.AllowedIPs = p.AllowedIPs
		}
		if p.PresharedKey != nil {
			old.PresharedKey = *p.PresharedKey
		}
		if p.PersistentKeepalive != nil {
			old.PersistentKeepalive = *p.PersistentKeepalive
		}
		f.peers[p.PublicKey] = old
	}
	return nil
}

func (f *fakeNL) SetPresharedKey(_ string, peer, psk netlink.Key) error {
	if err := f.call("SetPresharedKey"); err != nil {
		return err
	}
	if p, ok := f.peers[peer]; ok {
		p.PresharedKey = psk
		f.peers[peer] = p
	}
	return nil
}

func (f *fakeNL) Device(name string) (*netlink.Device, error) {
	if err := f.call("Device"); err != nil {
		return nil, err
	}
	d := &netlink.Device{Name: name}
	for _, p := range f.peers {
		d.Peers = append(d.Peers, p)
	}
	return d, nil
}

func (f *fakeNL) ApplyTable(name string, spec netlink.TableSpec) error {
	if err := f.call("ApplyTable"); err != nil {
		return err
	}
	if f.oldKernel && (spec.PerSourceLimit > 0 || !spec.Expires.IsZero()) {
		return syscall.EOPNOTSUPP
	}
	f.tables[name] = spec
	f.gen++
	f.applies++
	if f.afterApply != nil {
		f.afterApply()
	}
	return nil
}

// RenewLease moves the lease's end, if the table's lease ends at old.
func (f *fakeNL) RenewLease(name string, old, until time.Time) error {
	if err := f.call("RenewLease"); err != nil {
		return err
	}
	spec, ok := f.tables[name]
	if !ok || !spec.Expires.Equal(old) {
		return syscall.ENOENT
	}
	spec.Expires = until
	f.tables[name] = spec
	f.gen++
	return nil
}

func (f *fakeNL) AddUnreachableRoute(r netlink.Route) error {
	if err := f.call("AddUnreachableRoute"); err != nil {
		return err
	}
	f.backstops = append(f.backstops, r)
	return nil
}

func (f *fakeNL) DeleteUnreachableRoute(r netlink.Route) error {
	if err := f.call("DeleteUnreachableRoute"); err != nil {
		return err
	}
	f.backstops = slices.DeleteFunc(f.backstops, func(b netlink.Route) bool { return b == r })
	return nil
}

func (f *fakeNL) DeleteTable(name string) error {
	if err := f.call("DeleteTable"); err != nil {
		return err
	}
	delete(f.tables, name)
	delete(f.exits, name)
	f.gen++
	return nil
}

func (f *fakeNL) Generation() (uint32, error) {
	if err := f.call("Generation"); err != nil {
		return 0, err
	}
	return f.gen, nil
}

// RulesetChanges: this kernel announces nothing (tellingNL's does), so the
// tables are looked at every tableCheckEvery.
func (f *fakeNL) RulesetChanges() (<-chan struct{}, error) { return nil, netlink.ErrNotSupported }
func (f *fakeNL) LinkChanges() (<-chan struct{}, error)    { return nil, netlink.ErrNotSupported }

func (f *fakeNL) Tables() ([]string, error) {
	if err := f.call("Tables"); err != nil {
		return nil, err
	}
	var out []string
	for name := range f.tables {
		out = append(out, name)
	}
	return out, nil
}

func (f *fakeNL) Links() ([]netlink.Link, error) {
	if err := f.call("Links"); err != nil {
		return nil, err
	}
	return slices.Clone(f.links), nil
}

func (f *fakeNL) MarkConntrack(sel func(netlink.Flow) bool, _ uint32) (int, error) {
	f.cut = sel
	return 0, f.call("MarkConntrack")
}

func (f *fakeNL) DeleteConntrack(sel func(netlink.Flow) bool) (int, error) {
	f.forgot = sel
	return 0, f.call("DeleteConntrack")
}

func (f *fakeNL) Close() error {
	f.calls = append(f.calls, "Close")
	f.closed = true
	return nil
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func testKernel(t *testing.T) (*kernel, *fakeNL) {
	t.Helper()
	nl := newFakeNL()
	k, err := newKernel(nl, Options{Interface: "subspace0", Port: 41820, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	return k, nl
}

func peer(b byte, ep string) Peer {
	p := Peer{PublicKey: wireguard.PublicKey{b}, AllowedIPs: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 96, 0, b}), 32)}}
	if ep != "" {
		p.Endpoint = netip.MustParseAddrPort(ep)
	}
	return p
}

func (f *fakeNL) peerKeys() string {
	var ks []string
	for k := range f.peers {
		ks = append(ks, fmt.Sprint(k[0]))
	}
	slices.Sort(ks)
	return strings.Join(ks, ",")
}

// Both Linux datapaths bring the interface up with the tunnel MTU every
// platform uses (P4).
func TestLinuxMTU(t *testing.T) {
	_, nl := testKernel(t)
	if nl.mtu != wireguard.DefaultMTU || wireguard.DefaultMTU != 1280 {
		t.Fatalf("kernel datapath MTU %d, want %d", nl.mtu, wireguard.DefaultMTU)
	}
	nl = newFakeNL()
	if err := (&linuxNet{nl: nl, guard: true}).up("subspace0"); err != nil || nl.mtu != wireguard.DefaultMTU {
		t.Fatalf("userspace datapath MTU %d (%v), want %d", nl.mtu, err, wireguard.DefaultMTU)
	}
}

// A device that can't be read is an error for the caller, and the peers
// that left are removed all the same (finding #112): it used to mean,
// without a word, that nothing was removed.
func TestKernelSetPeersUnreadableDevice(t *testing.T) {
	k, nl := testKernel(t)
	if err := k.SetPeers([]Peer{peer(1, "203.0.113.1:41820"), peer(2, "203.0.113.2:41820")}); err != nil {
		t.Fatal(err)
	}
	if got := nl.peerKeys(); got != "1,2" {
		t.Fatalf("peers %s", got)
	}
	// Peer 2 has roamed since.
	roamed := netip.MustParseAddrPort("198.51.100.7:51000")
	p2 := nl.peers[netlink.Key{2}]
	p2.Endpoint, p2.LastHandshake = roamed, time.Now()
	nl.peers[netlink.Key{2}] = p2

	timeout := errors.New("netlink: timed out waiting for the kernel")
	nl.fail["Device"] = timeout
	err := k.SetPeers([]Peer{peer(2, "203.0.113.2:41820"), peer(3, "203.0.113.3:41820")})
	if err == nil || !errors.Is(err, timeout) || !strings.Contains(err.Error(), "reading the peers of subspace0") {
		t.Fatalf("an unreadable device was not reported: %v", err)
	}
	if got := nl.peerKeys(); got != "2,3" {
		t.Fatalf("peers after an unreadable device: %s (the peer that left must be removed, the new one set)", got)
	}
	if got := nl.peers[netlink.Key{2}].Endpoint; got != roamed {
		t.Fatalf("a configured peer's endpoint was overwritten blind: %v", got)
	}
	if got := nl.peers[netlink.Key{3}].Endpoint; got != netip.MustParseAddrPort("203.0.113.3:41820") {
		t.Fatalf("a new peer got no endpoint: %v", got)
	}

	// Readable again: no error, and the difference comes from the device.
	delete(nl.fail, "Device")
	if err := k.SetPeers([]Peer{peer(3, "")}); err != nil || nl.peerKeys() != "3" {
		t.Fatalf("after the device was readable again: %s, %v", nl.peerKeys(), err)
	}

	// A removal the kernel refuses is asked for again, even while the
	// device can't be read.
	if err := k.SetPeers([]Peer{peer(3, ""), peer(4, "")}); err != nil {
		t.Fatal(err)
	}
	busy := errors.New("netlink: device or resource busy")
	nl.fail["Device"] = timeout
	nl.refuse[netlink.Key{4}] = busy
	if err := k.SetPeers([]Peer{peer(3, "")}); !errors.Is(err, busy) || !errors.Is(err, timeout) {
		t.Fatalf("refused removal: %v", err)
	}
	if nl.peerKeys() != "3,4" {
		t.Fatalf("peers %s", nl.peerKeys())
	}
	delete(nl.refuse, netlink.Key{4})
	if err := k.SetPeers([]Peer{peer(3, "")}); !errors.Is(err, timeout) || nl.peerKeys() != "3" {
		t.Fatalf("the refused removal was not tried again: %s, %v", nl.peerKeys(), err)
	}
}

// A kernel datapath that fails after the link exists is taken away, and
// the userspace datapath that replaces it gets a netlink client that still
// works (finding #62: it got a closed one, so no tunnel came up).
func TestKernelFallbackKeepsNetlink(t *testing.T) {
	ip := netip.MustParseAddr("10.96.0.5")
	for _, late := range []string{"SetLinkUp", "ApplyTable", "ConfigureDevice"} {
		nl := newFakeNL()
		nl.fail[late] = errors.New("operation not supported")
		var osn osNet
		dp, err := openLinux(Options{Interface: "subspace0", Port: 41820, Log: quiet()}, nl, true, func(_ Options, o osNet) (Datapath, error) {
			osn = o
			return nopDatapath{}, nil
		})
		if err != nil || dp == nil || osn == nil {
			t.Fatalf("%s fails: no fallback (%v)", late, err)
		}
		if nl.closed {
			t.Fatalf("%s fails: the netlink client was closed before the userspace datapath got it", late)
		}
		if nl.link || nl.called("DeleteLink") == 0 {
			t.Fatalf("%s fails: the half-made kernel link was left behind", late)
		}
		delete(nl.fail, late)
		if err := osn.setAddress("subspace0", ip); err != nil {
			t.Fatalf("%s fails: the userspace datapath can't use netlink: %v", late, err)
		}
		if len(nl.addrs) != 1 || nl.addrs[0] != netip.PrefixFrom(ip, 32) {
			t.Fatalf("%s fails: addresses %v", late, nl.addrs)
		}
		if spec, ok := nl.tables[TableName]; !ok || !spec.GuardOnly || osn.guardErr() != nil {
			t.Fatalf("%s fails: no guard table (%v)", late, osn.guardErr())
		}
	}

	// No kernel WireGuard at all: straight to userspace, nothing created.
	nl := newFakeNL()
	if _, err := openLinux(Options{Interface: "subspace0", Log: quiet()}, nl, false, func(Options, osNet) (Datapath, error) { return nopDatapath{}, nil }); err != nil || nl.called("CreateWireGuard") != 0 {
		t.Fatalf("without kernel support: %v, %v", err, nl.calls)
	}
	// Kernel WireGuard works: no userspace datapath is made.
	nl = newFakeNL()
	dp, err := openLinux(Options{Interface: "subspace0", Log: quiet()}, nl, true, func(Options, osNet) (Datapath, error) {
		t.Fatal("userspace datapath made although the kernel one works")
		return nil, nil
	})
	if err != nil || dp.Kind() != "kernel" || nl.closed {
		t.Fatalf("kernel datapath: %v", err)
	}
	// Neither works: the client is closed, not leaked.
	nl = newFakeNL()
	noTUN := errors.New("open /dev/net/tun: no such file or directory")
	if dp, err := openLinux(Options{Interface: "subspace0", Log: quiet()}, nl, false, func(Options, osNet) (Datapath, error) { return nil, noTUN }); !errors.Is(err, noTUN) || dp != nil || !nl.closed {
		t.Fatalf("no datapath at all: %v, %v, closed=%v", dp, err, nl.closed)
	}
}

// When the mesh address can't be shielded from the other interfaces, the
// caller can find out (and not start the managed sshd), instead of there
// being only a warning in the log (finding #62).
func TestGuardErr(t *testing.T) {
	ip := netip.MustParseAddr("10.96.0.5")
	noNFT := errors.New("netlink: add table inet subspace: protocol not supported")

	// Userspace datapath on Linux: the address is set, the guard is not.
	nl := newFakeNL()
	l := &linuxNet{nl: nl, guard: true, log: quiet()}
	if l.guardErr() != nil {
		t.Fatal("unguarded before there is an address")
	}
	nl.fail["ApplyTable"] = noNFT
	if err := l.setAddress("subspace0", ip); err != nil {
		t.Fatalf("the address must be set even without the guard: %v", err)
	}
	if err := l.guardErr(); !errors.Is(err, noNFT) || !strings.Contains(err.Error(), "reachable from other interfaces") {
		t.Fatalf("guard error: %v", err)
	}
	u := &userspace{os: l}
	if err := GuardErr(u); !errors.Is(err, noNFT) {
		t.Fatalf("through the datapath: %v", err)
	}
	delete(nl.fail, "ApplyTable")
	if err := l.setAddress("subspace0", ip); err != nil || l.guardErr() != nil {
		t.Fatalf("guard installed, still reported missing: %v, %v", err, l.guardErr())
	}

	// Kernel datapath: the policy table holds the guard rule.
	k, knl := testKernel(t)
	if GuardErr(k) != nil {
		t.Fatal(GuardErr(k))
	}
	knl.fail["ApplyTable"] = noNFT
	if err := k.SetAddress(ip); !errors.Is(err, noNFT) {
		t.Fatalf("SetAddress with a table that can't be applied: %v", err)
	}
	if err := GuardErr(k); !errors.Is(err, noNFT) {
		t.Fatalf("kernel guard error: %v", err)
	}
	delete(knl.fail, "ApplyTable")
	if err := k.SetAddress(ip); err != nil || GuardErr(k) != nil {
		t.Fatalf("table applied, still reported missing: %v, %v", err, GuardErr(k))
	}
	if spec := knl.tables[TableName]; len(spec.Local) != 1 || spec.Local[0] != ip || spec.GuardOnly {
		t.Fatalf("policy table %+v", spec)
	}
}

// The nftables table is replaced when its contents change, and when the
// ruleset was changed by someone else since this process installed it; not
// on every map.
func TestKernelAppliesTableOnlyWhenNeeded(t *testing.T) {
	k, nl := testKernel(t)
	want := func(n int, when string) {
		t.Helper()
		if nl.applies != n {
			t.Fatalf("%s: the table was applied %d times, want %d", when, nl.applies, n)
		}
	}
	rules := func(port uint16) []api.InboundRule {
		return []api.InboundRule{{Peer: "core", Sources: []netip.Prefix{netip.MustParsePrefix("10.96.0.2/32")},
			Ports: []model.PortRange{{Proto: "tcp", From: port, To: port}}}}
	}
	want(1, "a new datapath")
	if err := k.SetAddress(netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	want(2, "the address")
	if err := k.SetInbound(rules(22)); err != nil {
		t.Fatal(err)
	}
	want(3, "the first rules")
	for range 5 {
		if err := k.SetInbound(rules(22)); err != nil {
			t.Fatal(err)
		}
	}
	want(3, "maps that change nothing")
	if err := k.SetInbound(rules(443)); err != nil {
		t.Fatal(err)
	}
	want(4, "changed rules")
	if spec := nl.tables[TableName]; len(spec.Allow) == 0 || spec.Allow[0].Ports[0].From != 443 {
		t.Fatalf("table %+v", spec)
	}

	// Another program commits something (any table): ours is installed
	// again, whether or not it was touched.
	nl.gen++
	if err := k.SetInbound(rules(443)); err != nil {
		t.Fatal(err)
	}
	want(5, "after another program's commit")
	k.SetInbound(rules(443))
	want(5, "the map after that")

	// "nft flush ruleset": the table is gone, and comes back with the next map.
	delete(nl.tables, TableName)
	nl.gen++
	if err := k.SetInbound(rules(443)); err != nil {
		t.Fatal(err)
	}
	if _, ok := nl.tables[TableName]; !ok {
		t.Fatal("a flushed table was not installed again")
	}
	want(6, "after a flush")

	// A commit by someone else right after ours: nothing is remembered, so
	// the next map applies again and only then trusts what it sees.
	nl.afterApply = func() { nl.gen++ }
	k.SetInbound(rules(80))
	want(7, "new rules")
	nl.afterApply = nil
	k.SetInbound(rules(80))
	want(8, "after a commit that raced ours")
	k.SetInbound(rules(80))
	want(8, "once it is known to be ours")

	// A generation that can't be read: apply every time, as before.
	nl.fail["Generation"] = errors.New("netlink: operation not supported")
	k.SetInbound(rules(80))
	k.SetInbound(rules(80))
	want(10, "without a generation")
	delete(nl.fail, "Generation")
	k.SetInbound(rules(80))
	want(11, "the generation is back")
	k.SetInbound(rules(80))
	want(11, "and then unchanged")

	// A table the kernel refuses is reported and tried again.
	refused := errors.New("netlink: add rule: invalid argument")
	nl.fail["ApplyTable"] = refused
	if err := k.SetInbound(rules(8080)); !errors.Is(err, refused) {
		t.Fatalf("refused table: %v", err)
	}
	delete(nl.fail, "ApplyTable")
	if err := k.SetInbound(rules(8080)); err != nil {
		t.Fatal(err)
	}
	want(12, "after a refused table")
}

// Connections the rules don't allow are cut when the rules change, when a
// peer source is new to this process (conntrack outlives a daemon, so the
// first map after a restart must judge what the last process admitted,
// even if neither has any rules), and again if the cut couldn't be made.
func TestKernelRechecksConntrack(t *testing.T) {
	k, nl := testKernel(t)
	cuts := func() int { return nl.called("MarkConntrack") }
	want := func(n int, when string) {
		t.Helper()
		if cuts() != n {
			t.Fatalf("%s: conntrack was judged %d times, want %d", when, cuts(), n)
		}
	}
	rules := func(port uint16) []api.InboundRule {
		return []api.InboundRule{{Peer: "core", Sources: []netip.Prefix{netip.MustParsePrefix("10.96.0.1/32")},
			Ports: []model.PortRange{{Proto: "tcp", From: port, To: port}}}}
	}
	if err := k.SetAddress(netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	want(0, "no peers yet")
	// The first map of a new process: a peer, and no inbound rules.
	k.SetPeers([]Peer{peer(1, "")})
	if err := k.SetInbound(nil); err != nil {
		t.Fatal(err)
	}
	want(1, "the first map after a start, without rules")
	k.SetPeers([]Peer{peer(1, "")})
	k.SetInbound(nil)
	want(1, "the same map again")
	k.SetPeers([]Peer{peer(1, ""), peer(2, "")})
	k.SetInbound(nil)
	want(2, "a new peer")
	k.SetInbound(rules(22))
	want(3, "new rules")
	k.SetInbound(rules(22))
	want(3, "the same rules")

	// Conntrack can't be changed right now: the cut stays owed.
	busy := errors.New("netlink: device or resource busy")
	nl.fail["MarkConntrack"], nl.fail["DeleteConntrack"] = busy, busy
	if err := k.SetInbound(rules(443)); !errors.Is(err, busy) {
		t.Fatalf("a failed cut was not reported: %v", err)
	}
	want(4, "the failed cut")
	delete(nl.fail, "MarkConntrack")
	delete(nl.fail, "DeleteConntrack")
	if err := k.SetInbound(rules(443)); err != nil {
		t.Fatal(err)
	}
	want(5, "the same rules after a failed cut")
	k.SetInbound(rules(443))
	want(5, "once the cut was made")

	// The table can't be replaced: the old one still admits what the new
	// rules revoke, and the cut follows the table.
	refused := errors.New("netlink: add rule: invalid argument")
	nl.fail["ApplyTable"] = refused
	if err := k.SetInbound(rules(8080)); !errors.Is(err, refused) {
		t.Fatalf("refused table: %v", err)
	}
	want(5, "a refused table")
	delete(nl.fail, "ApplyTable")
	if err := k.SetInbound(rules(8080)); err != nil {
		t.Fatal(err)
	}
	want(6, "the same rules once the table is in")
}

// A mesh range the kernel datapath can't route is in the error and in
// FailedRoutes until a later map gets it routed.
func TestKernelFailedRoutes(t *testing.T) {
	k, nl := testKernel(t)
	mesh := netip.MustParsePrefix("10.96.0.0/12")
	down := errors.New("netlink: add route 10.96.0.0/12: network is down")
	nl.fail["AddRoute"] = down
	var re *RouteError
	if err := k.SetMeshRanges([]netip.Prefix{mesh}); !errors.As(err, &re) || re.Prefix != mesh || !errors.Is(err, down) {
		t.Fatalf("unroutable mesh range: %v", err)
	}
	if got := FailedRoutes(k); len(got) != 1 || got[0].Prefix != mesh || got[0].Interface != "subspace0" {
		t.Fatalf("FailedRoutes %v", got)
	}
	delete(nl.fail, "AddRoute")
	if err := k.SetMeshRanges([]netip.Prefix{mesh}); err != nil || len(FailedRoutes(k)) != 0 || !slices.Contains(nl.routes, mesh) {
		t.Fatalf("after the retry: %v, %v, routes %v", err, FailedRoutes(k), nl.routes)
	}
}
