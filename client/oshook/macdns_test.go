// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeMac stands in for networksetup and scutil: a set of network services
// with their DNS servers, kept in memory, and a preferences file that is
// rewritten whenever one of them changes, as configd does. No test here
// runs a real tool or touches the machine's settings.
type fakeMac struct {
	t        *testing.T
	prefs    string
	order    []string            // services, as listed
	dns      map[string][]string // per service
	disabled map[string]bool
	failSet  map[string]int // -setdnsservers attempts that still fail, per service (-1: all)
	failGet  map[string]bool
	state    map[string]string // scutil keys
	ran      []string
	gen      int
}

func newFakeMac(t *testing.T) (*fakeMac, *resolverDir) {
	t.Helper()
	root := t.TempDir()
	oldPaths, oldTries, oldPause, oldNet := systemPaths, macSetTries, macSetPause, networkSignature
	t.Cleanup(func() { systemPaths, macSetTries, macSetPause, networkSignature = oldPaths, oldTries, oldPause, oldNet })
	systemPaths.resolverDir = filepath.Join(root, "etc", "resolver")
	systemPaths.macPrefs = filepath.Join(root, "SystemConfiguration", "preferences.plist")
	systemPaths.resolvConf = filepath.Join(root, "etc", "resolv.conf")
	macSetPause = 0
	networkSignature = func() string { return "192.168.0.10/24" }
	f := &fakeMac{t: t, prefs: systemPaths.macPrefs, dns: map[string][]string{}, disabled: map[string]bool{},
		failSet: map[string]int{}, failGet: map[string]bool{}, state: map[string]string{}}
	if err := os.MkdirAll(filepath.Dir(f.prefs), 0o755); err != nil {
		t.Fatal(err)
	}
	f.commit()
	old := command
	t.Cleanup(func() { command = old })
	command = f.command
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return f, newResolverDir(stateDir)
}

// commit rewrites the preferences file the way configd does: a new file
// renamed into place.
func (f *fakeMac) commit() {
	f.gen++
	tmp := f.prefs + "-new"
	if err := os.WriteFile(tmp, []byte(fmt.Sprintf("generation %d %v\n", f.gen, f.dns)), 0o644); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Rename(tmp, f.prefs); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeMac) add(name string, dns ...string) {
	f.order = append(f.order, name)
	f.dns[name] = dns
	f.commit()
}

func (f *fakeMac) remove(name string) {
	f.order = slices.DeleteFunc(f.order, func(s string) bool { return s == name })
	delete(f.dns, name)
	f.commit()
}

func (f *fakeMac) set(name string, dns ...string) {
	f.dns[name] = dns
	f.commit()
}

func (f *fakeMac) count(prefix string) int {
	n := 0
	for _, c := range f.ran {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeMac) command(stdin, name string, args ...string) ([]byte, error) {
	f.ran = append(f.ran, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	gone := func(svc string) ([]byte, error) {
		return []byte(svc + " is not a recognized network service.\n** Error: The parameters were not valid.\n"), errors.New("exit status 4")
	}
	switch {
	case name == scutil && len(args) == 0:
		key := strings.TrimSpace(strings.TrimPrefix(stdin, "show "))
		if out, ok := f.state[key]; ok {
			return []byte(out), nil
		}
		return []byte("  No such key\n"), nil
	case name != networksetup || len(args) == 0:
		f.t.Errorf("unexpected command %s %q", name, args)
		return nil, errors.New("not run")
	case args[0] == "-listallnetworkservices":
		out := "An asterisk (*) denotes that a network service is disabled.\n"
		for _, s := range f.order {
			if f.disabled[s] {
				out += "*"
			}
			out += s + "\n"
		}
		return []byte(out), nil
	case args[0] == "-getdnsservers" && len(args) == 2:
		dns, ok := f.dns[args[1]]
		switch {
		case !ok:
			return gone(args[1])
		case f.failGet[args[1]]:
			return []byte("** Error: The amount of data in the preferences is not valid.\n"), errors.New("exit status 1")
		case len(dns) == 0:
			return []byte("There aren't any DNS Servers set on " + args[1] + ".\n"), nil
		}
		return []byte(strings.Join(dns, "\n") + "\n"), nil
	case args[0] == "-setdnsservers" && len(args) >= 3:
		svc := args[1]
		if _, ok := f.dns[svc]; !ok {
			return gone(svc)
		}
		if n := f.failSet[svc]; n != 0 {
			if n > 0 {
				f.failSet[svc]--
			}
			return []byte("** Error: Unable to commit changes to network database.\n"), errors.New("exit status 1")
		}
		dns := args[2:]
		if len(dns) == 1 && dns[0] == "Empty" {
			dns = nil
		}
		if !slices.Equal(f.dns[svc], dns) {
			f.set(svc, dns...)
		}
		return nil, nil
	}
	f.t.Errorf("unexpected command %s %q", name, args)
	return nil, errors.New("not run")
}

func (f *fakeMac) want(svc string, dns ...string) {
	f.t.Helper()
	if !slices.Equal(f.dns[svc], dns) {
		f.t.Errorf("%s: DNS servers %q, want %q", svc, f.dns[svc], dns)
	}
}

func writeState(t *testing.T, r *resolverDir, services map[string][]string) {
	t.Helper()
	if err := writeMacSaved(r.state, macSaved{Services: services}); err != nil {
		t.Fatal(err)
	}
}

const meshDomain = "subspace.example.net"

// Taking all of the system's DNS and giving it back.
func TestMacTakeAndRestore(t *testing.T) {
	f, r := newFakeMac(t)
	f.add("Wi-Fi")
	f.add("Ethernet", "8.8.8.8", "2001:4860:4860::8888")
	f.add("Bluetooth PAN", "9.9.9.9")
	f.disabled["Bluetooth PAN"] = true

	if err := r.Install("utun7", meshDomain, nil, true); err != nil {
		t.Fatal(err)
	}
	f.want("Wi-Fi", macStub)
	f.want("Ethernet", macStub)
	f.want("Bluetooth PAN", "9.9.9.9") // disabled: left alone
	saved, ok := readMacSaved(r.state)
	if !ok || len(saved.Services) != 2 || len(saved.Services["Wi-Fi"]) != 0 || !slices.Equal(saved.Services["Ethernet"], []string{"8.8.8.8", "2001:4860:4860::8888"}) {
		t.Fatalf("saved state %+v", saved)
	}
	if fi, err := os.Stat(r.state); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", fi, err)
	}
	b, err := os.ReadFile(filepath.Join(r.dir, meshDomain))
	if err != nil || !strings.HasPrefix(string(b), managedMarker) || !strings.Contains(string(b), "nameserver 127.0.0.1\nport 53530\n") {
		t.Fatalf("resolver file %q, %v", b, err)
	}
	if !r.Intact() {
		t.Fatal("not intact right after the takeover")
	}
	for _, c := range f.ran {
		if !strings.HasPrefix(c, "/usr/sbin/networksetup ") {
			t.Fatalf("a tool was run by another path: %q", c)
		}
	}

	// A second takeover (the daemon re-applies) keeps the saved values.
	if err := r.Install("utun7", meshDomain, nil, true); err != nil {
		t.Fatal(err)
	}
	if saved, _ := readMacSaved(r.state); !slices.Equal(saved.Services["Ethernet"], []string{"8.8.8.8", "2001:4860:4860::8888"}) {
		t.Fatalf("saved values overwritten by the stub: %+v", saved)
	}

	// dns upstream off: only the mesh domain comes to the stub again.
	if err := r.Install("utun7", meshDomain, nil, false); err != nil {
		t.Fatal(err)
	}
	f.want("Wi-Fi")
	f.want("Ethernet", "8.8.8.8", "2001:4860:4860::8888")
	if fileExists(r.state) || !fileExists(filepath.Join(r.dir, meshDomain)) || !r.Intact() {
		t.Fatal("after giving the system's DNS back: state file left, resolver file gone, or not intact")
	}

	// Down: nothing of ours is left.
	if err := r.Install("utun7", meshDomain, nil, true); err != nil {
		t.Fatal(err)
	}
	if err := r.Remove(); err != nil {
		t.Fatal(err)
	}
	f.want("Wi-Fi")
	f.want("Ethernet", "8.8.8.8", "2001:4860:4860::8888")
	if fileExists(r.state) || fileExists(filepath.Join(r.dir, meshDomain)) {
		t.Fatal("state or resolver file left after Remove")
	}
}

// The restore that failed in the field (finding #110): the saved state
// names network services that no longer exist. They are dropped, the rest
// is restored, the state file goes, and nothing is run after that.
func TestMacRestoreDropsServicesThatAreGone(t *testing.T) {
	f, r := newFakeMac(t)
	f.add("Wi-Fi", macStub)
	f.add("Ethernet", macStub)
	f.add("Thunderbolt Bridge", "1.1.1.1") // set by hand after the crash
	writeState(t, r, map[string][]string{
		"Wi-Fi":               nil,
		"Ethernet":            {"8.8.8.8"},
		"Thunderbolt Bridge":  nil,
		"USB 10/100/1000 LAN": {"168.126.63.1"},
		"iPhone USB":          nil,
		"Old VPN":             {"10.0.0.1"},
		"Belkin USB-C LAN":    nil,
	})
	if err := restoreDNS("darwin", filepath.Dir(r.state)); err != nil {
		t.Fatalf("restore with services that are gone: %v", err)
	}
	f.want("Wi-Fi")
	f.want("Ethernet", "8.8.8.8")
	f.want("Thunderbolt Bridge", "1.1.1.1") // what was set since stays
	if fileExists(r.state) {
		b, _ := os.ReadFile(r.state)
		t.Fatalf("the state file was not cleared: %s", b)
	}
	// With the state gone the next start and the hook's checks run nothing.
	ran := len(f.ran)
	if err := restoreDNS("darwin", filepath.Dir(r.state)); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		if !r.Intact() {
			t.Fatal("not intact with nothing taken")
		}
	}
	if r.Upstreams() != nil {
		t.Fatal("own resolvers reported with nothing taken")
	}
	if len(f.ran) != ran {
		t.Fatalf("tools still run with nothing to restore: %q", f.ran[ran:])
	}
}

// A commit that fails is tried again, at once and by the next restore; a
// service that was restored is not written a second time.
func TestMacRestoreRetries(t *testing.T) {
	f, r := newFakeMac(t)
	f.add("Wi-Fi", macStub)
	f.add("Ethernet", macStub)
	f.add("USB LAN", macStub)
	writeState(t, r, map[string][]string{"Wi-Fi": nil, "Ethernet": {"8.8.8.8"}, "USB LAN": {"9.9.9.9"}})

	// Two failed commits, then it goes through: one restore is enough.
	f.failSet["Ethernet"] = macSetTries - 1
	// This one keeps failing.
	f.failSet["USB LAN"] = -1
	err := r.Recover()
	if err == nil || !strings.Contains(err.Error(), "USB LAN") || strings.Contains(err.Error(), "Ethernet") {
		t.Fatalf("restore with one service that can't be committed: %v", err)
	}
	f.want("Wi-Fi")
	f.want("Ethernet", "8.8.8.8")
	f.want("USB LAN", macStub)
	if n := f.count("/usr/sbin/networksetup -setdnsservers Ethernet"); n != macSetTries {
		t.Fatalf("Ethernet was set %d times, want %d (two failures and a success)", n, macSetTries)
	}
	saved, ok := readMacSaved(r.state)
	if !ok || len(saved.Services) != 1 || !slices.Equal(saved.Services["USB LAN"], []string{"9.9.9.9"}) {
		t.Fatalf("what is left to restore: %+v", saved)
	}

	// The user changes Wi-Fi meanwhile; the next restore must not undo it.
	f.set("Wi-Fi", "1.1.1.1")
	before := f.count("/usr/sbin/networksetup -setdnsservers Wi-Fi") + f.count("/usr/sbin/networksetup -setdnsservers Ethernet")
	f.failSet["USB LAN"] = 0
	if err := r.Recover(); err != nil {
		t.Fatal(err)
	}
	f.want("USB LAN", "9.9.9.9")
	f.want("Wi-Fi", "1.1.1.1")
	if after := f.count("/usr/sbin/networksetup -setdnsservers Wi-Fi") + f.count("/usr/sbin/networksetup -setdnsservers Ethernet"); after != before {
		t.Fatal("services that were already restored were written again")
	}
	if fileExists(r.state) {
		t.Fatal("state file left after everything was restored")
	}

	// A service that can't even be read stays for later, with its value.
	f.set("Ethernet", macStub)
	writeState(t, r, map[string][]string{"Ethernet": {"8.8.8.8"}})
	f.failGet["Ethernet"] = true
	if err := r.Recover(); err == nil {
		t.Fatal("an unreadable service was dropped without a word")
	}
	if saved, _ := readMacSaved(r.state); !slices.Equal(saved.Services["Ethernet"], []string{"8.8.8.8"}) {
		t.Fatalf("saved value lost: %+v", saved)
	}
}

// A takeover saves before it changes, changes only what it saved, and
// reports what it couldn't change.
func TestMacTakeFailures(t *testing.T) {
	f, r := newFakeMac(t)
	f.add("Wi-Fi", "8.8.8.8")
	f.add("Ethernet", "9.9.9.9")
	f.failSet["Ethernet"] = -1
	err := r.Install("utun7", meshDomain, nil, true)
	if err == nil || !strings.Contains(err.Error(), "Ethernet") {
		t.Fatalf("takeover with a service that can't be set: %v", err)
	}
	f.want("Wi-Fi", macStub)
	f.want("Ethernet", "9.9.9.9")
	if saved, _ := readMacSaved(r.state); !slices.Equal(saved.Services["Wi-Fi"], []string{"8.8.8.8"}) || !slices.Equal(saved.Services["Ethernet"], []string{"9.9.9.9"}) {
		t.Fatalf("saved state %+v", saved)
	}
	// Giving up restores the one that was taken.
	if err := r.Remove(); err != nil {
		t.Fatal(err)
	}
	f.want("Wi-Fi", "8.8.8.8")
	f.want("Ethernet", "9.9.9.9")

	// A service whose settings can't be read: nothing is changed at all.
	f.failGet["Wi-Fi"] = true
	if err := r.Install("utun7", meshDomain, nil, true); err == nil {
		t.Fatal("takeover went ahead without knowing what to restore")
	}
	f.want("Wi-Fi", "8.8.8.8")
	f.want("Ethernet", "9.9.9.9")
}

// A stale resolver file is removed by Recover and RestoreDNS, whatever
// domain it was for; other programs' files stay (finding #64).
func TestRecoverRemovesStaleResolverFiles(t *testing.T) {
	_, r := newFakeMac(t)
	if err := os.MkdirAll(r.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ours := managedMarker + ". Removed when the tunnel goes down.\nnameserver 127.0.0.1\nport 53530\ntimeout 2\n"
	write := func(name, body string) string {
		p := filepath.Join(r.dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stale := write("old-mesh.example.org", ours)
	current := write(meshDomain, ours)
	other := write("ts.net", "# Added by tailscaled\nnameserver 100.100.100.100\n")
	short := write("x.example", "#")
	link := filepath.Join(r.dir, "linked.example")
	target := filepath.Join(t.TempDir(), "elsewhere")
	os.WriteFile(target, []byte(ours), 0o644)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(r.dir, "a-directory"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := restoreDNS("darwin", filepath.Dir(r.state)); err != nil {
		t.Fatal(err)
	}
	if fileExists(stale) || fileExists(current) {
		t.Fatal("a resolver file of ours was left behind")
	}
	if !fileExists(other) || !fileExists(short) || !fileExists(target) {
		t.Fatal("a file that isn't ours was removed")
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatal("a link was removed")
	}

	// Installing for a domain removes the file of an earlier one.
	stale = write("old-mesh.example.org", ours)
	if err := r.Install("utun7", meshDomain, nil, false); err != nil {
		t.Fatal(err)
	}
	if fileExists(stale) || !fileExists(current) || !fileExists(other) {
		t.Fatal("after Install: the earlier domain's file is still there, or the wrong one went")
	}
}

// While all DNS is taken, the tools run when the preferences changed, not
// on a timer (W2): it was one networksetup per saved service every 20 s.
func TestMacIntactRunsToolsOnlyAfterAChange(t *testing.T) {
	f, r := newFakeMac(t)
	f.add("Wi-Fi")
	f.add("Ethernet", "8.8.8.8")
	if err := r.Install("utun7", meshDomain, nil, true); err != nil {
		t.Fatal(err)
	}
	ran := len(f.ran)
	for range 200 {
		if !r.Intact() {
			t.Fatal("not intact")
		}
	}
	if len(f.ran) != ran {
		t.Fatalf("checking an unchanged takeover ran tools: %q", f.ran[ran:])
	}

	// Another program (or the user) sets a service's DNS: seen at the next
	// check, with one look at the services, and remembered.
	f.set("Wi-Fi", "1.1.1.1")
	if r.Intact() {
		t.Fatal("a changed service was not noticed")
	}
	looked := len(f.ran) - ran
	if looked == 0 || looked > 3 {
		t.Fatalf("%d commands for one look at two services", looked)
	}
	ran = len(f.ran)
	for range 50 {
		if r.Intact() {
			t.Fatal("intact again without anything having changed")
		}
	}
	if len(f.ran) != ran {
		t.Fatalf("an unchanged verdict ran tools: %q", f.ran[ran:])
	}
	// The daemon re-applies: only the service that was changed is set.
	sets := f.count(networksetup + " -setdnsservers")
	if err := r.Install("utun7", meshDomain, nil, true); err != nil {
		t.Fatal(err)
	}
	f.want("Wi-Fi", macStub)
	if n := f.count(networksetup+" -setdnsservers") - sets; n != 1 {
		t.Fatalf("re-applying set %d services, want only the changed one", n)
	}
	if !r.Intact() {
		t.Fatal("not intact after re-applying")
	}
	if saved, _ := readMacSaved(r.state); len(saved.Services["Wi-Fi"]) != 0 {
		t.Fatalf("the saved value was replaced by what the other program set: %+v", saved)
	}

	// A service that appears is not taken yet: its queries would go around
	// the stub.
	f.add("USB LAN", "9.9.9.9")
	if r.Intact() {
		t.Fatal("a new network service was not noticed")
	}
	if err := r.Install("utun7", meshDomain, nil, true); err != nil {
		t.Fatal(err)
	}
	f.want("USB LAN", macStub)
	if !r.Intact() {
		t.Fatal("not intact after taking the new service")
	}
	// One that disappears changes nothing.
	f.remove("USB LAN")
	if !r.Intact() {
		t.Fatal("a removed service made the takeover look broken")
	}
	// The resolver file is part of it.
	os.Remove(filepath.Join(r.dir, meshDomain))
	if r.Intact() {
		t.Fatal("a missing resolver file was not noticed")
	}
	if err := r.Install("utun7", meshDomain, nil, true); err != nil || !r.Intact() {
		t.Fatalf("re-applying after the resolver file went: %v", err)
	}
	// Remove restores the service that came and went without an error.
	if err := r.Remove(); err != nil {
		t.Fatal(err)
	}
	f.want("Wi-Fi")
	f.want("Ethernet", "8.8.8.8")
}

// Without a preferences file to go by, the services are looked at every
// 20 s, as before.
func TestMacIntactWithoutPreferencesFile(t *testing.T) {
	f, r := newFakeMac(t)
	f.add("Wi-Fi")
	if err := r.Install("utun7", meshDomain, nil, true); err != nil {
		t.Fatal(err)
	}
	// A path that can't be looked at (its parent is a file).
	r.prefs = filepath.Join(r.state, "preferences.plist")
	ran := len(f.ran)
	for range 20 {
		r.Intact()
	}
	if len(f.ran) != ran {
		t.Fatalf("looked again within 20 s: %q", f.ran[ran:])
	}
	r.mu.Lock()
	r.checkedAt = time.Now().Add(-21 * time.Second)
	r.mu.Unlock()
	if !r.Intact() || len(f.ran) == ran {
		t.Fatal("not looked at after 20 s without a signature")
	}
}

// The system's own resolvers are looked up (scutil) when the network or
// the preferences changed, not every 30 s (W2).
func TestMacUpstreams(t *testing.T) {
	f, r := newFakeMac(t)
	f.add("Wi-Fi", "168.126.63.9") // set by hand before the takeover
	f.state["State:/Network/Global/IPv4"] = "<dictionary> {\n  PrimaryInterface : en0\n  PrimaryService : 0A1B2C3D-0000-1111-2222-333344445555\n  Router : 192.168.0.1\n}\n"
	f.state["State:/Network/Service/0A1B2C3D-0000-1111-2222-333344445555/DNS"] = "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 192.168.0.1\n    1 : 127.0.0.1\n  }\n}\n"
	if r.Upstreams() != nil || f.count(scutil) != 0 {
		t.Fatal("own resolvers looked up although only the mesh domain is taken")
	}
	if err := r.Install("utun7", meshDomain, nil, true); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if ups := r.Upstreams(); len(ups) != 1 || ups[0].String() != "192.168.0.1:53" {
			t.Fatalf("own resolvers %v", ups)
		}
	}
	if n := f.count(scutil); n != 2 {
		t.Fatalf("scutil ran %d times for 100 lookups on one network, want 2 (one lookup)", n)
	}
	// Another network: its DHCP servers, at the first query.
	networkSignature = func() string { return "10.20.30.40/16" }
	f.state["State:/Network/Service/0A1B2C3D-0000-1111-2222-333344445555/DNS"] = "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 10.20.0.1\n  }\n}\n"
	if ups := r.Upstreams(); len(ups) != 1 || ups[0].String() != "10.20.0.1:53" {
		t.Fatalf("own resolvers on the new network: %v", ups)
	}
	if n := f.count(scutil); n != 4 {
		t.Fatalf("scutil ran %d times, want 4", n)
	}
	// Just after a change the answer may not be in yet: it is asked for
	// again after a short while, then left alone.
	r.mu.Lock()
	r.upsAt = time.Now().Add(-upstreamRetry - time.Second)
	r.mu.Unlock()
	r.Upstreams()
	if n := f.count(scutil); n != 6 {
		t.Fatalf("no second lookup shortly after a network change (%d runs)", n)
	}
	r.mu.Lock()
	r.upsMoved, r.upsAt = time.Now().Add(-2*upstreamSettle), time.Now().Add(-upstreamRetry-time.Second)
	r.mu.Unlock()
	r.Upstreams()
	if n := f.count(scutil); n != 6 {
		t.Fatalf("looked up again on a settled network (%d runs)", n)
	}
	r.mu.Lock()
	r.upsAt = time.Now().Add(-upstreamMaxAge - time.Second)
	r.mu.Unlock()
	r.Upstreams()
	if n := f.count(scutil); n != 8 {
		t.Fatalf("an old answer was not refreshed (%d runs)", n)
	}
	// No DHCP servers: what was set by hand before the takeover.
	delete(f.state, "State:/Network/Service/0A1B2C3D-0000-1111-2222-333344445555/DNS")
	networkSignature = func() string { return "172.16.5.5/24" }
	if ups := r.Upstreams(); len(ups) != 1 || ups[0].String() != "168.126.63.9:53" {
		t.Fatalf("own resolvers without DHCP servers: %v", ups)
	}
}

// Changes announces a change to the takeover, so nothing has to poll
// Intact: here another program resets a service's DNS servers.
func TestMacChanges(t *testing.T) {
	f, r := newFakeMac(t)
	f.add("Wi-Fi")
	if err := r.Install("utun7", meshDomain, nil, true); err != nil {
		t.Fatal(err)
	}
	defer r.Remove()
	select {
	case <-r.Changes():
		t.Fatal("the hook's own installation was announced as a change")
	case <-time.After(4 * watchSettle):
	}
	f.set("Wi-Fi", "1.1.1.1")
	select {
	case <-r.Changes():
	case <-time.After(5 * time.Second):
		t.Fatal("a changed network service was not announced")
	}
	if r.Intact() {
		t.Fatal("announced, but still intact")
	}
	// And the resolver file going.
	if err := r.Install("utun7", meshDomain, nil, true); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(r.dir, meshDomain))
	select {
	case <-r.Changes():
	case <-time.After(5 * time.Second):
		t.Fatal("a removed resolver file was not announced")
	}
}

// What the DNS watchdog does when its daemon died with the system's DNS
// taken (finding #64): the resolver files and the network services' DNS
// servers go back, and the system's resolver cache is flushed, since it may
// hold answers from whoever listened meanwhile. With nothing of ours left
// (the daemon put it back itself) nothing is run.
func TestWatchdogRestoreAfterDaemon(t *testing.T) {
	f, r := newFakeMac(t)
	f.add("Wi-Fi")
	f.add("Ethernet", "8.8.8.8")
	if err := r.Install("utun7", meshDomain, nil, true); err != nil {
		t.Fatal(err)
	}
	var flushed []string
	fake := command
	command = func(stdin, name string, args ...string) ([]byte, error) {
		if name == "/usr/bin/dscacheutil" || name == "/usr/bin/killall" {
			flushed = append(flushed, strings.TrimSpace(name+" "+strings.Join(args, " ")))
			return nil, nil
		}
		if name == "/sbin/pfctl" { // the anchor holds no exit rules (dropStaleExitGuard)
			return nil, nil
		}
		return fake(stdin, name, args...)
	}
	stateDir := filepath.Dir(r.state)
	if err := restoreAfterDaemon("darwin", stateDir); err != nil {
		t.Fatal(err)
	}
	f.want("Wi-Fi")
	f.want("Ethernet", "8.8.8.8")
	if fileExists(r.state) || fileExists(filepath.Join(r.dir, meshDomain)) {
		t.Fatal("state or resolver file left after the watchdog's restore")
	}
	if !slices.Equal(flushed, []string{"/usr/bin/dscacheutil -flushcache", "/usr/bin/killall -HUP mDNSResponder"}) {
		t.Fatalf("cache flush: ran %q", flushed)
	}

	flushed, f.ran = nil, nil
	if err := restoreAfterDaemon("darwin", stateDir); err != nil {
		t.Fatal(err)
	}
	if len(flushed) != 0 || len(f.ran) != 0 {
		t.Fatalf("with nothing to restore, ran %q and %q", f.ran, flushed)
	}
}

// A daemon that died while an exit node carried its traffic leaves the pf
// rules that keep traffic in its tunnel; with the tunnel gone they would
// drop everything the Mac sends to the internet. The watchdog empties the
// anchor then, and leaves alone rules whose tunnel is there (a daemon that
// is running again) and an anchor without them.
func TestWatchdogDropsAStaleExitGuard(t *testing.T) {
	old := command
	t.Cleanup(func() { command = old })
	const guard = "block drop in quick on ! utun7 inet from any to 10.96.0.5\npass out quick on lo0 all no state\nblock drop out quick on ! utun7 all\n"
	for name, c := range map[string]struct {
		anchor string
		tunnel bool
		flush  bool
	}{
		"the tunnel is gone":      {guard, false, true},
		"the tunnel is there":     {guard, true, false},
		"only the address guard":  {"block drop in quick on ! utun7 inet from any to 10.96.0.5\n", false, false},
		"an empty anchor":         {"", false, false},
		"another tunnel's number": {strings.ReplaceAll(guard, "utun7", "utun12"), false, true},
	} {
		var ran []string
		command = func(_, name string, args ...string) ([]byte, error) {
			line := name + " " + strings.Join(args, " ")
			ran = append(ran, line)
			switch {
			case line == "/sbin/pfctl -a "+ExitGuardAnchor+" -s rules":
				return []byte(c.anchor), nil
			case name == "/sbin/ifconfig" && !c.tunnel:
				return []byte("ifconfig: interface does not exist"), errors.New("exit status 1")
			}
			return nil, nil
		}
		dropStaleExitGuard()
		if got := slices.Contains(ran, "/sbin/pfctl -a "+ExitGuardAnchor+" -F rules"); got != c.flush {
			t.Errorf("%s: emptied the anchor %v, want %v (ran %q)", name, got, c.flush, ran)
		}
	}
}
