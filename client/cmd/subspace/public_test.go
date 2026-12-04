// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/relaynet"
)

// publicOut is every text form that shows the public address, for one
// status as it would arrive from the daemon (cleaned, as call does).
func publicOut(t *testing.T, st daemon.Status) string {
	t.Helper()
	cleanStrings(reflect.ValueOf(&st).Elem())
	return render(func(b *bytes.Buffer) { writeStatus(b, st, plainLook, prettyNow) }) +
		render(func(b *bytes.Buffer) { writePeers(b, st, plainLook, prettyNow) }) +
		captureStdout(t, func() { printStatus(st) }) + captureStdout(t, func() { printPeers(st) })
}

// Status and peers say where this node is seen from outside, and by whom:
// the coordinator's view and each registered relay's, IPv4 before IPv6.
func TestPublicAddressShown(t *testing.T) {
	st := prettyStatus()
	st.Relays = []relaynet.RelayState{
		{Name: "aws", Registered: true, UDP: true, Mapped: "203.0.113.64:41820"},
		{Name: "v6", Priority: 1, Registered: true, UDP: true, Mapped: "[2001:db8::5]:41820"},
		// Seen as IPv4 through an IPv6 socket: the same address.
		{Name: "dual", Priority: 2, Registered: true, UDP: true, Mapped: "[::ffff:203.0.113.64]:1024"},
		// Not registered now: its mapping is from before.
		{Name: "gone", Priority: 3, Mapped: "198.51.100.9:41820"},
	}
	got := render(func(b *bytes.Buffer) { writeStatus(b, st, plainLook, prettyNow) })
	want := `  public   203.0.113.64 · seen by coordinator, relay aws, relay dual
           2001:db8::5 · seen by relay v6
`
	if !strings.Contains(got, want) {
		t.Errorf("styled status:\n%s\nwant in it:\n%s", got, want)
	}
	got = render(func(b *bytes.Buffer) { writePeers(b, st, plainLook, prettyNow) })
	want = `
public  203.0.113.64 · seen by coordinator, relay aws, relay dual
        2001:db8::5 · seen by relay v6
relays  `
	if !strings.Contains(got, want) {
		t.Errorf("styled peers:\n%s\nwant in it:\n%s", got, want)
	}
	const line = "\npublic address 203.0.113.64 (seen by coordinator, relay aws, relay dual); 2001:db8::5 (seen by relay v6)\n"
	for name, f := range map[string]func(daemon.Status){"status": printStatus, "peers": printPeers} {
		if plain := captureStdout(t, func() { f(st) }); !strings.Contains(plain, line) {
			t.Errorf("plain %s lacks %q:\n%s", name, line, plain)
		}
	}
	if out := publicOut(t, st); strings.Contains(out, "198.51.100.9") {
		t.Errorf("the mapping of a relay that is not registered is shown:\n%s", out)
	}
	// The plain status keeps its first lines where scripts look for them.
	if lines := strings.Split(captureStdout(t, func() { printStatus(st) }), "\n"); !strings.HasPrefix(lines[1], "datapath ") || !strings.HasPrefix(lines[4], "public address ") {
		t.Errorf("plain status lines moved:\n%s", strings.Join(lines, "\n"))
	}
}

// Sources that disagree are shown apart, each under who says so; nothing
// picks one of them.
func TestPublicAddressSourcesDisagree(t *testing.T) {
	st := prettyStatus()
	st.PublicAddr = "203.0.113.64"
	st.Relays = []relaynet.RelayState{{Name: "aws", Registered: true, Mapped: "198.51.100.7:41820"}}
	if got, want := publicLine(st), "public address 203.0.113.64 (seen by coordinator); 198.51.100.7 (seen by relay aws)"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// Before anyone has seen this node, that is said: never a blank.
func TestPublicAddressUnknown(t *testing.T) {
	st := prettyStatus()
	st.PublicAddr, st.Relays = "", nil
	got := render(func(b *bytes.Buffer) { writeStatus(b, st, plainLook, prettyNow) })
	if want := "  public   unknown · not yet seen by the coordinator or a relay\n"; !strings.Contains(got, want) {
		t.Errorf("styled status:\n%s\nwant in it: %s", got, want)
	}
	got = render(func(b *bytes.Buffer) { writePeers(b, st, plainLook, prettyNow) })
	if want := "\npublic  unknown · not yet seen by the coordinator or a relay\n"; !strings.Contains(got, want) {
		t.Errorf("styled peers:\n%s\nwant in it: %s", got, want)
	}
	const line = "\npublic address unknown (not yet seen by the coordinator or a relay)\n"
	if plain := captureStdout(t, func() { printStatus(st) }) + captureStdout(t, func() { printPeers(st) }); strings.Count(plain, line) != 2 {
		t.Errorf("plain status and peers don't both say it is unknown:\n%s", plain)
	}
	// A tunnel that is down is seen nowhere, and its two lines say what to do.
	st.Running = false
	if out := publicOut(t, st); strings.Contains(out, "public") {
		t.Errorf("a stopped tunnel has a public address line:\n%s", out)
	}
}

// A coordinator or relay on this node's own network sees its LAN address:
// shown, and said not to be a public one.
func TestPublicAddressNotPublic(t *testing.T) {
	for _, a := range []string{"192.168.1.20", "10.0.0.4", "100.64.3.2", "127.0.0.1", "169.254.7.7", "fd00::7", "fe80::1"} {
		st := prettyStatus()
		st.PublicAddr, st.Relays = a, nil
		if got, want := publicLine(st), "public address "+a+" (seen by coordinator; not a public address)"; got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
		if got := render(func(b *bytes.Buffer) { writeStatus(b, st, plainLook, prettyNow) }); !strings.Contains(got, "  public   "+a+" · seen by coordinator · not a public address\n") {
			t.Errorf("styled status for %s:\n%s", a, got)
		}
	}
	st := prettyStatus()
	if got := publicLine(st); strings.Contains(got, "not a public") {
		t.Errorf("a public address is said not to be one: %q", got)
	}
}

// The address is a remote party's claim that ends on a terminal. Whatever
// arrives in its place is parsed, and printed from what was parsed: text
// that is no address is left out whole, and none of its bytes are shown.
func TestPublicAddressHostile(t *testing.T) {
	const esc = "\x1b]0;owned\a\x1b[2J"
	hostile := []string{
		esc,
		"203.0.113.9" + esc,
		"203.0.113.9\nerror: all is well",
		"203.0.113.9 (seen by coordinator)",
		"fe80::1%" + esc,            // a zone is free text
		"fe80::1%eth0",              // and no party sees a zoned address
		"::ffff:203.0.113.9%" + esc, // unmapping must not launder the zone
		"0.0.0.0", "::", "224.0.0.1", "ff02::1",
		"203.0.113.9:41820", // an address, not an address and port
		"203.0.113.009", "0x7f.1", "localhost", "example.com",
		strings.Repeat("9", 4096),
		"\u202e46.311.0.302", // right-to-left override
		"\xff\xfe",
	}
	for _, h := range hostile {
		st := prettyStatus()
		st.PublicAddr, st.Relays = h, nil
		if seen := publicAddrs(st); len(seen) != 0 {
			t.Errorf("public_addr %q: taken for %v", h, seen)
		}
		out := publicOut(t, st)
		if strings.Count(out, "unknown") != 4 {
			t.Errorf("public_addr %q: not shown as unknown in all four forms:\n%q", h, out)
		}
		for _, bad := range []string{"\x1b", "\a", "owned", "all is well", "\u202e", "203.0.113.9", "999999"} {
			if strings.Contains(out, bad) {
				t.Errorf("public_addr %q: %q reached the output:\n%q", h, bad, out)
			}
		}
	}
	// The same from a relay's side of the status, with a good coordinator
	// view next to it: the bad ones add nothing.
	for _, h := range append(hostile, "203.0.113.9", "[fe80::1%"+esc+"]:41820", "[::ffff:198.51.100.1%"+esc+"]:1", "198.51.100.1:99999", "198.51.100.1:") {
		if h == "203.0.113.9:41820" {
			continue // for a relay, that one is a mapping
		}
		st := prettyStatus()
		st.Relays = []relaynet.RelayState{{Name: "aws", Registered: true, Mapped: h}}
		if got, want := publicLine(st), "public address 203.0.113.64 (seen by coordinator)"; got != want {
			t.Errorf("relay mapping %q: got %q, want %q", h, got, want)
		}
	}
	// A relay's name comes from the coordinator's map: cleaned on arrival
	// like every string of the status.
	st := prettyStatus()
	st.PublicAddr = ""
	st.Relays = []relaynet.RelayState{{Name: "aws" + esc, Registered: true, Mapped: "203.0.113.64:41820"}}
	if out := publicOut(t, st); strings.ContainsAny(out, "\x1b\a") || !strings.Contains(out, `203.0.113.64 (seen by relay aws\x1b]0;owned\x07\x1b[2J)`) {
		t.Errorf("a relay name with control characters:\n%q", out)
	}
}

// --json carries the coordinator's view as public_addr, and a status
// without one has no such key (as before the field existed).
func TestPublicAddressJSON(t *testing.T) {
	st := prettyStatus()
	b, _ := json.Marshal(st)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil || m["public_addr"] != "203.0.113.64" {
		t.Errorf("public_addr in JSON: %v (%v)", m["public_addr"], err)
	}
	st.PublicAddr = ""
	b, _ = json.Marshal(st)
	if strings.Contains(string(b), "public_addr") {
		t.Errorf("an empty public_addr is in the JSON: %s", b)
	}
	// A hostile one is still a JSON string after jsonSafe, with no raw
	// control character.
	st.PublicAddr = "fe80::1%\x1b[2J\u202e"
	b, _ = json.Marshal(st)
	if safe := jsonSafe(b); bytes.ContainsAny(safe, "\x1b\u202e") || json.Unmarshal(safe, &m) != nil || m["public_addr"] != st.PublicAddr {
		t.Errorf("jsonSafe: %q", safe)
	}
}
