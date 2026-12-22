// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/client/sshd"
)

var (
	prettyNow = time.Date(2026, 11, 24, 18, 0, 0, 0, time.Local)
	plainLook = look{utf8: true}
	sgr       = regexp.MustCompile("\x1b\\[[0-9;]*m")
)

func prettyStatus() daemon.Status {
	at := func(d time.Duration) time.Time { return prettyNow.Add(-d) }
	return daemon.Status{
		Enrolled: true, Up: true, Running: true,
		FQDN: "mini.core.mesh.example", Tranche: "core", Owner: "alice", MeshIP: "10.96.0.5",
		Datapath: "userspace", Interface: "utun0", Port: 41820, PublicAddr: "203.0.113.64",
		MapVersion: 42, MapLease: prettyNow.Add(3 * time.Hour),
		CertExpires: prettyNow.Add(3*24*time.Hour + time.Hour), KeyExpires: prettyNow.Add(176*24*time.Hour + time.Hour),
		SSHServer:   sshd.Info{State: "running", Port: 41822, Binary: "/usr/sbin/sshd", CertUntil: prettyNow.Add(26*24*time.Hour + time.Hour)},
		DNSAll:      true,
		DNSFallback: []string{"8.8.8.8:53", "1.1.1.1:5353"},
		DNSOwn:      []string{"192.0.2.53:53"},
		Relays: []relaynet.RelayState{
			{Name: "aws", Priority: 0, Registered: true, UDP: true, RTT: 4 * time.Millisecond, Mapped: "203.0.113.64:41820"},
			{Name: "cafe24", Priority: 10, Registered: true, UDP: true, RTT: 12 * time.Millisecond, Mapped: "203.0.113.64:41820"},
		},
		NAT: "endpoint-independent", Mapped: []string{"203.0.113.64:41820"},
		Peers: []daemon.PeerInfo{
			{Name: "edge", Tranche: "edge", MeshIP: "10.98.0.1", MayOpen: true, Ports: "tcp/*,udp/*", Path: "punched",
				Endpoint: "203.0.113.144:41820", LastHandshake: at(77 * time.Second), PQEstablished: at(77 * time.Second), RxBytes: 44160, TxBytes: 51904},
			{Name: "thinkpad", Tranche: "core", MeshIP: "10.96.0.2", MayOpen: true, Ports: "tcp/*,udp/*", Path: "none", Endpoint: "relay"},
			{Name: "mw1", Tranche: "gate", MeshIP: "10.99.0.1", MayOpen: true, Ports: "tcp/*,udp/*", Path: "direct",
				Endpoint: "198.51.100.122:41820", LastHandshake: at(46 * time.Second), PQEstablished: at(46 * time.Second), RxBytes: 16678780, TxBytes: 626176},
			{Name: "air", Tranche: "core", MeshIP: "10.96.0.4", MayOpen: true, Ports: "tcp/*,udp/*", Path: "none", Endpoint: "relay",
				LastHandshake: at(28 * time.Hour), PQFailed: true, RxBytes: 3048128, TxBytes: 512},
		},
	}
}

func render(f func(*bytes.Buffer)) string {
	var b bytes.Buffer
	f(&b)
	return b.String()
}

func diff(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestWriteStatus(t *testing.T) {
	got := render(func(b *bytes.Buffer) { writeStatus(b, prettyStatus(), plainLook, prettyNow) })
	diff(t, got, `● mini.core.mesh.example  10.96.0.5

  tranche  core · owner alice
  tunnel   up · userspace on utun0 · port 41820
  public   203.0.113.64 · seen by coordinator, relay aws, relay cafe24
  map      v42 · lease until 21:00 (3h left)
  cert     until 2026-11-27 (3d left)
  keys     until 2027-05-19 (176d left)
  peers    2 of 4 live
  ssh      /usr/sbin/sshd · port 41822 · host cert until 2026-12-20 (26d left)
  dns      mesh stub for all queries
           then 8.8.8.8, 1.1.1.1:5353
           then this system's own: 192.0.2.53
`)
}

func TestWriteStatusOtherStates(t *testing.T) {
	st := prettyStatus()
	for _, c := range []struct {
		name string
		edit func(*daemon.Status)
		want string
	}{
		{"not enrolled", func(s *daemon.Status) { s.Enrolled = false },
			"○ not enrolled\n  enroll with subspace up --server URL --tranche NAME\n"},
		{"tunnel down", func(s *daemon.Status) { s.Running = false; s.Error = "boom" },
			"○ mini.core.mesh.example  tunnel down\n  start it with subspace up\n✗ error boom\n"},
	} {
		s := st
		c.edit(&s)
		diff(t, render(func(b *bytes.Buffer) { writeStatus(b, s, plainLook, prettyNow) }), c.want)
	}

	s := st
	s.Quarantined = true
	s.MapLease = prettyNow.Add(-12 * time.Minute) // expired
	s.KeyExpires = prettyNow.Add(30 * time.Hour)  // tomorrow: hours, not days
	s.SSHServer = sshd.Info{State: "off"}
	s.DNSAll = false
	got := render(func(b *bytes.Buffer) { writeStatus(b, s, look{}, prettyNow) }) // ASCII
	diff(t, got, `x mini.core.mesh.example  10.96.0.5  QUARANTINED
  only the coordinator is reachable

  tranche  core, owner alice
  tunnel   up, userspace on utun0, port 41820
  public   203.0.113.64, seen by coordinator, relay aws, relay cafe24
  map      v42, lease until 2026-11-24 17:48 (expired 12m ago)
  cert     until 2026-11-27 (3d left)
  keys     until 2026-11-26 (30h left)
  peers    2 of 4 live
  ssh      off, turn it on with subspace ssh server on
`)

	// A peer left out because its keys changed is named, in the words the
	// operator is told to look for (docs/operations.md).
	s = st
	s.KeyChanges = []string{"db", "web"}
	got = render(func(b *bytes.Buffer) { writeStatus(b, s, look{}, prettyNow) })
	if !strings.Contains(got, "\n  warning  x LEFT OUT (keys changed): db, web\n") {
		t.Errorf("status doesn't name the peers whose keys changed:\n%s", got)
	}
}

func TestWritePeers(t *testing.T) {
	st := prettyStatus()
	got := render(func(b *bytes.Buffer) { writePeers(b, st, plainLook, prettyNow) })
	// Live first and newest on top, then idle, then never seen.
	diff(t, got, `  PEER           ADDRESS    PATH     ENDPOINT              SEEN   PQ PSK            RX    TX
● mw1.gate       10.99.0.1  direct   198.51.100.122:41820  46s    46s            15.9M  612K
● edge.edge      10.98.0.1  punched  203.0.113.144:41820   1m     1m               43K   51K
○ air.core       10.96.0.4  none     relay                 28h    failed closed   2.9M  512B
○ thinkpad.core  10.96.0.2  none     relay                 never  never              0     0

public  203.0.113.64 · seen by coordinator, relay aws, relay cafe24
relays  ● aws     4ms · priority 0
        ● cafe24  12ms · priority 10
nat     endpoint-independent · mapped 203.0.113.64:41820
access  you may open tcp/*,udp/* on every peer
`)

	// Color changes no column: stripped of SGR it is the same text.
	colored := render(func(b *bytes.Buffer) { writePeers(b, st, look{color: true, utf8: true}, prettyNow) })
	if !strings.Contains(colored, "\x1b[32mdirect\x1b[0m") || !strings.Contains(colored, "\x1b[31mfailed closed\x1b[0m") {
		t.Errorf("missing role colors:\n%q", colored)
	}
	diff(t, sgr.ReplaceAllString(colored, ""), got)
	cs := render(func(b *bytes.Buffer) { writeStatus(b, st, look{color: true, utf8: true}, prettyNow) })
	diff(t, sgr.ReplaceAllString(cs, ""), render(func(b *bytes.Buffer) { writeStatus(b, st, plainLook, prettyNow) }))
}

func TestWritePeersDiffering(t *testing.T) {
	st := prettyStatus()
	st.Peers = st.Peers[:2]
	st.Peers[1].MayOpen = false
	st.Peers[0].Path, st.Peers[0].Relay = "relay", "aws"
	st.NAT, st.Mapped = "", nil
	st.Relays = []relaynet.RelayState{
		{Name: "aws", Registered: true, RTT: 4 * time.Millisecond},
		{Name: "b", Priority: 5, Error: "dial: refused"},
		{Name: "c", Priority: 9, Registered: true, UDP: true, ExhaustedUntil: time.Date(2026, 11, 25, 9, 0, 0, 0, time.Local)},
	}
	got := render(func(b *bytes.Buffer) { writePeers(b, st, look{}, prettyNow) })
	diff(t, got, `  PEER           ADDRESS    YOU MAY OPEN  PATH       ENDPOINT             SEEN   PQ PSK   RX   TX
* edge.edge      10.98.0.1  tcp/*,udp/*   relay:aws  203.0.113.144:41820  1m     1m      43K  51K
- thinkpad.core  10.96.0.2  replies only  none       relay                never  never     0    0

public  203.0.113.64, seen by coordinator
relays  * aws  TLS only, 4ms, priority 0
        x b    not registered: dial: refused, priority 5
        - c    daily cap reached, resumes 2026-11-25 09:00:00, priority 9
`)

	st.Peers, st.Relays = nil, nil
	diff(t, render(func(b *bytes.Buffer) { writePeers(b, st, look{}, prettyNow) }), "no peers\n\npublic  203.0.113.64, seen by coordinator\n")
	// A tunnel that is down has no peers and is seen nowhere.
	st.Running = false
	diff(t, render(func(b *bytes.Buffer) { writePeers(b, st, look{}, prettyNow) }), "no peers\n")
}

func TestShortDurHumanBytes(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "0s", 46 * time.Second: "46s", 77 * time.Second: "1m", 117 * time.Second: "2m", 59*time.Minute + 40*time.Second: "1h",
		27*time.Hour + 56*time.Minute: "28h", 47*time.Hour + 40*time.Minute: "2d", 176*24*time.Hour + time.Hour: "176d", -time.Second: "0s",
	} {
		if got := shortDur(d); got != want {
			t.Errorf("shortDur(%v) = %q, want %q", d, got, want)
		}
	}
	for n, want := range map[uint64]string{
		0: "0", 512: "512B", 1024: "1K", 44160: "43K", 626176: "612K", 1023 * 1024: "1.0M", 16678780: "15.9M", 5 << 30: "5.0G", 3 << 40: "3.0T",
	} {
		if got := humanBytes(n); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestTerminalLook(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, ok := terminalLook(w, func(string) string { return "" }); ok {
		t.Error("a pipe is not a terminal")
	}
	dev, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0) // a character device, as a terminal is
	if err != nil {
		t.Skip(err)
	}
	defer dev.Close()
	env := func(kv ...string) func(string) string {
		return func(k string) string {
			for i := 0; i < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}
	for _, c := range []struct {
		env  func(string) string
		want look
	}{
		{env("LANG", "en_US.UTF-8"), look{color: true, utf8: true}},
		{env("LANG", "ko_KR.utf8", "NO_COLOR", "1"), look{utf8: true}},
		{env("LANG", "en_US.UTF-8", "TERM", "dumb"), look{utf8: true}},
		{env("LANG", "en_US.UTF-8", "LC_ALL", "C"), look{color: true}},
		{env(), look{color: true}},
	} {
		got, ok := terminalLook(dev, c.env)
		if !ok || got != c.want {
			t.Errorf("terminalLook = %+v, %v; want %+v", got, ok, c.want)
		}
	}
}
