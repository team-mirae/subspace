// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// What DropSessions is for besides ending sessions, against the running
// kernel (testdata/docker.sh): the kernel refuses a peer whose clock was
// ahead when it took its last initiation, doesn't count what it refuses as
// received, and takes the peer again once the sessions were dropped. (Which
// is what client/daemon goes by: silent.go.)
func TestRootDropSessionsForgetsTheTimestamp(t *testing.T) {
	if os.Getenv("DATAPATH_ROOT") != "1" {
		t.Skip("set DATAPATH_ROOT=1 to run against the kernel (needs root)")
	}
	ours, _ := wireguard.GeneratePrivateKey(nil)
	theirs, _ := wireguard.GeneratePrivateKey(nil)
	dp, err := Open(Options{Interface: "dpdrop0", Port: 41898, Private: ours, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	defer dp.Close()
	if dp.Kind() != "kernel" {
		t.Fatalf("%s datapath", dp.Kind())
	}
	if err := dp.SetAddress(netip.MustParseAddr("10.97.0.1")); err != nil {
		t.Fatal(err)
	}
	psk := wireguard.PresharedKey{1}
	peer := theirs.Public()
	if err := dp.SetPeers([]Peer{{PublicKey: peer, PSK: psk, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.97.0.2/32")}}}); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41898})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	l, err := wireguard.NewLocal(theirs)
	if err != nil {
		t.Fatal(err)
	}
	// initiate has the peer start (so it has forgotten what it sent) with a
	// clock that is off, and reports whether the kernel answered.
	index := uint32(0)
	initiate := func(off time.Duration) bool {
		t.Helper()
		time.Sleep(2 * wireguard.HandshakeInitiationRate)
		index++
		l.Date = func() time.Time { return time.Now().Add(off) }
		p := l.NewPeer(ours.Public())
		p.SetPresharedKey(psk)
		msg, err := p.CreateInitiation(index)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 2048)
		n, err := c.Read(b)
		if err != nil {
			return false
		}
		if _, err := p.ConsumeResponse(b[:n]); err != nil {
			t.Fatalf("the kernel's answer: %v", err)
		}
		return true
	}
	received := func() uint64 { return dp.Stats()[peer].RxBytes }
	if !initiate(24 * time.Hour) {
		t.Fatal("no answer to the first initiation")
	}
	before := received()
	if before == 0 {
		t.Fatal("the kernel took an initiation and counts nothing received")
	}
	for range 3 {
		if initiate(0) {
			t.Fatal("the kernel took an initiation older than the last: it needs no dropping")
		}
	}
	if got := received(); got != before {
		t.Fatalf("refused initiations count as received: %d bytes, then %d", before, got)
	}
	if err := dp.DropSessions(peer); err != nil {
		t.Fatal(err)
	}
	if got := received(); got != 0 {
		t.Fatalf("%d bytes received from a peer that was just configured again", got)
	}
	if !initiate(0) {
		t.Fatal("still refused after DropSessions")
	}
}
