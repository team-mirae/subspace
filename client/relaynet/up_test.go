// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
)

// Up is told when a relay took a registration while the node had none there,
// and the relay can be sent through by then. A registration that follows one
// without a break is nothing new.
func TestUpWhenARelayIsThere(t *testing.T) {
	ca := newTestCA(t)
	fr := startTestRelay(t, ca, true)
	m := newTestManager(t, ca)
	m.pace.minReregister, m.pace.firstBackoff = 20*time.Millisecond, 20*time.Millisecond
	dst := Key{1}
	ups := make(chan []string, 8)
	m.cfg.Up = func() { ups <- m.Usable(dst) }
	told := func(what string) {
		t.Helper()
		select {
		case us := <-ups:
			if !slices.Equal(us, []string{"r"}) {
				t.Fatalf("%s: usable %v when Up was told", what, us)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: Up was not told", what)
		}
	}
	m.Update([]api.Relay{fr.info("r")}, tickets("", time.Now(), time.Now().Add(time.Hour), dst))
	told("first registration")

	m.Reregister()
	waitFor(t, "another registration", func() bool { return len(fr.registrations()) == 2 })
	time.Sleep(100 * time.Millisecond)
	if len(ups) != 0 {
		t.Fatal("Up was told of a registration that followed another")
	}

	fr.mu.Lock()
	fr.cur.Close()
	fr.mu.Unlock()
	told("a registration after the connection was lost")
}

// A relay that had no registration of a peer has one again when it delivers
// something from it, and can be sent through at once. That the node may not
// send to the peer doesn't end with that.
func TestPeerIsBackWhenItIsHeard(t *testing.T) {
	peer := Key{1}
	m, r, addr, key, _ := relayFrames(t, func(k Key) bool { return k == peer })
	m.cfg.SendUDP = func([]byte, netip.AddrPort) error { return nil }
	r.udpOK = time.Now()
	ctr := uint64(0)
	answered := func(code byte) {
		t.Helper()
		if err := m.Send("r", peer, relayproto.ChannelWG, []byte("x")); err != nil {
			t.Fatal(err)
		}
		ctr++
		m.HandleUDP(relayproto.Status(key, ctr, code, peer, time.Time{}), addr)
		if us := m.Usable(peer); len(us) != 0 {
			t.Fatalf("status %d: still usable: %v", code, us)
		}
	}
	delivers := func() {
		ctr++
		m.HandleUDP(relayproto.Deliver(key, ctr, peer, relayproto.ChannelWG, []byte("x")), addr)
	}
	answered(relayproto.StatusNotRegistered)
	delivers()
	if len(m.Usable(peer)) != 1 {
		t.Fatal("the relay delivered something from the peer, and is still held not to have it")
	}
	answered(relayproto.StatusDenied)
	delivers()
	if len(m.Usable(peer)) != 0 {
		t.Fatal("something from the peer ended a refusal to send to it")
	}
}
