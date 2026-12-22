// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
)

// The relay chosen for a frame is the one that taking the first entry of
// Usable that isn't passed over gives, whatever state the relays are in.
func TestChooseIsTheFirstUsable(t *testing.T) {
	r := rand.New(rand.NewPCG(4, 12))
	var dst, other Key
	dst[0], other[0] = 1, 2
	some := func(d ...time.Duration) time.Duration { return d[r.IntN(len(d))] }
	chosen, passedOver, none := 0, 0, 0
	for round := range 20000 {
		now := time.Now()
		m := managerWith(t)
		if r.IntN(3) > 0 {
			m.tranches = map[Key]string{dst: []string{"core", "edge"}[r.IntN(2)]}
		}
		pp := &pathPeer{avoid: map[string]relayMark{}}
		for i := range r.IntN(6) {
			n := fmt.Sprintf("r%d", i)
			rl := &relay{m: m, name: n, prio: uint32(r.IntN(2) * 10), rtt: some(0, time.Millisecond, 2*time.Millisecond),
				unreachable: map[Key]time.Time{}, sentTo: map[Key]time.Time{}, heard: map[Key]time.Time{}}
			if r.IntN(8) > 0 {
				rl.registered = now
			}
			rl.exhaustedUntil = now.Add(some(-time.Hour, -time.Hour, -time.Hour, time.Hour))
			rl.stalledUntil = now.Add(some(-time.Hour, -time.Hour, time.Hour))
			rl.serves = [][]string{nil, nil, {"core"}, {"core", "edge"}}[r.IntN(4)]
			switch r.IntN(4) {
			case 0:
				rl.unreachable[dst] = now.Add(some(-time.Second, time.Hour))
			case 1:
				rl.unreachable[other] = now.Add(time.Hour)
			}
			switch r.IntN(4) { // tickets that were read name dst or don't
			case 0:
				rl.reg = bundle{ok: true, dsts: map[Key]struct{}{other: {}}}
			case 1:
				rl.reg = bundle{ok: true, dsts: map[Key]struct{}{other: {}, dst: {}}}
			}
			m.relays[n] = rl
			if r.IntN(3) == 0 {
				pp.avoid[n] = relayMark{until: now.Add(some(-time.Minute, time.Hour))}
			}
		}
		want := ""
		us := m.Usable(dst)
		if len(us) > 0 {
			want = us[0]
			if n := pp.pick(us, now); n != "" {
				want = n
			}
		}
		got, ok := m.choose(dst, pp.avoid, now)
		if got != want || ok != (len(us) > 0) {
			t.Fatalf("round %d: chose %q (%v) of the usable %v, passed over %v; want %q", round, got, ok, us, pp.avoid, want)
		}
		switch {
		case !ok:
			none++
		case got != us[0]:
			passedOver++
		default:
			chosen++
		}
	}
	if chosen < 1000 || passedOver < 500 || none < 500 {
		t.Fatalf("%d first ones chosen, %d later ones, %d times none: the rounds don't cover them", chosen, passedOver, none)
	}
}

// A relay that may no longer carry a peer's traffic carries not one frame
// more: the choice for a frame goes by the relays as they are then. In
// turn: tickets that don't name the peer, a tranche it doesn't serve, its
// cap, a hang-up, and a map without it.
func TestRevokedRelayCarriesNothingMore(t *testing.T) {
	for _, tc := range []struct {
		name   string
		revoke func(m *Manager, r *relay, peer Key)
	}{
		{"tickets", func(m *Manager, r *relay, _ Key) {
			r.mu.Lock()
			r.reg = bundle{ok: true, dsts: map[Key]struct{}{}}
			r.mu.Unlock()
		}},
		{"tranche", func(m *Manager, r *relay, peer Key) {
			r.mu.Lock()
			r.serves = []string{"core"}
			r.mu.Unlock()
			m.SetPeerTranches(map[Key]string{peer: "edge"})
		}},
		{"cap", func(m *Manager, r *relay, _ Key) {
			r.status(relayproto.StatusLimitReached, Key{}, time.Now().Add(time.Hour), time.Now())
		}},
		{"hang-up", func(m *Manager, r *relay, _ Key) {
			r.mu.Lock()
			r.registered = time.Time{}
			r.mu.Unlock()
		}},
		{"map", func(m *Manager, r *relay, _ Key) { m.UpdateTickets([]api.Relay{}, nil, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, m, p, peer, sent := benchRelayed(t)
			delete(m.relays, "cafe24")
			r := m.relays["aws"]
			r.cancel = func() {}
			virt := p.Virtual(peer, VirtualWGPort)
			for range 3 {
				if _, err := s.WriteToUDPAddrPort(make([]byte, 100), virt); err != nil {
					t.Fatal(err)
				}
			}
			if *sent != 3 {
				t.Fatalf("%d of 3 frames went to the relay", *sent)
			}
			tc.revoke(m, r, peer)
			if _, err := s.WriteToUDPAddrPort(make([]byte, 100), virt); err == nil {
				t.Error("a write through the relay reports success")
			}
			if *sent != 3 {
				t.Fatal("a frame went to a relay that may not carry it")
			}
		})
	}
}

// A datagram for a relayed peer costs no allocation, and the frames are the
// ones that Data builds, each its own although they share a buffer.
func TestRelayedSendDoesNotAllocate(t *testing.T) {
	s, m, p, peer, _ := benchRelayed(t)
	r := m.relays["aws"]
	virt := p.Virtual(peer, VirtualWGPort)
	ctr := uint64(0)
	var pkt []byte
	m.cfg.SendUDP = func(b []byte, to netip.AddrPort) error {
		ctr++
		if want := relayproto.Data(r.session, r.key, ctr, peer, relayproto.ChannelWG, pkt); !bytes.Equal(b, want) || to != r.udpAddr {
			t.Errorf("frame %d to %v is not the one Data builds", ctr, to)
		}
		return nil
	}
	for _, n := range []int{1312, 32, relayproto.MaxPayload, 148, 1312} {
		pkt = slices.Repeat([]byte{byte(n)}, n)
		if _, err := s.WriteToUDPAddrPort(pkt, virt); err != nil {
			t.Fatal(err)
		}
	}
	m.cfg.SendUDP = func([]byte, netip.AddrPort) error { return nil }
	if n := testing.AllocsPerRun(1000, func() { s.WriteToUDPAddrPort(pkt, virt) }); n > 0.1 && !raceDetector {
		t.Errorf("%.2f allocations per relayed datagram", n)
	}
	// On the TLS stream a frame waits in a queue: one buffer each, its own.
	r.udpOK, r.sendq = time.Time{}, make(chan []byte, 4)
	for _, n := range []int{1312, 32} {
		pkt = slices.Repeat([]byte{byte(n)}, n)
		if _, err := s.WriteToUDPAddrPort(pkt, virt); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []int{1312, 32} {
		want, _ := relayproto.AppendStream(nil, relayproto.Data(r.session, nil, 0, peer, relayproto.ChannelWG, slices.Repeat([]byte{byte(n)}, n)))
		if got := <-r.sendq; !bytes.Equal(got, want) {
			t.Errorf("the %d-byte datagram's stream frame is not the one Data and AppendStream build", n)
		}
	}
	if n := testing.AllocsPerRun(1000, func() {
		s.WriteToUDPAddrPort(pkt, virt)
		<-r.sendq
	}); n > 1.1 && !raceDetector {
		t.Errorf("%.2f allocations per datagram on the stream", n)
	}
}
