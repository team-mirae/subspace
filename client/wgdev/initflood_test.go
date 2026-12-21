// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// mac2Initiator holds a cookie from b for src, so the initiations it makes
// carry a valid mac2 there, and leaves b under load.
func mac2Initiator(t *testing.T, b *Device, key wireguard.PrivateKey, src netip.AddrPort) *wireguard.Peer {
	t.Helper()
	local, _ := wireguard.NewLocal(key)
	hp := local.NewPeer(b.Public())
	first, _ := hp.CreateInitiation(1)
	for i := 0; i < loadThreshold+1; i++ {
		b.underLoad(b.now())
	}
	reply, err := b.local.CreateCookieReply(first, cookieSource(src))
	if err != nil {
		t.Fatal(err)
	}
	if err := hp.ConsumeCookieReply(reply); err != nil {
		t.Fatal(err)
	}
	return hp
}

// The same initiation, repeated byte for byte from one source, is worked on
// once: a repeat costs no DH.
func TestReplayedInitiationIsWorkedOnOnce(t *testing.T) {
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
	src := netip.MustParseAddrPort("192.0.2.7:4242")
	hp := mac2Initiator(t, p.b, p.ka, src)
	msg, _ := hp.CreateInitiation(2)
	if !p.b.local.CheckMAC2(msg, cookieSource(src)) {
		t.Fatal("mac2 not valid")
	}
	before := p.b.hsWorked.Load()
	for i := 0; i < 2000; i++ {
		p.b.handleInitiation(msg, src)
	}
	if got := p.b.hsWorked.Load() - before; got != 1 {
		t.Fatalf("a replayed initiation was worked on %d times, want 1", got)
	}
}

// Under load, fresh initiations with a valid mac2 from one source are
// limited to a burst and then a rate.
func TestMac2InitiationsArePerSourceLimited(t *testing.T) {
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
	src := netip.MustParseAddrPort("192.0.2.7:4242")
	hp := mac2Initiator(t, p.b, p.ka, src)
	before := p.b.hsWorked.Load()
	start := time.Now()
	for i := 0; i < 500; i++ {
		msg, _ := hp.CreateInitiation(uint32(i + 10))
		p.b.underLoad(p.b.now()) // stay under load however long this takes
		p.b.handleInitiation(msg, src)
	}
	took := time.Since(start).Seconds()
	got := p.b.hsWorked.Load() - before
	// (Each time the load window starts over, the next loadThreshold
	// initiations are not held to the limit: a run slower than the window,
	// under the race detector on a busy machine, sees that.)
	if limit := uint64(initSourceBurst+initSourceRate*took+2) + loadThreshold*uint64(took/loadWindow.Seconds()); got > limit {
		t.Fatalf("%d initiations from one source worked on in %.2fs, want at most %d", got, took, limit)
	}
	// Another IPv6 address in the same /64 shares the limit; another
	// source has its own.
	if p.b.initSource(netip.MustParseAddrPort("[2001:db8::1]:1")) != p.b.initSource(netip.MustParseAddrPort("[2001:db8::ffff]:2")) {
		t.Fatal("one /64, two sources")
	}
	if !p.b.allowInitiation(netip.MustParseAddrPort("198.51.100.1:1"), time.Now()) {
		t.Fatal("a new source was refused")
	}
}

// A flood of one mac2-valid initiation, replayed at the socket, does not
// stop transport packets from other peers.
func TestReplayFloodLeavesDataFlowing(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
	ak, _ := wireguard.GeneratePrivateKey(nil) // knows only B's public key
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	src := netip.MustParseAddrPort(sock.LocalAddr().String())
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), p.b.Port())
	p.ta.in <- udpPacket(ipA, ipB, []byte("warm"))
	expect(t, p.tb.out, udpPacket(ipA, ipB, []byte("warm")), 3*time.Second)
	count := func(d time.Duration) int {
		n := 0
		for end := time.Now().Add(d); time.Now().Before(end); {
			p.ta.in <- udpPacket(ipA, ipB, []byte("x"))
			select {
			case <-p.tb.out:
				n++
			case <-time.After(50 * time.Millisecond):
			}
		}
		return n
	}
	base := count(time.Second)
	hp := mac2Initiator(t, p.b, ak, src)
	msg, _ := hp.CreateInitiation(999)
	var stop atomic.Bool
	done := make(chan struct{})
	go func() { // about 40,000 datagrams a second
		defer close(done)
		for !stop.Load() {
			for i := 0; i < 400; i++ {
				sock.WriteToUDPAddrPort(msg, dst)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	time.Sleep(100 * time.Millisecond)
	under := count(time.Second)
	stop.Store(true)
	<-done
	t.Logf("A->B packets in 1 s: %d before, %d during the flood", base, under)
	if under < base/5 {
		t.Fatalf("data fell from %d to %d packets during a replay flood", base, under)
	}
}

// A stranger holding thousands of addresses that answer cookie replies, each
// sending mac2-valid initiations, does not keep a peer from handshaking from
// an address it is expected at (round-6 #181).
func TestInitiationFloodLeavesPeersHandshaking(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	honestSrc := netip.MustParseAddrPort("198.51.100.20:51820")
	for _, tc := range []struct {
		name  string
		setup func(p *pair)
	}{
		{"endpoint", func(p *pair) {
			p.b.SetPeers([]PeerConfig{{PublicKey: p.ka.Public(), Endpoint: honestSrc, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ipA, 32)}}})
		}},
		{"candidate", func(p *pair) {
			p.b.SetPeers([]PeerConfig{{PublicKey: p.ka.Public(), Candidates: []netip.AddrPort{honestSrc},
				AllowedIPs: []netip.Prefix{netip.PrefixFrom(ipA, 32)}}})
		}},
		{"earlier handshake", func(p *pair) {
			// A confirmed handshake came from there (handleTransport
			// records it; TestReplayedInitiationMovesNothing runs one).
			pp := p.b.peer(p.ka.Public())
			pp.mu.Lock()
			pp.handshakeFrom(honestSrc)
			pp.mu.Unlock()
			// Path selection moved the endpoint elsewhere since.
			p.b.SetEndpoint(p.ka.Public(), netip.MustParseAddrPort("203.0.113.9:51820"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
			tc.setup(p)
			ak, _ := wireguard.GeneratePrivateKey(nil) // knows only B's public key
			n := maxInitSources
			msgs := make([][]byte, n)
			srcs := make([]netip.AddrPort, n)
			for i := range n {
				srcs[i] = netip.MustParseAddrPort(fmt.Sprintf("[2001:db8:%x:%x::1]:4000", i>>8, i&0xff))
				msgs[i], _ = mac2Initiator(t, p.b, ak, srcs[i]).CreateInitiation(uint32(i + 1))
			}
			honest := mac2Initiator(t, p.b, p.ka, honestSrc)
			ok, tries := 0, 0
			for round := range 5 {
				start := time.Now()
				for i := range n {
					p.b.handleInitiation(msgs[i], srcs[i])
				}
				msg, _ := honest.CreateInitiation(uint32(100000 + round))
				before := p.b.hsWorked.Load()
				p.b.handleInitiation(msg, honestSrc)
				tries++
				if p.b.hsWorked.Load() > before {
					ok++
				}
				time.Sleep(150*time.Millisecond - time.Since(start))
			}
			if ok != tries {
				t.Fatalf("the peer's initiations were worked on %d times out of %d during the flood", ok, tries)
			}
		})
	}
}

// A new source is not refused because the per-source table is full, and a
// refusal does not count as use, so a source that is only refused grows
// idle (round-6 #181).
func TestFullInitSourceTableTakesNewSource(t *testing.T) {
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
	now := time.Now()
	p.b.hsMu.Lock()
	for i := range maxInitSources {
		p.b.hsSource[netip.AddrPortFrom(netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::", i>>8, i&0xff)), 0)] = &bucket{tokens: 1, last: now}
	}
	p.b.hsMu.Unlock()
	if !p.b.allowInitiation(netip.MustParseAddrPort("192.0.2.99:1"), now) {
		t.Fatal("a new source was refused while the table was full")
	}
	if n := len(p.b.hsSource); n > maxInitSources {
		t.Fatalf("table holds %d sources, more than %d", n, maxInitSources)
	}

	var b bucket
	for b.take(now, 1, 2) {
	}
	last := b.last
	if b.take(now.Add(time.Millisecond), 1, 2) {
		t.Fatal("an empty bucket gave a token")
	}
	if b.last != last {
		t.Fatal("a refusal moved the bucket's last use")
	}
	if !b.take(now.Add(time.Second), 1, 2) {
		t.Fatal("the bucket did not refill")
	}
}

// maliciousPeers configures b with the honest peer a at honestSrc and n
// more peers that list 16 candidate addresses each, in one IPv6 /64 per
// peer, and returns those addresses.
func maliciousPeers(t *testing.T, p *pair, honestSrc netip.AddrPort, n int) []netip.AddrPort {
	t.Helper()
	cfgs := []PeerConfig{{PublicKey: p.ka.Public(), Endpoint: honestSrc, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ipA, 32)}}}
	var srcs []netip.AddrPort
	for i := range n {
		mk, _ := wireguard.GeneratePrivateKey(nil)
		var cands []netip.AddrPort
		for j := range 16 {
			a := netip.MustParseAddrPort(fmt.Sprintf("[2001:db8:bad:%x::%x]:41641", i, j+1))
			cands = append(cands, a)
			srcs = append(srcs, a)
		}
		cfgs = append(cfgs, PeerConfig{PublicKey: mk.Public(), Candidates: cands,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 100, 0, byte(i + 10)}), 32)}})
	}
	p.b.SetPeers(cfgs)
	return srcs
}

// Peers listing many candidate addresses each, every address sending
// mac2-valid initiations at its full rate, are charged per peer: they
// don't take the budget of an honest peer at the address it is expected
// at (round-7 #200).
func TestExpectedPoolIsChargedPerPeer(t *testing.T) {
	honestSrc := netip.MustParseAddrPort("198.51.100.20:51820")
	for _, n := range []int{4, 8, 12} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
			srcs := maliciousPeers(t, p, honestSrc, n)
			start := time.Now()
			const span = 5 * time.Second
			next := make([]time.Duration, len(srcs))
			for i := range next { // each address at 20/s, staggered
				next[i] = time.Duration(i) * 50 * time.Millisecond / time.Duration(len(srcs))
			}
			allowed, ok, tries := 0, 0, 0
			for at := time.Duration(0); at < span; at += time.Millisecond {
				now := start.Add(at)
				for i, s := range srcs {
					for next[i] <= at {
						next[i] += 50 * time.Millisecond
						if p.b.allowInitiation(s, now) {
							allowed++
						}
					}
				}
				if at%(100*time.Millisecond) == 0 {
					tries++
					if p.b.allowInitiation(honestSrc, now) {
						ok++
					}
				}
			}
			if ok*100 < tries*98 {
				t.Fatalf("%d peers x 16 addresses: the honest peer was let through %d times out of %d", n, ok, tries)
			}
			// What the malicious peers got is at most their share each.
			p.b.hsMu.Lock()
			rate, burst := p.b.hsShareRate, p.b.hsShareBurst
			p.b.hsMu.Unlock()
			if limit := float64(n) * (burst + rate*span.Seconds()); float64(allowed) > limit+1 {
				t.Fatalf("%d peers x 16 addresses were let through %d times in %v, more than %.0f", n, allowed, span, limit)
			}
		})
	}
}

// The same, through the whole initiation path (round-7 #200).
func TestExpectedPoolDrainLeavesPeerHandshaking(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	honestSrc := netip.MustParseAddrPort("198.51.100.20:51820")
	for _, n := range []int{4, 12} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
			srcs := maliciousPeers(t, p, honestSrc, n)
			ak, _ := wireguard.GeneratePrivateKey(nil) // any key: the limit comes before the DH
			msgs := make([][]byte, len(srcs))
			for i := range srcs {
				msgs[i], _ = mac2Initiator(t, p.b, ak, srcs[i]).CreateInitiation(uint32(i + 1))
			}
			honest := mac2Initiator(t, p.b, p.ka, honestSrc)
			ok, tries := 0, 0
			begin := time.Now()
			next := make([]time.Time, len(srcs))
			for i := range next {
				next[i] = begin.Add(time.Duration(i) * 50 * time.Millisecond / time.Duration(len(srcs)))
			}
			var lastH time.Time
			for time.Since(begin) < 3*time.Second {
				now := time.Now()
				for i := range srcs {
					if now.Before(next[i]) {
						continue
					}
					next[i] = next[i].Add(50 * time.Millisecond)
					p.b.underLoad(p.b.now())
					p.b.handleInitiation(msgs[i], srcs[i])
				}
				if time.Since(begin) > 500*time.Millisecond && time.Since(lastH) > 100*time.Millisecond {
					lastH = time.Now()
					msg, _ := honest.CreateInitiation(uint32(100000 + tries))
					before := p.b.hsWorked.Load()
					p.b.underLoad(p.b.now())
					p.b.handleInitiation(msg, honestSrc)
					tries++
					if p.b.hsWorked.Load() > before {
						ok++
					}
				}
				time.Sleep(50 * time.Microsecond)
			}
			if tries == 0 || ok*100 < tries*95 {
				t.Fatalf("%d peers x 16 addresses: the honest peer's initiations were worked on %d times out of %d", n, ok, tries)
			}
		})
	}
}

// Each peer's relay address has its own budget: a flood through one peer's
// relay address leaves another's, and the peer's own direct addresses,
// alone (round-7 #200).
func TestRelayAddressesAreChargedPerPeer(t *testing.T) {
	r := newRelayRig(t)
	d := r.b.dev
	now := time.Now()
	for i := range 1000 {
		d.allowInitiation(r.vp, now.Add(time.Duration(i)*time.Millisecond))
	}
	at := now.Add(time.Second)
	if d.allowInitiation(r.vp, at) {
		t.Fatal("the flooded relay address was not limited")
	}
	if !d.allowInitiation(r.vq, at) {
		t.Fatal("another peer's relay address was refused")
	}
	if !d.allowInitiation(r.p.conn.addr, at) {
		t.Fatal("the flooding peer's direct address was refused")
	}
}

// The peers' shares add up to no more than initAllRate and initAllBurst
// can bear, however many peers there are.
func TestExpectedSharesFitTheBudget(t *testing.T) {
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
	for _, n := range []int{1, 10, 24, 25, 100, 1000} {
		var cfgs []PeerConfig
		for range n {
			k, _ := wireguard.GeneratePrivateKey(nil)
			cfgs = append(cfgs, PeerConfig{PublicKey: k.Public()})
		}
		p.b.SetPeers(cfgs)
		p.b.allowInitiation(netip.MustParseAddrPort("192.0.2.1:1"), time.Now())
		p.b.hsMu.Lock()
		rate, burst := p.b.hsShareRate, p.b.hsShareBurst
		p.b.hsMu.Unlock()
		owners := float64(2*n + 1)
		if rate <= 0 || rate > initSourceRate || rate*owners > initAllRate+1e-9 {
			t.Fatalf("%d peers: share %.3f/s", n, rate)
		}
		if burst < 1 || burst > initSourceBurst || (burst > 1 && burst*owners > initAllBurst) {
			t.Fatalf("%d peers: share burst %.0f", n, burst)
		}
	}
}
