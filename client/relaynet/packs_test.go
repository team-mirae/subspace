// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/udpio"
)

// packPair is testPair with two ends that take packs, on systems that send one
// datagram per call.
func packPair(t *testing.T) (a, b *punchNode) {
	t.Setenv("SUBSPACE_UDP_BATCH", "false")
	a, b = testPair(t)
	yes := func(netip.Addr) bool { return true }
	a.sock.SetWired(yes)
	b.sock.SetWired(yes)
	a.sock.packs.many.Store(time.Now().Add(time.Hour).Unix()) // (as if it always had much to send)
	return a, b
}

// transport is a message as WriteBatch has them, with a number in it.
func transport(i, n int) []byte {
	m := make([]byte, n)
	m[0] = 4
	binary.BigEndian.PutUint32(m[16:], uint32(i))
	return m
}

func (n *punchNode) takesPacks(to netip.AddrPort, d time.Duration) bool {
	for end := time.Now().Add(d); ; time.Sleep(5 * time.Millisecond) {
		if n.sock.Packs(to, time.Now()) {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

func TestPacksGoAndCome(t *testing.T) {
	a, b := packPair(t)
	now := time.Now()
	if a.sock.Packs(b.addr, now) {
		t.Fatal("before it was asked")
	}
	a.sock.AskPacks(b.key, b.addr, now)
	if !a.takesPacks(b.addr, 2*time.Second) {
		t.Fatal("no yes")
	}
	if b.sock.Packs(a.addr, now) {
		t.Fatal("the other way wasn't asked for")
	}
	var ds []udpio.Datagram
	for i := range 32 {
		ds = append(ds, udpio.Datagram{B: transport(i, []int{1312, 32, 96, 700}[i%4]), Addr: b.addr})
	}
	a.sock.WriteBatch(ds)
	buf := make([]byte, 2048)
	for i := range ds {
		if ds[i].Err != nil {
			t.Fatal(ds[i].Err)
		}
		n, from, err := b.sock.ReadFromUDPAddrPort(buf)
		if err != nil || from != a.addr || !bytes.Equal(buf[:n], transport(i, []int{1312, 32, 96, 700}[i%4])) {
			t.Fatalf("message %d: %d bytes from %v, %v", i, n, from, err)
		}
	}
	// It ends without another yes, and at a handshake.
	if a.sock.Packs(b.addr, time.Now().Add(packFor)) {
		t.Error("for ever")
	}
	hello := make([]byte, 148)
	hello[0] = 1
	a.sock.WriteToUDPAddrPort(hello, b.addr)
	if a.sock.Packs(b.addr, time.Now()) {
		t.Error("after a handshake message")
	}
	a.sock.AskPacks(b.key, b.addr, time.Now())
	if !a.takesPacks(b.addr, 2*time.Second) {
		t.Error("not asked again after it")
	}
}

// Nothing is asked for before there are messages that could go together.
func TestPacksWhenThereIsMuch(t *testing.T) {
	a, b := packPair(t)
	a.sock.packs.many.Store(0)
	a.sock.WriteBatch([]udpio.Datagram{{B: transport(0, 100), Addr: b.addr}})
	a.sock.AskPacks(b.key, b.addr, time.Now())
	if a.takesPacks(b.addr, 200*time.Millisecond) {
		t.Fatal("for one message")
	}
	a.sock.WriteBatch([]udpio.Datagram{{B: transport(0, 100), Addr: b.addr}, {B: transport(1, 100), Addr: b.addr}})
	a.sock.AskPacks(b.key, b.addr, time.Now())
	if !a.takesPacks(b.addr, 2*time.Second) {
		t.Fatal("not for two")
	}
}

// Each end has to be wired, and one of them to gain by it.
func TestPacksAreNotForAll(t *testing.T) {
	no := func(netip.Addr) bool { return false }
	for name, set := range map[string]func(a, b *punchNode){
		"the sender's radio":   func(a, b *punchNode) { a.sock.SetWired(no) },
		"the receiver's radio": func(a, b *punchNode) { b.sock.SetWired(no) },
		"nobody said":          func(a, b *punchNode) { b.sock.SetWired(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			a, b := packPair(t)
			set(a, b)
			a.sock.AskPacks(b.key, b.addr, time.Now())
			if a.takesPacks(b.addr, 200*time.Millisecond) {
				t.Error("packs")
			}
		})
	}
	t.Run("both have batches", func(t *testing.T) {
		a, b := testPair(t)
		if !a.sock.out.w.Batches() {
			t.Skip("no batches here")
		}
		yes := func(netip.Addr) bool { return true }
		a.sock.SetWired(yes)
		b.sock.SetWired(yes)
		a.sock.packs.many.Store(time.Now().Unix())
		a.sock.AskPacks(b.key, b.addr, time.Now())
		if a.takesPacks(b.addr, 200*time.Millisecond) {
			t.Error("packs")
		}
	})
}

// A client from before packs is asked a few times, then rarely.
func TestPacksOfAnOlderClient(t *testing.T) {
	a, _ := packPair(t)
	old := newRawPeer(t)
	a.paths.SetPeers(map[Key][]netip.AddrPort{old.key: {old.addr}})
	now := time.Now()
	for i := range 200 {
		a.sock.AskPacks(old.key, old.addr, now.Add(time.Duration(i)*time.Second))
	}
	n := 0
	buf := make([]byte, 65535)
	for {
		old.udp.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		m, _, err := old.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			break
		}
		if n++; m != relayproto.PackLen || relayproto.Type(buf) != relayproto.TypePack {
			t.Errorf("%d bytes", m)
		}
	}
	if n != packTries {
		t.Errorf("asked %d times in 200 s", n)
	}
}

// An ask that wasn't in a pack shows nothing, a yes to nothing counts for
// nothing, and a pack brings nothing but transport messages.
func TestPacksHaveToArrive(t *testing.T) {
	a, _ := packPair(t)
	r := newRawPeer(t)
	a.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	ask := secMsg(t, r, a, time.Now(), relayproto.PathMsg{Kind: relayproto.PathPing, Code: relayproto.PathPacks, ID: 9})
	r.udp.WriteToUDPAddrPort(ask, a.addr)
	yes := secMsg(t, r, a, time.Now().Add(time.Millisecond), relayproto.PathMsg{Kind: relayproto.PathPong, Code: relayproto.PathPacks, ID: 0})
	r.udp.WriteToUDPAddrPort(yes, a.addr)
	// (A test's ask in a pack is none either.)
	other := secMsg(t, r, a, time.Now().Add(2*time.Millisecond), relayproto.PathMsg{Kind: relayproto.PathPing, ID: 10})
	r.udp.WriteToUDPAddrPort(relayproto.PackAsk(other), a.addr)
	r.udp.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := r.udp.ReadFromUDPAddrPort(make([]byte, 65535)); err == nil {
		t.Errorf("answered with %d bytes", n)
	}
	if a.sock.Packs(r.addr, time.Now()) {
		t.Error("packs to whom nobody asked")
	}
	hello := make([]byte, 148)
	hello[0] = 1
	p := relayproto.AppendPacked(relayproto.Pack(nil), hello)
	p = relayproto.AppendPacked(p, transport(7, 40))
	r.udp.WriteToUDPAddrPort(p, a.addr) // before it was told yes: nothing
	time.Sleep(100 * time.Millisecond)
	if n := len(a.sock.in); n != 0 {
		t.Fatalf("%d messages of a pack nobody said yes to", n)
	}
	r.udp.WriteToUDPAddrPort(relayproto.PackAsk(secMsg(t, r, a, time.Now().Add(5*time.Millisecond), relayproto.PathMsg{Kind: relayproto.PathPing, Code: relayproto.PathPacks, ID: 11})), a.addr)
	r.udp.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := r.udp.ReadFromUDPAddrPort(make([]byte, 2048)); err != nil {
		t.Fatal("no yes: ", err)
	}
	stranger, _ := secUDP(t)
	stranger.WriteToUDPAddrPort(relayproto.AppendPacked(relayproto.Pack(nil), transport(8, 40)), a.addr)
	time.Sleep(50 * time.Millisecond)
	r.udp.WriteToUDPAddrPort(p, a.addr)
	buf := make([]byte, 2048)
	if n, _, _ := a.sock.ReadFromUDPAddrPort(buf); !bytes.Equal(buf[:n], transport(7, 40)) {
		t.Errorf("came out of it: %x", buf[:n])
	}
}

func TestPack(t *testing.T) {
	x, y := netip.MustParseAddrPort("192.0.2.1:1"), netip.MustParseAddrPort("192.0.2.2:1")
	now := time.Now()
	to := map[netip.AddrPort]time.Time{x: now.Add(time.Second)}
	o := &batch{}
	for i, d := range []struct {
		to netip.AddrPort
		n  int
	}{{x, 1312}, {x, 1312}, {y, 1312}, {y, 1312}, {x, 1312}, {x, 1312}, {x, 1312}, {x, 1312}, {x, 1312}, {x, 1312}, {x, 1312}, {x, 9000}, {x, 32}} {
		o.ds = append(o.ds, udpio.Datagram{B: transport(i, d.n), Addr: d.to})
	}
	for range 2 { // (the memory is used again)
		o.ps, o.in = nil, nil
		o.pack(to, now)
		want := []struct{ n, first int }{{2, 0}, {1, 2}, {1, 3}, {6, 4}, {1, 10}, {1, 11}, {1, 12}}
		if len(o.ps) != len(want) {
			t.Fatalf("%d datagrams", len(o.ps))
		}
		next := 0
		for i, w := range want {
			var got [][]byte
			if w.n == 1 {
				got = [][]byte{o.ps[i].B}
			} else if err := relayproto.Unpack(o.ps[i].B, func(m []byte) { got = append(got, m) }); err != nil {
				t.Fatal(err)
			}
			if len(got) != w.n || next != w.first {
				t.Fatalf("datagram %d has %d, from %d on", i, len(got), next)
			}
			for _, m := range got {
				if !bytes.Equal(m, o.ds[next].B) || o.in[next] != i || o.ps[i].Addr != o.ds[next].Addr {
					t.Fatalf("message %d isn't in datagram %d", next, i)
				}
				next++
			}
		}
	}
}

func BenchmarkPacks(b *testing.B) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	to := c.LocalAddr().(*net.UDPAddr).AddrPort()
	m := map[netip.AddrPort]time.Time{to: time.Now().Add(time.Hour)}
	o := &batch{}
	for i := range 32 {
		o.ds = append(o.ds, udpio.Datagram{B: transport(i, 1312), Addr: to})
	}
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		o.ps, o.in = o.ps[:0], o.in[:0]
		o.pack(m, now)
	}
}
