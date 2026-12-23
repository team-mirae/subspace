// SPDX-License-Identifier: BSD-2-Clause

package udpio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"testing"
	"time"
)

func listen(t testing.TB, network, addr string) (*net.UDPConn, netip.AddrPort) {
	t.Helper()
	at := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr))
	if network == "udp" {
		// A port that is free for IPv4 too: macOS also gives one that somebody
		// holds on 127.0.0.1, who then gets what is sent there.
		if c, err := net.ListenUDP("udp4", nil); err == nil {
			at.Port = c.LocalAddr().(*net.UDPAddr).Port
			c.Close()
		}
	}
	c, err := net.ListenUDP(network, at)
	if err != nil {
		t.Skipf("no %s socket on %s: %v", network, addr, err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetReadBuffer(4 << 20)
	return c, c.LocalAddr().(*net.UDPAddr).AddrPort()
}

// got is a datagram as a socket's user sees it.
type got struct {
	from netip.AddrPort
	b    []byte
}

// readPlain and readBatched read n datagrams from c.
func readPlain(t testing.TB, c *net.UDPConn, n, size int) []got {
	t.Helper()
	var out []got
	buf := make([]byte, size)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for len(out) < n {
		k, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("after %d of %d datagrams: %v", len(out), n, err)
		}
		out = append(out, got{from, bytes.Clone(buf[:k])})
	}
	return out
}

func readBatched(t testing.TB, r *Reader, n int) (out []got, reads int) {
	t.Helper()
	r.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for len(out) < n {
		err := r.Read(func(b []byte, from netip.AddrPort) { out = append(out, got{from, bytes.Clone(b)}) })
		if err != nil {
			t.Fatalf("after %d of %d datagrams: %v", len(out), n, err)
		}
		reads++
	}
	return out, reads
}

// mix makes n datagrams: runs of one length, as traffic has them, runs that
// end in a shorter one, and odd ones between, empty ones among them.
func mix(rnd *rand.Rand, n int) [][]byte {
	var out [][]byte
	for len(out) < n {
		size := []int{0, 1, 32, 100, 1312, 1400, 1472, 2000}[rnd.IntN(8)]
		for range 1 + rnd.IntN(12) {
			out = append(out, make([]byte, size))
		}
		if size > 1 && rnd.IntN(2) == 0 {
			out = append(out, make([]byte, 1+rnd.IntN(size-1)))
		}
	}
	out = out[:n]
	for i, b := range out {
		for j := range b {
			b[j] = byte(rnd.Uint32())
		}
		if len(b) >= 4 {
			binary.BigEndian.PutUint32(b, uint32(i))
		}
	}
	return out
}

func same(t *testing.T, what string, got []got, from netip.AddrPort, want [][]byte) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: %d datagrams, want %d", what, len(got), len(want))
	}
	for i := range want {
		if got[i].from != from || !bytes.Equal(got[i].b, want[i]) {
			t.Fatalf("%s: datagram %d is %d bytes from %v, want %d from %v", what, i, len(got[i].b), got[i].from, len(want[i]), from)
		}
	}
}

// Whoever writes and whoever reads, the datagrams are the same ones, whole,
// in order and from the same address: a batch differs in the number of
// system calls only.
func TestSameDatagrams(t *testing.T) {
	for _, c := range []struct{ name, network, addr string }{
		{"IPv4 socket", "udp4", "127.0.0.1:0"},
		{"IPv6 socket", "udp6", "[::1]:0"},
		{"dual-stack socket, IPv4 peer", "udp", "[::]:0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rnd := rand.New(rand.NewPCG(1, 2))
			sc, sa := listen(t, c.network, c.addr)
			w := NewWriter(sc)
			const dests = 3
			plain, _ := listen(t, c.network, c.addr)
			var in [dests]*net.UDPConn
			var to [dests]netip.AddrPort
			var rd [dests]*Reader
			local := func(a netip.AddrPort) netip.AddrPort {
				if a.Addr().IsUnspecified() {
					return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), a.Port())
				}
				return a
			}
			for i := range in {
				in[i], to[i] = listen(t, c.network, c.addr)
				to[i] = local(to[i])
				rd[i] = NewReader(in[i], 2048)
			}
			pa := local(plain.LocalAddr().(*net.UDPAddr).AddrPort())
			// What a plain read says of the sender is what a Reader must.
			sc.WriteToUDPAddrPort([]byte("x"), pa)
			from := readPlain(t, plain, 1, 2048)[0].from
			if from.Port() != sa.Port() {
				t.Fatalf("sender %v, want port %d", from, sa.Port())
			}
			for round := range 20 {
				msgs := mix(rnd, 1+rnd.IntN(150))
				// Batched to plain.
				ds := make([]Datagram, len(msgs))
				for i, m := range msgs {
					ds[i] = Datagram{B: m, Addr: pa, Err: errors.New("not cleared")}
				}
				w.Send(ds)
				for i, d := range ds {
					if d.Err != nil {
						t.Fatalf("round %d: datagram %d: %v", round, i, d.Err)
					}
				}
				same(t, "batched to plain", readPlain(t, plain, len(msgs), 2048), from, msgs)
				// Plain to batched.
				for _, m := range msgs {
					sc.WriteToUDPAddrPort(m, to[0])
				}
				g, _ := readBatched(t, rd[0], len(msgs))
				same(t, "plain to batched", g, from, msgs)
				// Batched to batched, several addresses mixed.
				var per [dests][][]byte
				ds = ds[:0]
				for _, m := range msgs {
					k := rnd.IntN(dests)
					per[k] = append(per[k], m)
					ds = append(ds, Datagram{B: m, Addr: to[k]})
				}
				w.Send(ds)
				for k := range per {
					g, _ := readBatched(t, rd[k], len(per[k]))
					same(t, "batched to batched", g, from, per[k])
				}
			}
		})
	}
}

// A datagram longer than the Reader was made for is cut, as a read into a
// buffer of that length would cut it, joined to others or not.
func TestCut(t *testing.T) {
	sc, _ := listen(t, "udp4", "127.0.0.1:0")
	in, to := listen(t, "udp4", "127.0.0.1:0")
	r, w := NewReader(in, 100), NewWriter(sc)
	var ds []Datagram
	for _, n := range []int{99, 100, 101, 500, 500, 500, 30} {
		ds = append(ds, Datagram{B: bytes.Repeat([]byte{byte(n)}, n), Addr: to})
	}
	w.Send(ds)
	g, _ := readBatched(t, r, len(ds))
	for i, d := range ds {
		if want := d.B[:min(len(d.B), 100)]; !bytes.Equal(g[i].b, want) {
			t.Fatalf("datagram %d: %d bytes, want %d", i, len(g[i].b), len(want))
		}
	}
}

// What can't be sent says so, and doesn't keep the rest from going.
func TestErrors(t *testing.T) {
	sc, _ := listen(t, "udp4", "127.0.0.1:0")
	in, to := listen(t, "udp4", "127.0.0.1:0")
	w := NewWriter(sc)
	big := make([]byte, 65535)
	ds := []Datagram{
		{B: []byte("1"), Addr: to},
		{B: []byte("no address")},
		{B: []byte("2"), Addr: to},
		{B: []byte("IPv6"), Addr: netip.MustParseAddrPort("[2001:db8::1]:9")},
		{B: big, Addr: to},
		{B: []byte("3"), Addr: netip.AddrPortFrom(netip.AddrFrom16(to.Addr().As16()), to.Port())}, // mapped
	}
	w.Send(ds)
	for i, bad := range []bool{false, true, false, true, true, false} {
		if (ds[i].Err != nil) != bad {
			t.Errorf("datagram %d: error %v", i, ds[i].Err)
		}
		// The same as sent alone.
		if _, err := sc.WriteToUDPAddrPort(ds[i].B, ds[i].Addr); (err != nil) != bad {
			t.Errorf("datagram %d, alone: error %v", i, err)
		}
	}
	for i, want := range []string{"1", "2", "3"} {
		if g := readPlain(t, in, 1, 100)[0]; string(g.b) != want {
			t.Fatalf("datagram %d is %q, want %q", i, g.b, want)
		}
	}
	sc.Close()
	w.Send(ds[:3])
	for i := range 3 {
		if ds[i].Err == nil {
			t.Errorf("datagram %d was sent on a closed socket", i)
		}
	}
	if !errors.Is(ds[0].Err, net.ErrClosed) {
		t.Errorf("a closed socket's error is %v", ds[0].Err)
	}
}

// Closing the socket ends a waiting Read with net.ErrClosed; a deadline is
// a timeout, after which reading goes on.
func TestReadEnds(t *testing.T) {
	c, addr := listen(t, "udp4", "127.0.0.1:0")
	r := NewReader(c, 100)
	none := func(b []byte, _ netip.AddrPort) { t.Errorf("read %q", b) }
	c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	var ne net.Error
	if err := r.Read(none); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("at the deadline: %v", err)
	}
	c.SetReadDeadline(time.Time{})
	c.WriteToUDPAddrPort([]byte("hello"), addr)
	n := 0
	if err := r.Read(func(b []byte, _ netip.AddrPort) { n += len(b) }); err != nil || n != 5 {
		t.Fatalf("after the deadline: %d bytes, %v", n, err)
	}
	time.AfterFunc(10*time.Millisecond, func() { c.Close() })
	if err := r.Read(none); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed: %v", err)
	}
}

func BenchmarkSend(b *testing.B) {
	for _, n := range []int{1, 8, 64} {
		for _, batched := range []bool{false, true} {
			name := map[bool]string{false: "alone", true: "batch"}[batched]
			b.Run(name+"/"+map[int]string{1: "1", 8: "8", 64: "64"}[n], func(b *testing.B) {
				sc, _ := listen(b, "udp4", "127.0.0.1:0")
				_, to := listen(b, "udp4", "127.0.0.1:0") // nobody reads
				w := &Writer{c: sc}
				if batched {
					w = NewWriter(sc)
				}
				ds := make([]Datagram, n)
				for i := range ds {
					ds[i] = Datagram{B: make([]byte, 1380), Addr: to}
				}
				b.ReportAllocs()
				for i := 0; i < b.N; i += n {
					w.Send(ds)
				}
			})
		}
	}
}
