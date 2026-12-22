// SPDX-License-Identifier: BSD-2-Clause

//go:build amd64 || arm64

package udpio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// batching returns a Reader and a Writer that batch, or skips the test:
// a kernel or container that refuses the calls is served by the plain ones.
func batching(t testing.TB) (*Reader, *Writer, netip.AddrPort) {
	t.Helper()
	in, to := listen(t, "udp4", "127.0.0.1:0")
	sc, _ := listen(t, "udp4", "127.0.0.1:0")
	r, w := NewReader(in, 2048), NewWriter(sc)
	if r.sys == nil || !w.Batches() {
		t.Skip("no recvmmsg or sendmmsg here")
	}
	return r, w, to
}

func equal(n, size int, to netip.AddrPort) []Datagram {
	ds := make([]Datagram, n)
	for i := range ds {
		ds[i] = Datagram{B: bytes.Repeat([]byte{byte(i)}, size), Addr: to}
	}
	return ds
}

// Datagrams that are waiting come with one read: joined ones, and as many
// messages as there is room for.
func TestOneReadForMany(t *testing.T) {
	r, w, to := batching(t)
	// Different lengths, growing: no two can go as a train.
	ds := make([]Datagram, readMsgs)
	for i := range ds {
		ds[i] = Datagram{B: make([]byte, 10+i), Addr: to}
	}
	w.Send(ds)
	if n := w.sys.end; n != len(ds) {
		t.Errorf("%d messages for %d datagrams of growing length", n, len(ds))
	}
	if g, reads := readBatched(t, r, len(ds)); len(g) != len(ds) || reads != 1 {
		t.Errorf("%d datagrams in %d reads, want %d in one", len(g), reads, len(ds))
	}
	if !w.sys.trains || len(r.sys.buf) != readMsgs*groSize {
		t.Skip("no UDP_SEGMENT or UDP_GRO here")
	}
	ds = equal(40, 1400, to)
	w.Send(ds)
	if n := w.sys.end; n != 1 {
		t.Errorf("%d messages for a train of 40", n)
	}
	if g, reads := readBatched(t, r, len(ds)); len(g) != len(ds) || reads != 1 {
		t.Errorf("%d datagrams of a train in %d reads, want %d in one", len(g), reads, len(ds))
	}
}

// Datagrams to different addresses make a train each, however they are
// mixed; a shorter one ends its train, a longer one starts another, and no
// train is longer than the kernel takes.
func TestArrange(t *testing.T) {
	_, w, a := batching(t)
	w.sys.trains = true
	b := netip.AddrPortFrom(a.Addr(), a.Port()^1)
	var ds []Datagram
	add := func(to netip.AddrPort, sizes ...int) {
		for _, n := range sizes {
			ds = append(ds, Datagram{B: make([]byte, n), Addr: to})
		}
	}
	trains := func() (counts []int) {
		n := w.sys.arrange(ds)
		k := 0
		for i := range n {
			tr, h := w.sys.train[i], w.sys.msgs[i].hdr
			counts = append(counts, tr.count)
			if h.Iov != &w.sys.iovs[k] || int(h.Iovlen) != tr.count || (h.Control != nil) != (tr.count > 1) {
				t.Errorf("message %d: %d parts, train of %d", i, h.Iovlen, tr.count)
			}
			total := 0
			for j := range tr.count {
				l := int(w.sys.iovs[k+j].Len)
				if total += l; l > tr.size || (l < tr.size && j != tr.count-1) {
					t.Errorf("message %d: part %d has %d bytes in a train of %d", i, j, l, tr.size)
				}
			}
			if total > maxTrain || tr.count > maxSegments {
				t.Errorf("message %d: %d bytes in %d datagrams", i, total, tr.count)
			}
			if tr.count > 1 && int(binary.NativeEndian.Uint16(w.sys.ctrl[i][cmsgHeader:])) != tr.size {
				t.Errorf("message %d: wrong segment size", i)
			}
			k += tr.count
		}
		ds = ds[:0]
		return counts
	}
	check := func(what string, want ...int) {
		t.Helper()
		if got := trains(); !slices.Equal(got, want) {
			t.Errorf("%s: trains of %v, want %v", what, got, want)
		}
	}
	for range 5 {
		add(a, 100)
		add(b, 200)
	}
	check("two addresses in turn", 5, 5)
	add(a, 100, 100, 60, 60, 60, 100, 100)
	check("shorter, then longer", 3, 2, 2)
	add(a, 100, 0, 100)
	check("an empty one between", 1, 1, 1)
	add(a, 1500, 1500)
	for range 50 {
		add(a, 1500)
	}
	check("more than fits a packet", maxTrain/1500, 52-maxTrain/1500)
	w.sys.plain[a] = time.Now().Add(time.Minute)
	add(a, 100, 100)
	add(b, 100, 100)
	check("an address that takes none", 1, 1, 2)
	w.sys.plain[a] = time.Now().Add(-time.Second)
	add(a, 100, 100)
	check("an address that is tried again", 2)
}

// Where the kernel takes no train, its datagrams go one by one, all of
// them, and the address is sent none for a while.
func TestTrainRefused(t *testing.T) {
	r, w, to := batching(t)
	if !w.sys.trains {
		t.Skip("no UDP_SEGMENT here")
	}
	// Without checksums there is no cutting up: EINVAL, as for a path
	// whose MTU is below the datagrams'.
	const soNoCheck = 11
	w.sys.rc.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soNoCheck, 1) })
	ds := append(equal(10, 1000, to), equal(1, 2000, to)...)
	w.Send(ds)
	for i, d := range ds {
		if d.Err != nil {
			t.Fatalf("datagram %d: %v", i, d.Err)
		}
	}
	g, _ := readBatched(t, r, len(ds))
	for i, d := range ds {
		if !bytes.Equal(g[i].b, d.B) {
			t.Fatalf("datagram %d is not the one sent", i)
		}
	}
	if _, ok := w.sys.plain[to]; !ok {
		t.Fatal("the address will be sent trains again at once")
	}
	w.Send(ds)
	if w.sys.end != len(ds) {
		t.Errorf("%d messages for %d datagrams to an address that takes no trains", w.sys.end, len(ds))
	}
	readBatched(t, r, len(ds))
	// The table of such addresses stays small.
	for i := range 2 * maxPlain {
		w.sys.err = syscall.EINVAL
		w.sys.next[0], w.sys.next[1] = 1, -1
		w.sys.refused(equal(2, 1, to), &train{addr: netip.AddrPortFrom(to.Addr(), uint16(i+1)), count: 2, last: 1})
	}
	if n := len(w.sys.plain); n > maxPlain {
		t.Errorf("%d addresses remembered", n)
	}
}

// The socket a Reader reads holds a burst: its receive buffer grows to what
// the system gives, and never shrinks.
func TestReadBuffer(t *testing.T) {
	size := func(set int) (before, after int) {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Skip(err)
		}
		defer c.Close()
		rc, _ := c.SyscallConn()
		get := func() (n int) {
			rc.Control(func(fd uintptr) { n, _ = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF) })
			return n
		}
		if set > 0 {
			rc.Control(func(fd uintptr) {
				if syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, set) != nil {
					t.Skip("a larger buffer takes root")
				}
			})
		}
		before = get()
		if NewReader(c, 2048).sys == nil {
			t.Skip("no batches here")
		}
		return before, get()
	}
	if before, after := size(0); after <= before && before < 2*readBuffer {
		t.Errorf("a buffer of %d became %d", before, after)
	}
	if before, after := size(4 * readBuffer); after != before {
		t.Errorf("a buffer of %d became %d", before, after)
	}
}

// Without the privilege to pass net.core.rmem_max, a socket that has a
// larger buffer than that allows keeps it, and one that has less gets what
// is allowed. (The test runs itself again as another user, with sockets it
// was given.)
func TestReadBufferUnprivileged(t *testing.T) {
	const child = "UDPIO_TEST_RMEM_MAX"
	get := func(fd int) int {
		n, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if limit, err := strconv.Atoi(os.Getenv(child)); err == nil {
		large, small := get(3), get(4)
		growBuffer(3, 2*limit)
		growBuffer(4, 2*limit)
		if n := get(3); n != large {
			t.Errorf("a buffer of %d became %d", large, n)
		}
		if n := get(4); n != 2*limit || n <= small {
			t.Errorf("a buffer of %d became %d, want %d", small, n, 2*limit)
		}
		return
	}
	if os.Getuid() != 0 {
		t.Skip("takes root, to give a socket a buffer that another user can't")
	}
	var files []*os.File
	for range 2 {
		c, _ := listen(t, "udp4", "127.0.0.1:0")
		f, err := c.File()
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		files = append(files, f)
	}
	large, small := int(files[0].Fd()), int(files[1].Fd())
	// (Root is held to net.core.rmem_max too, this way. What is set is half
	// of what is read.)
	syscall.SetsockoptInt(small, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<30)
	limit := get(small) / 2
	syscall.SetsockoptInt(small, syscall.SOL_SOCKET, syscall.SO_RCVBUF, limit/2)
	if err := syscall.SetsockoptInt(large, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, limit+limit/2); err != nil {
		t.Skip("setting a larger buffer: ", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestReadBufferUnprivileged$")
	cmd.Env = append(os.Environ(), child+"="+strconv.Itoa(limit))
	cmd.Dir = "/"
	cmd.ExtraFiles = files
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	out, err := cmd.CombinedOutput()
	if errors.Is(err, os.ErrPermission) {
		t.Skip("the other user can't run this test: ", err)
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// Sending and receiving batches allocates nothing.
func TestAllocations(t *testing.T) {
	r, w, to := batching(t)
	ds := equal(20, 1000, to)
	n := 0
	each := func(b []byte, _ netip.AddrPort) { n++ }
	if a := testing.AllocsPerRun(200, func() {
		w.Send(ds)
		for n = 0; n < len(ds); {
			if err := r.Read(each); err != nil {
				t.Fatal(err)
			}
		}
	}); a != 0 {
		t.Errorf("%v allocations for a batch of %d", a, len(ds))
	}
}

// The environment turns batches off.
func TestOff(t *testing.T) {
	batching(t)
	t.Setenv("SUBSPACE_UDP_BATCH", "false")
	in, _ := listen(t, "udp4", "127.0.0.1:0")
	if r, w := NewReader(in, 2048), NewWriter(in); r.sys != nil || w.Batches() {
		t.Fatal("still batching")
	}
}

func TestJoined(t *testing.T) {
	msg := func(level, typ uint32, n uint64, v ...uint32) []byte {
		b := make([]byte, cmsgHeader, readCtrl)
		binary.NativeEndian.PutUint64(b, n)
		binary.NativeEndian.PutUint32(b[8:], level)
		binary.NativeEndian.PutUint32(b[12:], typ)
		for _, x := range v {
			b = binary.NativeEndian.AppendUint32(b, x)
		}
		return b
	}
	for _, c := range []struct {
		what string
		ctrl []byte
		want int
	}{
		{"nothing", nil, 0},
		{"the size", msg(solUDP, udpGRO, 20, 1312, 0), 1312},
		{"another message", msg(solUDP, 99, 20, 1312, 0), 0},
		{"behind another", append(msg(1, 2, 20, 7, 0), msg(solUDP, udpGRO, 20, 500)...), 500},
		{"cut short", msg(solUDP, udpGRO, 20), 0},
		{"no value", msg(solUDP, udpGRO, 16), 0},
		{"a length of nothing", msg(solUDP, udpGRO, 0, 1312, 0), 0},
		{"negative", msg(solUDP, udpGRO, 20, 1<<31, 0), 0},
	} {
		if got := joined(c.ctrl); got != c.want {
			t.Errorf("%s: %d, want %d", c.what, got, c.want)
		}
	}
}

// Datagrams from a link-local address name the interface as package net does.
func TestZones(t *testing.T) {
	var z zones
	if n := z.name(1); n != "lo" {
		t.Skipf("interface 1 is %q", n)
	}
	if n := z.name(1 << 30); n != "1073741824" {
		t.Errorf("an interface that isn't there is %q", n)
	}
}
