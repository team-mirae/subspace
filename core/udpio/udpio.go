// SPDX-License-Identifier: BSD-2-Clause

// Package udpio moves a UDP socket's datagrams in batches where the system
// can: on Linux (amd64 and arm64) several per system call (recvmmsg,
// sendmmsg), and a run of equally long datagrams of one flow as one large
// packet that the kernel cuts up last on the way out (UDP_SEGMENT) and
// joins first on the way in (UDP_GRO). Everywhere else, and where the
// kernel or a sandbox refuses these calls, it is one datagram per call.
//
// A batch is what is there: neither side ever waits for a datagram to go
// with another. What a socket's user sees is the same datagrams, with the
// same bounds and addresses and in the same order per flow, as with
// ReadFromUDPAddrPort and WriteToUDPAddrPort.
//
// SUBSPACE_UDP_BATCH=false in the environment turns it off, should a
// network driver turn up that mangles what it is handed.
package udpio

import (
	"net"
	"net/netip"
	"os"
)

func off() bool { return os.Getenv("SUBSPACE_UDP_BATCH") == "false" }

// Reader reads a socket. It is for one goroutine, and the only reader its
// socket may have: once it exists, a plain read may return several
// datagrams joined.
type Reader struct {
	c   *net.UDPConn
	buf []byte
	sys *sysReader // nil: one datagram per call
}

// NewReader returns a Reader for c. size is the longest datagram expected:
// what is longer is cut to it, as a read into a buffer that long does.
func NewReader(c *net.UDPConn, size int) *Reader {
	r := &Reader{c: c}
	if !off() {
		r.sys = newSysReader(c, size)
	}
	if r.sys == nil {
		r.buf = make([]byte, size)
	}
	return r
}

// Read waits until a datagram has arrived and calls each with it and with
// those that arrived behind it, in order. b is good until each returns;
// from is as ReadFromUDPAddrPort gives it.
func (r *Reader) Read(each func(b []byte, from netip.AddrPort)) error {
	if r.sys != nil {
		return r.sys.read(each)
	}
	n, from, err := r.c.ReadFromUDPAddrPort(r.buf)
	if err != nil {
		return err
	}
	each(r.buf[:n], from)
	return nil
}

// Datagram is one datagram to send.
type Datagram struct {
	B    []byte
	Addr netip.AddrPort
	Err  error // set by Writer.Send: why it was not sent
}

// Writer sends on a socket. It is for one goroutine at a time; the socket
// may have other writers beside it.
type Writer struct {
	c   *net.UDPConn
	sys *sysWriter // nil: one datagram per call
}

// NewWriter returns a Writer for c.
func NewWriter(c *net.UDPConn) *Writer {
	w := &Writer{c: c}
	if !off() {
		w.sys = newSysWriter(c)
	}
	return w
}

// Batches reports whether sending several datagrams at once costs less than
// sending them one by one: whether it is worth collecting them.
func (w *Writer) Batches() bool { return w.sys != nil }

// Send sends the datagrams and sets each one's Err. Those to one address
// leave in the order given. It keeps nothing of ds.
func (w *Writer) Send(ds []Datagram) {
	if w.sys != nil && len(ds) > 1 {
		w.sys.send(ds)
		return
	}
	for i := range ds {
		_, ds[i].Err = w.c.WriteToUDPAddrPort(ds[i].B, ds[i].Addr)
	}
}
