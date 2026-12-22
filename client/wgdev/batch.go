// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"net/netip"
	"time"

	"github.com/team-mirae/subspace/core/udpio"
	"github.com/team-mirae/subspace/core/wireguard"
)

// BatchConn is a PacketConn that can send several datagrams at once, for
// less than what each costs alone.
type BatchConn interface {
	PacketConn
	// Batches reports whether it can here (not every system does it).
	Batches() bool
	// WriteBatch sends what WriteToUDPAddrPort would send one by one, those
	// to one address in order, and sets each one's Err. It keeps nothing
	// of ds. The device sends only transport messages this way.
	WriteBatch(ds []udpio.Datagram)
}

// WaitingTUN is a TUN that can say whether another packet is there.
type WaitingTUN interface {
	TUN
	// ReadWaiting is Read if a packet is waiting, and returns false at once
	// if none is. It takes one packet. One that this node may not send
	// comes as n 0: what waits for the batch to be sent waits for that one
	// too, so the device has to count it. The goroutine that calls Read
	// calls it.
	ReadWaiting(p []byte) (n int, ok bool)
}

// maxSendBatch is how many packets of the TUN are read, and encrypted if
// they are to be sent, before the first of them leaves, at the most: those
// that were waiting behind it. (At a few microseconds each that is less than
// what sending them one by one took.)
const maxSendBatch = 32

// sendBatch is transport messages to be sent together. It belongs to one
// goroutine.
type sendBatch struct {
	conn BatchConn
	n    int
	ds   [maxSendBatch]udpio.Datagram
	to   [maxSendBatch]*peer
	at   [maxSendBatch]time.Time
	bufs [maxSendBatch][]byte // what the messages are sealed into, kept
}

// newSendBatch returns what the TUN's reader needs to send in batches; nil
// if the socket or the TUN has it take one packet at a time.
func (d *Device) newSendBatch() (WaitingTUN, *sendBatch) {
	t, ok := d.tun.(WaitingTUN)
	c, ok2 := d.conn.(BatchConn)
	if !ok || !ok2 || !c.Batches() {
		return nil, nil
	}
	return t, &sendBatch{conn: c}
}

// seal encrypts pkt for p into the batch.
func (b *sendBatch) seal(p *peer, kp *wireguard.Keypair, ep netip.AddrPort, pkt []byte, now time.Time) {
	msg, err := kp.SealMTU(b.bufs[b.n][:0], pkt, p.d.mtu)
	if err != nil {
		return
	}
	b.bufs[b.n] = msg[:0] // keep what it grew to
	b.ds[b.n], b.to[b.n], b.at[b.n] = udpio.Datagram{B: msg, Addr: ep}, p, now
	if b.n++; b.n == maxSendBatch {
		b.flush()
	}
}

// flush sends what is in the batch.
func (b *sendBatch) flush() {
	if b.n == 0 {
		return
	}
	b.conn.WriteBatch(b.ds[:b.n])
	for i := range b.n {
		b.to[i].wrote(len(b.ds[i].B), b.ds[i].Err, b.at[i])
		b.ds[i], b.to[i] = udpio.Datagram{}, nil
	}
	b.n = 0
}
