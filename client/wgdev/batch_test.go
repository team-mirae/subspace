// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/udpio"
	"github.com/team-mirae/subspace/core/wireguard"
)

// batchConn is a memConn that sends in batches; sizes are how many
// datagrams each had. With lose, the second of each batch fails. during, if
// set, is called when a batch has left and WriteBatch has not returned.
type batchConn struct {
	*memConn
	sizes  []int
	lose   bool
	during func()
}

func (c *batchConn) Batches() bool { return true }

func (c *batchConn) WriteBatch(ds []udpio.Datagram) {
	c.sizes = append(c.sizes, len(ds))
	for i := range ds {
		if c.lose && i == 1 {
			ds[i].Err = errors.New("lost on purpose")
			continue
		}
		_, ds[i].Err = c.WriteToUDPAddrPort(ds[i].B, ds[i].Addr)
	}
	if c.during != nil {
		c.during()
	}
}

// waitingTUN is a memTUN that says whether a packet is waiting.
type waitingTUN struct {
	*memTUN
	asked atomic.Int64
}

func (t *waitingTUN) ReadWaiting(b []byte) (int, bool) {
	t.asked.Add(1)
	select {
	case p := <-t.in:
		return copy(b, p), true
	default:
		return 0, false
	}
}

// batchPair is memPair with a sending in batches.
func batchPair(t *testing.T, n *memNet) (a, b *node, conn *batchConn, tun *waitingTUN) {
	t.Helper()
	k, _ := wireguard.GeneratePrivateKey(nil)
	conn = &batchConn{memConn: n.listen("192.0.2.1:41820")}
	tun = &waitingTUN{memTUN: newMemTUN()}
	a = &node{conn: conn.memConn, tun: tun.memTUN, key: k, ip: ipA}
	var err error
	if a.dev, err = newDevice(k, conn, tun, Options{jitter: noJitter}, time.Now); err != nil {
		t.Fatal(err)
	}
	b = n.node(t, "192.0.2.2:41820", ipB, Options{})
	psk := wireguard.PresharedKey{7}
	a.dev.SetPeers([]PeerConfig{b.peerOf(psk, true)})
	b.dev.SetPeers([]PeerConfig{a.peerOf(psk, false)})
	return a, b, conn, tun
}

func numbered(i int) []byte {
	return udpPacket(ipA, ipB, binary.BigEndian.AppendUint32(nil, uint32(i)))
}

// Packets that are waiting in the TUN leave together, at most maxSendBatch
// at a time, in order and none missing; a packet that is alone leaves alone
// and at once.
func TestWaitingPacketsLeaveTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b, conn, _ := batchPair(t, n)
		defer a.dev.Close()
		defer b.dev.Close()
		start := time.Now()
		next := 0
		send := func(count int) {
			t.Helper()
			for range count {
				a.tun.in <- numbered(next)
				next++
			}
		}
		check := func(from int) {
			t.Helper()
			synctest.Wait()
			for i := from; i < next; i++ {
				if got := b.tun.got(); !bytes.Equal(got, numbered(i)) {
					t.Fatalf("packet %d is not the next one delivered: %x", i, got)
				}
			}
			if b.tun.got() != nil {
				t.Fatal("a packet more than was sent")
			}
		}
		// Before there is a session they wait for the handshake, as ever.
		send(5)
		check(0)
		if len(conn.sizes) != 0 {
			t.Fatalf("batches of %v before there was a session", conn.sizes)
		}
		send(1)
		check(5)
		if len(conn.sizes) != 1 || conn.sizes[0] != 1 {
			t.Fatalf("one packet went as batches of %v", conn.sizes)
		}
		// Hold the reader in one packet's send, so that the others wait.
		conn.sizes = nil
		p := a.dev.peer(b.key.Public())
		p.mu.Lock()
		send(100)
		p.mu.Unlock()
		check(6)
		total, most := 0, 0
		for _, s := range conn.sizes {
			total, most = total+s, max(most, s)
		}
		if total != 100 || most > maxSendBatch || most < 2 {
			t.Fatalf("100 waiting packets went as batches of %v", conn.sizes)
		}
		if d := time.Since(start); d != 0 {
			t.Fatalf("something waited %v", d)
		}
	})
}

// What is counted as sent, and when, is the same for a batch as for single
// datagrams: failed ones are not in the byte count, but they put the
// keepalive off as a failed write always did.
func TestBatchCounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b, conn, _ := batchPair(t, n)
		defer a.dev.Close()
		defer b.dev.Close()
		a.tun.in <- numbered(0)
		synctest.Wait()
		b.tun.in <- udpPacket(ipB, ipA, []byte("owed a keepalive"))
		synctest.Wait()
		time.Sleep(time.Second)
		p := a.dev.peer(b.key.Public())
		p.mu.Lock()
		tx0, owed := p.tx, !p.unanswered.IsZero()
		p.mu.Unlock()
		if !owed {
			t.Fatal("nothing is owed for the data that came")
		}
		w := &work{batch: &sendBatch{conn: conn}}
		conn.lose = true
		now := time.Now()
		for i := range 3 {
			p.send(numbered(i), w, false)
		}
		p.mu.Lock()
		early := p.tx != tx0
		p.mu.Unlock()
		if early {
			t.Fatal("counted before it was sent")
		}
		w.batch.flush()
		w.batch.flush() // nothing left: nothing sent
		p.mu.Lock()
		defer p.mu.Unlock()
		one := uint64(wireguard.MessageTransportMinSize + 32) // 32 bytes of packet
		if p.tx != tx0+2*one {
			t.Fatalf("%d bytes counted for two datagrams sent and one lost, want %d", p.tx-tx0, 2*one)
		}
		if !p.lastSent.Equal(now) || !p.unanswered.IsZero() {
			t.Fatal("the send didn't count as the answer it is")
		}
		if len(conn.sizes) != 1 || conn.sizes[0] != 3 {
			t.Fatalf("batches of %v", conn.sizes)
		}
	})
}

// A batch answers the data that came before it left, while it was put
// together too, and not what comes while the socket takes it: a keepalive
// follows for that. It counts as sent when it left.
func TestBatchAnswersWhatCameBefore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		a, b, conn, _ := batchPair(t, n)
		defer a.dev.Close()
		defer b.dev.Close()
		a.tun.in <- numbered(0)
		synctest.Wait()
		p := a.dev.peer(b.key.Public())
		w := &work{batch: &sendBatch{conn: conn}}
		data := func() {
			time.Sleep(time.Millisecond)
			b.tun.in <- udpPacket(ipB, ipA, []byte("data"))
			synctest.Wait()
			time.Sleep(time.Millisecond)
		}
		look := func() (lastSent, unanswered time.Time) {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.lastSent, p.unanswered
		}
		p.send(numbered(1), w, false)
		data()
		if _, owed := look(); owed.IsZero() {
			t.Fatal("nothing is owed for data that came while the batch waits")
		}
		left := time.Now()
		w.batch.flush()
		if sent, owed := look(); !sent.Equal(left) || !owed.IsZero() {
			t.Errorf("sent at %v (left at %v), owed since %v: the batch left after the data came", sent, left, owed)
		}

		conn.during = data
		p.send(numbered(2), w, false)
		w.batch.flush()
		conn.during = nil
		if _, owed := look(); owed.IsZero() {
			t.Error("data that came after the batch left counts as answered by it")
		}
		n.reset()
		time.Sleep(wireguard.KeepaliveTimeout + time.Second)
		if k := n.count(conn.memConn, "keepalive"); k != 1 {
			t.Fatalf("%d keepalives for data that nothing answered, want 1", k)
		}
	})
}

// A socket that sends one at a time, or a TUN that can't say what is
// waiting, is served as before.
func TestNoBatchWithoutBoth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		conn := &batchConn{memConn: n.listen("192.0.2.9:1")}
		plain := &plainBatchConn{conn}
		for _, c := range []struct {
			conn PacketConn
			tun  TUN
			want bool
		}{
			{conn, &waitingTUN{memTUN: newMemTUN()}, true},
			{plain, &waitingTUN{memTUN: newMemTUN()}, false},
			{conn, newMemTUN(), false},
			{conn.memConn, &waitingTUN{memTUN: newMemTUN()}, false},
		} {
			d := &Device{conn: c.conn, tun: c.tun}
			if tun, b := d.newSendBatch(); (b != nil) != c.want || (tun != nil) != c.want {
				t.Errorf("%T on %T: batch %v, want %v", c.conn, c.tun, b != nil, c.want)
			}
		}
	})
}

type plainBatchConn struct{ *batchConn }

func (*plainBatchConn) Batches() bool { return false }

// Reading ahead and sending a batch allocates nothing either.
func TestBatchDoesNotAllocate(t *testing.T) {
	d, _, _, _, _ := hotPair(t)
	conn := &nullBatchConn{}
	w := &work{batch: &sendBatch{conn: conn}}
	pkt := udpPacket(ipA, ipB, make([]byte, 1200))
	round := func() {
		for range maxSendBatch + 5 {
			d.outbound(pkt, w)
		}
		w.batch.flush()
	}
	round() // the buffers grow once
	if n := testing.AllocsPerRun(100, round); n > 0 {
		t.Errorf("%v allocations for a batch", n)
	}
	if conn.sent == 0 {
		t.Fatal("nothing was sent")
	}
}

type nullBatchConn struct {
	stubConn
	sent int
}

func (c *nullBatchConn) Batches() bool                  { return true }
func (c *nullBatchConn) WriteBatch(ds []udpio.Datagram) { c.sent += len(ds) }
